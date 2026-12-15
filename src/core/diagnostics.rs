use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, lookup_host};
use tokio::process::Command;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HopLatency {
    pub target: String,
    pub rtt_ms: Option<f64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticsSnapshot {
    pub gateway: HopLatency,
    pub wan: HopLatency,
    pub dns: HopLatency,
    pub timestamp_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BufferbloatResult {
    pub idle_avg_ms: f64,
    pub loaded_avg_ms: f64,
    pub loaded_p95_ms: f64,
    pub bloat_delta_ms: f64,
    pub grade: String,
    pub samples_idle: usize,
    pub samples_loaded: usize,
    pub duration_secs: f64,
}

pub trait DiagnosticProber: Send + Sync {
    fn default_gateway(&self) -> Option<String>;
    fn ping_host<'a>(&'a self, host: &'a str, timeout: Duration) -> BoxFuture<'a, Result<f64>>;
    fn probe_dns<'a>(&'a self, hostname: &'a str, timeout: Duration) -> BoxFuture<'a, Result<f64>>;
    fn run_load_worker(&self, stop: Arc<AtomicBool>) -> BoxFuture<'_, ()>;
}

pub fn parse_proc_net_route(content: &str) -> Option<(String, String)> {
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let iface = cols[0];
        let dest = cols[1];
        let gw_hex = cols[2];
        let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
        // RTF_UP (0x1) | RTF_GATEWAY (0x2)
        if dest == "00000000" && (flags & 0x3) == 0x3 {
            if let Ok(raw) = u32::from_str_radix(gw_hex, 16) {
                let ip = Ipv4Addr::from(u32::from_be(raw));
                if !ip.is_unspecified() {
                    return Some((iface.to_string(), ip.to_string()));
                }
            }
        }
    }
    None
}

pub fn detect_default_gateway() -> Option<String> {
    let text = std::fs::read_to_string("/proc/net/route").ok()?;
    parse_proc_net_route(&text).map(|(_, gw)| gw)
}

pub fn detect_default_route_interface() -> Option<String> {
    let text = std::fs::read_to_string("/proc/net/route").ok()?;
    parse_proc_net_route(&text).map(|(iface, _)| iface)
}

pub fn parse_ping_rtt_ms(output: &str) -> Option<f64> {
    for line in output.lines() {
        if let Some(idx) = line.find("time=") {
            let rest = &line[idx + 5..];
            let num_str: String = rest
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect();
            if let Ok(val) = num_str.parse::<f64>() {
                return Some(val);
            }
        } else if line.contains("time<1") {
            return Some(0.5);
        }
    }
    None
}

pub fn grade_bufferbloat(bloat_delta_ms: f64) -> &'static str {
    if bloat_delta_ms < 5.0 {
        "A+"
    } else if bloat_delta_ms < 15.0 {
        "A"
    } else if bloat_delta_ms < 30.0 {
        "B"
    } else if bloat_delta_ms < 60.0 {
        "C"
    } else if bloat_delta_ms < 120.0 {
        "D"
    } else {
        "F"
    }
}

pub fn compute_bufferbloat_result(
    idle: &[f64],
    loaded: &[f64],
    duration_secs: f64,
) -> Result<BufferbloatResult> {
    if idle.is_empty() || loaded.is_empty() {
        return Err(anyhow!(
            "insufficient ping samples for bufferbloat (idle={}, loaded={})",
            idle.len(),
            loaded.len()
        ));
    }
    let idle_avg = idle.iter().sum::<f64>() / idle.len() as f64;
    let loaded_avg = loaded.iter().sum::<f64>() / loaded.len() as f64;

    let mut sorted = loaded.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let p95_idx = ((sorted.len() as f64 * 0.95).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    let loaded_p95 = sorted[p95_idx];

    let delta = (loaded_avg - idle_avg).max(0.0);
    let grade = grade_bufferbloat(delta).to_string();

    Ok(BufferbloatResult {
        idle_avg_ms: idle_avg,
        loaded_avg_ms: loaded_avg,
        loaded_p95_ms: loaded_p95,
        bloat_delta_ms: delta,
        grade,
        samples_idle: idle.len(),
        samples_loaded: loaded.len(),
        duration_secs,
    })
}

#[derive(Debug, Default)]
pub struct SystemDiagnosticProber;

impl DiagnosticProber for SystemDiagnosticProber {
    fn default_gateway(&self) -> Option<String> {
        detect_default_gateway()
    }

    fn ping_host<'a>(&'a self, host: &'a str, timeout: Duration) -> BoxFuture<'a, Result<f64>> {
        Box::pin(async move {
            let secs = timeout.as_secs().max(1).to_string();
            if let Ok(out) = tokio::time::timeout(
                timeout + Duration::from_millis(250),
                Command::new("ping")
                    .args(["-n", "-c", "1", "-W", &secs, host])
                    .output(),
            )
            .await
            {
                if let Ok(output) = out {
                    if output.status.success() {
                        let stdout = String::from_utf8_lossy(&output.stdout);
                        if let Some(rtt) = parse_ping_rtt_ms(&stdout) {
                            return Ok(rtt);
                        }
                    }
                }
            }

            // Fallback TCP connect latency probe if ICMP ping is restricted
            for port in [443u16, 80u16] {
                let start = Instant::now();
                if let Ok(Ok(_stream)) =
                    tokio::time::timeout(timeout, TcpStream::connect((host, port))).await
                {
                    return Ok(start.elapsed().as_secs_f64() * 1000.0);
                }
            }
            Err(anyhow!("unreachable: {host}"))
        })
    }

    fn probe_dns<'a>(&'a self, hostname: &'a str, timeout: Duration) -> BoxFuture<'a, Result<f64>> {
        Box::pin(async move {
            let start = Instant::now();
            let res = tokio::time::timeout(timeout, lookup_host((hostname, 443))).await;
            match res {
                Ok(Ok(mut addrs)) => {
                    if addrs.next().is_some() {
                        Ok(start.elapsed().as_secs_f64() * 1000.0)
                    } else {
                        Err(anyhow!("DNS returned no records for {hostname}"))
                    }
                }
                Ok(Err(e)) => Err(anyhow!("DNS lookup failed: {e}")),
                Err(_) => Err(anyhow!("DNS lookup timed out")),
            }
        })
    }

    fn run_load_worker(&self, stop: Arc<AtomicBool>) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let mut buf = [0u8; 8192];
            while !stop.load(Ordering::Relaxed) {
                let conn = tokio::time::timeout(
                    Duration::from_secs(2),
                    TcpStream::connect(("speed.cloudflare.com", 80)),
                )
                .await;
                let Ok(Ok(mut stream)) = conn else {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                };
                let req = b"GET /__down?bytes=1000000 HTTP/1.1\r\nHost: speed.cloudflare.com\r\nConnection: close\r\n\r\n";
                if stream.write_all(req).await.is_err() {
                    continue;
                }
                while !stop.load(Ordering::Relaxed) {
                    match tokio::time::timeout(Duration::from_millis(300), stream.read(&mut buf))
                        .await
                    {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                        Ok(Ok(_)) => {}
                    }
                }
            }
        })
    }
}

pub async fn probe_three_hops(prober: &dyn DiagnosticProber) -> DiagnosticsSnapshot {
    let gw_ip = prober.default_gateway();
    let timeout = Duration::from_secs(2);

    let gw_fut = async {
        match gw_ip {
            Some(ref ip) => match prober.ping_host(ip, timeout).await {
                Ok(ms) => HopLatency {
                    target: ip.clone(),
                    rtt_ms: Some(ms),
                    error: None,
                },
                Err(e) => HopLatency {
                    target: ip.clone(),
                    rtt_ms: None,
                    error: Some(e.to_string()),
                },
            },
            None => HopLatency {
                target: "none".into(),
                rtt_ms: None,
                error: Some("no default route".into()),
            },
        }
    };

    let wan_fut = async {
        match prober.ping_host("1.1.1.1", timeout).await {
            Ok(ms) => HopLatency {
                target: "1.1.1.1".into(),
                rtt_ms: Some(ms),
                error: None,
            },
            Err(_) => match prober.ping_host("8.8.8.8", timeout).await {
                Ok(ms) => HopLatency {
                    target: "8.8.8.8".into(),
                    rtt_ms: Some(ms),
                    error: None,
                },
                Err(e) => HopLatency {
                    target: "1.1.1.1".into(),
                    rtt_ms: None,
                    error: Some(e.to_string()),
                },
            },
        }
    };

    let dns_fut = async {
        match prober.probe_dns("cloudflare.com", timeout).await {
            Ok(ms) => HopLatency {
                target: "cloudflare.com".into(),
                rtt_ms: Some(ms),
                error: None,
            },
            Err(e) => HopLatency {
                target: "cloudflare.com".into(),
                rtt_ms: None,
                error: Some(e.to_string()),
            },
        }
    };

    let (gateway, wan, dns) = tokio::join!(gw_fut, wan_fut, dns_fut);
    let timestamp_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    DiagnosticsSnapshot {
        gateway,
        wan,
        dns,
        timestamp_unix,
    }
}

pub async fn run_bufferbloat_test(
    prober: Arc<dyn DiagnosticProber>,
    load_duration: Duration,
    sample_interval: Duration,
) -> Result<BufferbloatResult> {
    let ping_timeout = Duration::from_secs(2);
    let mut idle = Vec::new();
    for _ in 0..3 {
        if let Ok(ms) = prober.ping_host("1.1.1.1", ping_timeout).await {
            idle.push(ms);
        }
    }
    if idle.is_empty() {
        return Err(anyhow!("WAN unreachable (1.1.1.1) for idle baseline"));
    }

    let stop = Arc::new(AtomicBool::new(false));
    let mut workers = Vec::new();
    for _ in 0..4 {
        let p = Arc::clone(&prober);
        let s = Arc::clone(&stop);
        workers.push(tokio::spawn(async move {
            p.run_load_worker(s).await;
        }));
    }
    tokio::task::yield_now().await;

    let mut loaded = Vec::new();
    let deadline = Instant::now() + load_duration;
    while Instant::now() < deadline {
        if let Ok(ms) = prober.ping_host("1.1.1.1", ping_timeout).await {
            loaded.push(ms);
        }
        tokio::time::sleep(sample_interval).await;
    }

    stop.store(true, Ordering::Relaxed);
    for w in workers {
        let _ = w.await;
    }

    compute_bufferbloat_result(&idle, &loaded, load_duration.as_secs_f64())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockProber {
        load_active: AtomicBool,
    }

    impl DiagnosticProber for MockProber {
        fn default_gateway(&self) -> Option<String> {
            Some("192.168.1.1".into())
        }

        fn ping_host<'a>(
            &'a self,
            host: &'a str,
            _timeout: Duration,
        ) -> BoxFuture<'a, Result<f64>> {
            let loaded = self.load_active.load(Ordering::Relaxed);
            Box::pin(async move {
                if host == "192.168.1.1" {
                    Ok(1.5)
                } else if loaded {
                    Ok(42.0)
                } else {
                    Ok(12.0)
                }
            })
        }

        fn probe_dns<'a>(
            &'a self,
            _hostname: &'a str,
            _timeout: Duration,
        ) -> BoxFuture<'a, Result<f64>> {
            Box::pin(async { Ok(8.2) })
        }

        fn run_load_worker(&self, stop: Arc<AtomicBool>) -> BoxFuture<'_, ()> {
            self.load_active.store(true, Ordering::Relaxed);
            Box::pin(async move {
                while !stop.load(Ordering::Relaxed) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
        }
    }

    #[test]
    fn route_table_and_ping_parsing() {
        let route_table = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
wlan0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0";
        assert_eq!(
            parse_proc_net_route(route_table),
            Some(("wlan0".into(), "192.168.1.1".into()))
        );

        let iputils = "64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=14.8 ms";
        assert_eq!(parse_ping_rtt_ms(iputils), Some(14.8));

        let busybox = "64 bytes from 1.1.1.1: seq=0 ttl=57 time=9.250ms";
        assert_eq!(parse_ping_rtt_ms(busybox), Some(9.25));

        assert_eq!(grade_bufferbloat(3.0), "A+");
        assert_eq!(grade_bufferbloat(12.0), "A");
        assert_eq!(grade_bufferbloat(25.0), "B");
        assert_eq!(grade_bufferbloat(45.0), "C");
        assert_eq!(grade_bufferbloat(90.0), "D");
        assert_eq!(grade_bufferbloat(150.0), "F");
    }

    #[tokio::test]
    async fn three_hop_probe_and_bufferbloat_with_mock_prober() {
        let prober = Arc::new(MockProber {
            load_active: AtomicBool::new(false),
        });
        let snap = probe_three_hops(&*prober).await;
        assert_eq!(snap.gateway.rtt_ms, Some(1.5));
        assert_eq!(snap.wan.rtt_ms, Some(12.0));
        assert_eq!(snap.dns.rtt_ms, Some(8.2));

        let bloat = run_bufferbloat_test(
            prober,
            Duration::from_millis(80),
            Duration::from_millis(15),
        )
        .await
        .unwrap();
        assert_eq!(bloat.idle_avg_ms, 12.0);
        assert_eq!(bloat.loaded_avg_ms, 42.0);
        assert!((bloat.bloat_delta_ms - 30.0).abs() < 0.01);
        assert_eq!(bloat.grade, "C");
    }
}
