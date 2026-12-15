use crate::core::privilege::{PrivilegeError, PrivilegeManager};
use crate::core::snapshot::{FileDiff, RiskLevel, SnapshotStore, StateDiff, SysctlDiff};
use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use tokio::sync::Mutex;

pub const PERSISTENT_SYSCTL_PATH: &str = "/etc/sysctl.d/99-yanm.conf";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OptimizerPreset {
    GamingLowLatency,
    HighThroughput,
    CachyOs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApplyMode {
    Runtime,
    Persistent,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysctlParam {
    pub key: &'static str,
    pub value: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresetSpec {
    pub preset: OptimizerPreset,
    pub sysctl: Vec<SysctlParam>,
    pub disable_wifi_power_save: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TuningStatus {
    pub congestion_control: String,
    pub default_qdisc: String,
    pub tcp_fastopen: String,
    pub rmem_max: String,
    pub wmem_max: String,
    pub persistent_conf_exists: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyReport {
    pub preset: OptimizerPreset,
    pub mode: ApplyMode,
    pub applied_sysctl: Vec<(String, String)>,
    pub wifi_power_save_disabled: bool,
    pub persistent_written: bool,
    pub warnings: Vec<String>,
}

impl OptimizerPreset {
    pub fn all() -> &'static [Self] {
        &[
            Self::GamingLowLatency,
            Self::HighThroughput,
            Self::CachyOs,
        ]
    }

    pub fn id(self) -> &'static str {
        match self {
            Self::GamingLowLatency => "gaming",
            Self::HighThroughput => "throughput",
            Self::CachyOs => "cachyos",
        }
    }

    pub fn from_id(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "gaming" | "low-latency" | "gaming-low-latency" => Some(Self::GamingLowLatency),
            "throughput" | "high-throughput" => Some(Self::HighThroughput),
            "cachyos" | "cachy" => Some(Self::CachyOs),
            _ => None,
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::GamingLowLatency => "Gaming / Low-Latency",
            Self::HighThroughput => "High-Throughput",
            Self::CachyOs => "CachyOS Preset",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::GamingLowLatency => {
                "BBR + fq_codel, Wi-Fi power_save off, tight keepalive, low notsent_lowat"
            }
            Self::HighThroughput => {
                "BBR + fq, 16 MiB socket buffers, TCP Fast Open (=3), larger netdev backlog"
            }
            Self::CachyOs => {
                "CachyOS defaults: BBR + cake/fq_codel, tuned rmem/wmem, TFO=3, MTU probing"
            }
        }
    }

    pub fn spec(self) -> PresetSpec {
        let p = |key: &'static str, value: &'static str| SysctlParam { key, value };
        match self {
            Self::GamingLowLatency => PresetSpec {
                preset: self,
                sysctl: vec![
                    p("net.core.default_qdisc", "fq_codel"),
                    p("net.ipv4.tcp_congestion_control", "bbr"),
                    p("net.ipv4.tcp_keepalive_time", "60"),
                    p("net.ipv4.tcp_keepalive_intvl", "10"),
                    p("net.ipv4.tcp_keepalive_probes", "6"),
                    p("net.ipv4.tcp_notsent_lowat", "16384"),
                    p("net.ipv4.tcp_slow_start_after_idle", "0"),
                ],
                disable_wifi_power_save: true,
            },
            Self::HighThroughput => PresetSpec {
                preset: self,
                sysctl: vec![
                    p("net.core.default_qdisc", "fq"),
                    p("net.ipv4.tcp_congestion_control", "bbr"),
                    p("net.core.rmem_max", "16777216"),
                    p("net.core.wmem_max", "16777216"),
                    p("net.ipv4.tcp_rmem", "4096 131072 16777216"),
                    p("net.ipv4.tcp_wmem", "4096 65536 16777216"),
                    p("net.ipv4.tcp_fastopen", "3"),
                    p("net.core.netdev_max_backlog", "16384"),
                ],
                disable_wifi_power_save: false,
            },
            Self::CachyOs => PresetSpec {
                preset: self,
                sysctl: vec![
                    p("net.core.default_qdisc", "cake"),
                    p("net.ipv4.tcp_congestion_control", "bbr"),
                    p("net.core.netdev_max_backlog", "16384"),
                    p("net.core.somaxconn", "8192"),
                    p("net.core.rmem_default", "1048576"),
                    p("net.core.rmem_max", "16777216"),
                    p("net.core.wmem_default", "1048576"),
                    p("net.core.wmem_max", "16777216"),
                    p("net.ipv4.tcp_rmem", "4096 1048576 2097152"),
                    p("net.ipv4.tcp_wmem", "4096 65536 16777216"),
                    p("net.ipv4.tcp_fastopen", "3"),
                    p("net.ipv4.tcp_mtu_probing", "1"),
                    p("net.ipv4.tcp_slow_start_after_idle", "0"),
                ],
                disable_wifi_power_save: false,
            },
        }
    }
}

pub fn read_sysctl_key(key: &str) -> Option<String> {
    let rel = key.replace('.', "/");
    let path = Path::new("/proc/sys").join(rel);
    fs::read_to_string(path)
        .ok()
        .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
}

pub fn read_current_tuning_status() -> TuningStatus {
    TuningStatus {
        congestion_control: read_sysctl_key("net.ipv4.tcp_congestion_control")
            .unwrap_or_else(|| "unknown".into()),
        default_qdisc: read_sysctl_key("net.core.default_qdisc")
            .unwrap_or_else(|| "unknown".into()),
        tcp_fastopen: read_sysctl_key("net.ipv4.tcp_fastopen")
            .unwrap_or_else(|| "unknown".into()),
        rmem_max: read_sysctl_key("net.core.rmem_max").unwrap_or_else(|| "unknown".into()),
        wmem_max: read_sysctl_key("net.core.wmem_max").unwrap_or_else(|| "unknown".into()),
        persistent_conf_exists: Path::new(PERSISTENT_SYSCTL_PATH).exists(),
    }
}

pub fn render_sysctl_conf(preset: OptimizerPreset, params: &[(String, String)]) -> String {
    let mut out = format!(
        "# Generated by yanm — {} ({})\n",
        preset.display_name(),
        preset.id()
    );
    for (k, v) in params {
        out.push_str(&format!("{k} = {v}\n"));
    }
    out
}

pub async fn apply_preset(
    preset: OptimizerPreset,
    mode: ApplyMode,
    wifi_iface: Option<&str>,
    privilege: &PrivilegeManager,
    snapshots: Option<&Mutex<SnapshotStore>>,
) -> Result<ApplyReport> {
    apply_preset_with_paths(
        preset,
        mode,
        wifi_iface,
        Path::new(PERSISTENT_SYSCTL_PATH),
        privilege,
        snapshots,
    )
    .await
}

pub async fn apply_preset_with_paths(
    preset: OptimizerPreset,
    mode: ApplyMode,
    wifi_iface: Option<&str>,
    persistent_path: &Path,
    privilege: &PrivilegeManager,
    snapshots: Option<&Mutex<SnapshotStore>>,
) -> Result<ApplyReport> {
    let spec = preset.spec();
    let mut sysctl_diffs = Vec::new();
    let mut applied_sysctl = Vec::new();
    let mut warnings = Vec::new();

    let mut targets: Vec<(String, Option<String>, String)> = spec
        .sysctl
        .iter()
        .map(|p| {
            (
                p.key.to_string(),
                read_sysctl_key(p.key),
                p.value.to_string(),
            )
        })
        .collect();

    if !targets.is_empty() {
        let exec_batch = |items: &[(String, Option<String>, String)]| {
            let mut kv_args: Vec<String> = Vec::with_capacity(items.len());
            for (k, _, v) in items {
                kv_args.push(format!("{k}={v}"));
            }
            kv_args
        };

        let kv_args = exec_batch(&targets);
        let mut arg_refs: Vec<&str> = Vec::with_capacity(kv_args.len() + 1);
        arg_refs.push("-w");
        arg_refs.extend(kv_args.iter().map(String::as_str));

        match privilege.execute("sysctl", &arg_refs).await {
            Ok(_) => {}
            Err(e @ (PrivilegeError::AuthRequired | PrivilegeError::AuthFailed(_))) => {
                return Err(anyhow::Error::new(e));
            }
            Err(PrivilegeError::CommandFailed { stderr, .. })
                if targets
                    .iter()
                    .any(|(k, _, v)| k == "net.core.default_qdisc" && v == "cake") =>
            {
                // Fallback to fq_codel when sch_cake module is unavailable on the kernel
                for (k, _, v) in &mut targets {
                    if k == "net.core.default_qdisc" && v == "cake" {
                        *v = "fq_codel".to_string();
                    }
                }
                warnings.push(format!(
                    "cake qdisc unavailable ({}), fell back to fq_codel",
                    stderr.trim()
                ));
                let retry_kv = exec_batch(&targets);
                let mut retry_refs: Vec<&str> = Vec::with_capacity(retry_kv.len() + 1);
                retry_refs.push("-w");
                retry_refs.extend(retry_kv.iter().map(String::as_str));
                privilege
                    .execute("sysctl", &retry_refs)
                    .await
                    .map_err(|e| match e {
                        PrivilegeError::AuthRequired | PrivilegeError::AuthFailed(_) => {
                            anyhow::Error::new(e)
                        }
                        other => anyhow!("failed applying sysctl batch: {other}"),
                    })?;
            }
            Err(e) => {
                return Err(anyhow!("failed applying sysctl batch: {e}"));
            }
        }
    }

    for (key, before, value) in targets {
        applied_sysctl.push((key.clone(), value.clone()));
        sysctl_diffs.push(SysctlDiff {
            key,
            before,
            after: Some(value),
        });
    }

    let mut wifi_power_save_disabled = false;
    if spec.disable_wifi_power_save {
        if let Some(iface) = wifi_iface.filter(|s| !s.trim().is_empty()) {
            match privilege
                .execute("iw", &["dev", iface, "set", "power_save", "off"])
                .await
            {
                Ok(_) => {
                    wifi_power_save_disabled = true;
                }
                Err(e @ (PrivilegeError::AuthRequired | PrivilegeError::AuthFailed(_))) => {
                    return Err(anyhow::Error::new(e));
                }
                Err(e) => {
                    warnings.push(format!("iw power_save off skipped on {iface}: {e}"));
                }
            }
        }
    }

    let mut file_diffs = Vec::new();
    let mut persistent_written = false;
    if mode == ApplyMode::Persistent {
        let rendered = render_sysctl_conf(preset, &applied_sysctl);
        let before_file = fs::read_to_string(persistent_path).ok();
        privilege
            .write_root_file_atomic(persistent_path, &rendered)
            .await
            .map_err(anyhow::Error::new)?;
        persistent_written = true;
        file_diffs.push(FileDiff {
            path: persistent_path.to_string_lossy().into_owned(),
            before: before_file,
            after: Some(rendered),
        });
    }

    if let Some(store_mutex) = snapshots {
        let diff = StateDiff {
            sysctl: sysctl_diffs,
            files: file_diffs,
            ..Default::default()
        };
        if !diff.is_empty() {
            let mode_label = match mode {
                ApplyMode::Runtime => "runtime",
                ApplyMode::Persistent => "persistent",
            };
            let mut guard = store_mutex.lock().await;
            guard.record(
                format!("Optimizer: {} ({mode_label})", preset.display_name()),
                RiskLevel::Low,
                diff,
            )?;
        }
    }

    Ok(ApplyReport {
        preset,
        mode,
        applied_sysctl,
        wifi_power_save_disabled,
        persistent_written,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::privilege::{BoxFuture as PrivFuture, CommandOutput, PrivilegedRunner};
    use crate::core::snapshot::SystemSnapshotApplier;
    use std::sync::{Arc, Mutex as StdMutex};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use zeroize::Zeroizing;

    #[derive(Default)]
    struct MockOptRunner {
        fail_cake: bool,
        calls: StdMutex<Vec<(String, Vec<String>)>>,
    }

    impl PrivilegedRunner for MockOptRunner {
        fn is_root(&self) -> bool {
            false
        }

        fn run_direct<'a>(
            &'a self,
            program: &'a str,
            args: &'a [&'a str],
        ) -> PrivFuture<'a, std::result::Result<CommandOutput, PrivilegeError>> {
            self.run_sudo("", program, args)
        }

        fn run_sudo<'a>(
            &'a self,
            _password: &'a str,
            program: &'a str,
            args: &'a [&'a str],
        ) -> PrivFuture<'a, std::result::Result<CommandOutput, PrivilegeError>> {
            let owned_args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
            self.calls
                .lock()
                .unwrap()
                .push((program.to_string(), owned_args.clone()));

            let fail_cake = self.fail_cake
                && program == "sysctl"
                && owned_args.iter().any(|a| a == "net.core.default_qdisc=cake");
            Box::pin(async move {
                if fail_cake {
                    Err(PrivilegeError::CommandFailed {
                        code: 255,
                        stderr: "sysctl: setting key \"net.core.default_qdisc\": No such file"
                            .into(),
                    })
                } else {
                    Ok(CommandOutput {
                        status_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    })
                }
            })
        }
    }

    #[test]
    fn preset_ids_and_conf_rendering() {
        for preset in OptimizerPreset::all() {
            assert_eq!(OptimizerPreset::from_id(preset.id()), Some(*preset));
            let spec = preset.spec();
            assert!(!spec.sysctl.is_empty());
            let pairs: Vec<(String, String)> = spec
                .sysctl
                .iter()
                .map(|p| (p.key.to_string(), p.value.to_string()))
                .collect();
            let conf = render_sysctl_conf(*preset, &pairs);
            assert!(conf.contains("net.ipv4.tcp_congestion_control = bbr"));
        }
    }

    #[tokio::test]
    async fn gaming_runtime_apply_runs_sysctl_and_iw_and_records_snapshot() {
        let runner = Arc::new(MockOptRunner::default());
        let pm = PrivilegeManager::with_runner(Duration::from_secs(60), runner.clone());
        pm.cache_password(Zeroizing::new("pw".into()));
        let snapshots = Mutex::new(SnapshotStore::in_memory(10));

        let report = apply_preset(
            OptimizerPreset::GamingLowLatency,
            ApplyMode::Runtime,
            Some("wlan0"),
            &pm,
            Some(&snapshots),
        )
        .await
        .unwrap();

        assert!(report.wifi_power_save_disabled);
        assert!(!report.persistent_written);
        assert_eq!(report.applied_sysctl.len(), 7);

        let calls = runner.calls.lock().unwrap();
        assert_eq!(
            calls.iter().filter(|(prog, _)| prog == "sysctl").count(),
            1
        );
        assert!(calls.iter().any(|(prog, args)| {
            prog == "iw" && args == &["dev", "wlan0", "set", "power_save", "off"]
        }));
        assert_eq!(snapshots.lock().await.entries().len(), 1);
    }

    #[tokio::test]
    async fn cachyos_persistent_falls_back_from_cake_and_undoes() {
        let runner = Arc::new(MockOptRunner {
            fail_cake: true,
            ..Default::default()
        });
        let pm = Arc::new(PrivilegeManager::with_runner(
            Duration::from_secs(60),
            runner.clone(),
        ));
        pm.cache_password(Zeroizing::new("pw".into()));
        let snapshots = Mutex::new(SnapshotStore::in_memory(10));

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let fake_conf = std::env::temp_dir().join(format!("yanm-99-test-{nanos}.conf"));

        let report = apply_preset_with_paths(
            OptimizerPreset::CachyOs,
            ApplyMode::Persistent,
            None,
            &fake_conf,
            &pm,
            Some(&snapshots),
        )
        .await
        .unwrap();

        assert!(report.persistent_written);
        assert_eq!(report.warnings.len(), 1);
        assert!(
            report
                .applied_sysctl
                .iter()
                .any(|(k, v)| k == "net.core.default_qdisc" && v == "fq_codel")
        );

        let calls = runner.calls.lock().unwrap();
        assert!(calls.iter().any(|(prog, _)| prog == "sh"));
        drop(calls);

        let applier = SystemSnapshotApplier::new(Arc::clone(&pm));
        let undone = snapshots.lock().await.undo(&applier).await.unwrap();
        assert!(undone.is_some());
    }
}
