use crate::core::privilege::{PrivilegeError, PrivilegeManager};
use crate::core::snapshot::{FileDiff, RiskLevel, SnapshotStore, StateDiff, SysctlDiff};
use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use tokio::sync::Mutex;

pub const PERSISTENT_SYSCTL_PATH: &str = "/etc/sysctl.d/99-yanm.conf";
pub const WIFI_POWER_SAVE_KEY: &str = "wifi.power_save_off";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysctlMeta {
    pub key: String,
    pub name: String,
    pub description: String,
    pub recommended: String,
}

pub fn param_metadata(key: &str) -> SysctlMeta {
    let m = |name: &str, description: &str, recommended: &str| SysctlMeta {
        key: key.to_string(),
        name: name.to_string(),
        description: description.to_string(),
        recommended: recommended.to_string(),
    };
    match key {
        WIFI_POWER_SAVE_KEY => m(
            "Wi-Fi Power Save Off",
            "Disables 802.11 radio power-saving sleep via iw to prevent gaming ping spikes and jitter.",
            "true (Gaming) / false (Battery)",
        ),
        "net.core.default_qdisc" => m(
            "Default Packet Scheduler",
            "Queueing discipline controlling packet pacing and Bufferbloat under load.",
            "cake, fq_codel, fq",
        ),
        "net.ipv4.tcp_congestion_control" => m(
            "TCP Congestion Control",
            "Algorithm governing TCP send rate; BBR uses bottleneck bandwidth & RTT to minimize bloat.",
            "bbr, cubic",
        ),
        "net.core.netdev_max_backlog" => m(
            "NIC RX Queue Backlog",
            "Max packets queued on the input side when interface receives faster than kernel processes.",
            "4096 - 16384",
        ),
        "net.core.somaxconn" => m(
            "Socket Listen Backlog",
            "Upper limit on pending incoming connections queued for listen() sockets.",
            "4096 - 8192",
        ),
        "net.core.rmem_default" => m(
            "Default Socket Recv Buf",
            "Initial receive buffer size in bytes assigned to new network sockets.",
            "262144 - 1048576",
        ),
        "net.core.rmem_max" => m(
            "Max Socket Recv Buf",
            "Maximum receive socket buffer size in bytes allowed for autotuning high-speed links.",
            "16777216 (16 MiB)",
        ),
        "net.core.wmem_default" => m(
            "Default Socket Send Buf",
            "Initial send buffer size in bytes assigned to new network sockets.",
            "262144 - 1048576",
        ),
        "net.core.wmem_max" => m(
            "Max Socket Send Buf",
            "Maximum send socket buffer size in bytes allowed for high-bandwidth transfers.",
            "16777216 (16 MiB)",
        ),
        "net.ipv4.tcp_rmem" => m(
            "TCP Recv Window (min/def/max)",
            "TCP receive buffer autotuning bounds (bytes): min, initial default, and max ceiling.",
            "4096 131072 16777216",
        ),
        "net.ipv4.tcp_wmem" => m(
            "TCP Send Window (min/def/max)",
            "TCP send buffer autotuning bounds (bytes): min, initial default, and max ceiling.",
            "4096 65536 16777216",
        ),
        "net.ipv4.tcp_fastopen" => m(
            "TCP Fast Open (TFO)",
            "Enables sending data during initial SYN handshake; 3 enables both client & server.",
            "3 (Client + Server)",
        ),
        "net.ipv4.tcp_mtu_probing" => m(
            "TCP Path MTU Probing",
            "Probes path MTU when ICMP blackholes break normal packet-too-big discovery.",
            "1 (Enabled on blackhole)",
        ),
        "net.ipv4.tcp_slow_start_after_idle" => m(
            "Slow Start After Idle",
            "Reset congestion window after idle period; 0 keeps full speed on bursty connections.",
            "0 (Keep cwnd warm)",
        ),
        "net.ipv4.tcp_keepalive_time" => m(
            "Keepalive Idle Time",
            "Seconds an idle TCP connection waits before sending the first keepalive probe.",
            "60 - 600 (sec)",
        ),
        "net.ipv4.tcp_keepalive_intvl" => m(
            "Keepalive Probe Interval",
            "Seconds between unacknowledged TCP keepalive retries before dropping dead peers.",
            "10 - 30 (sec)",
        ),
        "net.ipv4.tcp_keepalive_probes" => m(
            "Keepalive Max Probes",
            "Number of failed keepalive probes before marking a connection broken.",
            "5 - 9",
        ),
        "net.ipv4.tcp_notsent_lowat" => m(
            "TCP Unsent Low-Water",
            "Max unsent bytes queued in socket send buffer; lower values cut interactive/bufferbloat lag.",
            "16384 (Gaming) / 131072",
        ),
        other => {
            let last = other.rsplit('.').next().unwrap_or(other);
            let friendly: String = last
                .split(['_', '-'])
                .filter(|w| !w.is_empty())
                .map(|w| {
                    let mut chars = w.chars();
                    match chars.next() {
                        Some(first) => {
                            let mut s = first.to_uppercase().to_string();
                            s.push_str(chars.as_str());
                            s
                        }
                        None => String::new(),
                    }
                })
                .collect::<Vec<_>>()
                .join(" ");
            let name = if friendly.is_empty() {
                other.to_string()
            } else {
                friendly
            };
            SysctlMeta {
                key: other.to_string(),
                name,
                description: "Custom Linux kernel network sysctl parameter (net.*).".to_string(),
                recommended: "Check kernel docs".to_string(),
            }
        }
    }
}

pub const STANDARD_SYSCTL_KEYS: &[&str] = &[
    "net.core.default_qdisc",
    "net.ipv4.tcp_congestion_control",
    "net.core.netdev_max_backlog",
    "net.core.somaxconn",
    "net.core.rmem_default",
    "net.core.rmem_max",
    "net.core.wmem_default",
    "net.core.wmem_max",
    "net.ipv4.tcp_rmem",
    "net.ipv4.tcp_wmem",
    "net.ipv4.tcp_fastopen",
    "net.ipv4.tcp_mtu_probing",
    "net.ipv4.tcp_slow_start_after_idle",
    "net.ipv4.tcp_keepalive_time",
    "net.ipv4.tcp_keepalive_intvl",
    "net.ipv4.tcp_keepalive_probes",
    "net.ipv4.tcp_notsent_lowat",
];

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomSysctlParam {
    pub key: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomTuningConfig {
    pub name: String,
    pub sysctl: Vec<CustomSysctlParam>,
    #[serde(default)]
    pub disable_wifi_power_save: bool,
}

impl CustomTuningConfig {
    pub fn from_preset(preset: OptimizerPreset) -> Self {
        let spec = preset.spec();
        Self {
            name: preset.display_name().to_string(),
            sysctl: spec
                .sysctl
                .into_iter()
                .map(|p| CustomSysctlParam {
                    key: p.key.to_string(),
                    value: p.value.to_string(),
                })
                .collect(),
            disable_wifi_power_save: spec.disable_wifi_power_save,
        }
    }

    pub fn from_live_system() -> Self {
        let sysctl = STANDARD_SYSCTL_KEYS
            .iter()
            .filter_map(|&k| {
                read_sysctl_key(k).map(|v| CustomSysctlParam {
                    key: k.to_string(),
                    value: v,
                })
            })
            .collect();
        Self {
            name: "Current Live Values".to_string(),
            sysctl,
            disable_wifi_power_save: false,
        }
    }
}

pub fn validate_sysctl_key(key: &str) -> std::result::Result<(), String> {
    if !key.starts_with("net.") || key.len() <= 4 {
        return Err(format!(
            "Refused sysctl key '{key}': only 'net.*' network sysctl keys are allowed"
        ));
    }
    if !key
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(format!("Refused sysctl key '{key}': invalid characters"));
    }
    Ok(())
}

pub fn validate_custom_tuning(cfg: &CustomTuningConfig) -> Result<()> {
    if cfg.sysctl.is_empty() {
        return Err(anyhow!("custom tuning has no sysctl parameters"));
    }
    for param in &cfg.sysctl {
        validate_sysctl_key(&param.key).map_err(|msg| anyhow!("{msg}"))?;
        if param.value.trim().is_empty() || param.value.contains('\n') || param.value.contains('\r')
        {
            return Err(anyhow!(
                "invalid value '{}' for sysctl '{}'",
                param.value,
                param.key
            ));
        }
    }
    Ok(())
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
    pub label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preset: Option<OptimizerPreset>,
    pub mode: ApplyMode,
    pub applied_sysctl: Vec<(String, String)>,
    pub wifi_power_save_disabled: bool,
    pub persistent_written: bool,
    pub warnings: Vec<String>,
}

impl OptimizerPreset {
    pub fn all() -> &'static [Self] {
        &[Self::GamingLowLatency, Self::HighThroughput, Self::CachyOs]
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
        tcp_fastopen: read_sysctl_key("net.ipv4.tcp_fastopen").unwrap_or_else(|| "unknown".into()),
        rmem_max: read_sysctl_key("net.core.rmem_max").unwrap_or_else(|| "unknown".into()),
        wmem_max: read_sysctl_key("net.core.wmem_max").unwrap_or_else(|| "unknown".into()),
        persistent_conf_exists: Path::new(PERSISTENT_SYSCTL_PATH).exists(),
    }
}

pub fn render_sysctl_conf_named(label: &str, id: &str, params: &[(String, String)]) -> String {
    let mut out = format!("# Generated by yanm — {label} ({id})\n");
    for (k, v) in params {
        out.push_str(&format!("{k} = {v}\n"));
    }
    out
}

pub fn render_sysctl_conf(preset: OptimizerPreset, params: &[(String, String)]) -> String {
    render_sysctl_conf_named(preset.display_name(), preset.id(), params)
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
    let cfg = CustomTuningConfig::from_preset(preset);
    apply_custom_tuning_with_paths(
        &cfg,
        Some(preset),
        mode,
        wifi_iface,
        persistent_path,
        privilege,
        snapshots,
    )
    .await
}

pub async fn apply_custom_tuning(
    cfg: &CustomTuningConfig,
    preset_hint: Option<OptimizerPreset>,
    mode: ApplyMode,
    wifi_iface: Option<&str>,
    privilege: &PrivilegeManager,
    snapshots: Option<&Mutex<SnapshotStore>>,
) -> Result<ApplyReport> {
    apply_custom_tuning_with_paths(
        cfg,
        preset_hint,
        mode,
        wifi_iface,
        Path::new(PERSISTENT_SYSCTL_PATH),
        privilege,
        snapshots,
    )
    .await
}

pub async fn apply_custom_tuning_with_paths(
    cfg: &CustomTuningConfig,
    preset_hint: Option<OptimizerPreset>,
    mode: ApplyMode,
    wifi_iface: Option<&str>,
    persistent_path: &Path,
    privilege: &PrivilegeManager,
    snapshots: Option<&Mutex<SnapshotStore>>,
) -> Result<ApplyReport> {
    validate_custom_tuning(cfg)?;

    let mut sysctl_diffs = Vec::new();
    let mut applied_sysctl = Vec::new();
    let mut warnings = Vec::new();

    let mut targets: Vec<(String, Option<String>, String)> = cfg
        .sysctl
        .iter()
        .map(|p| {
            (
                p.key.clone(),
                read_sysctl_key(&p.key),
                p.value.trim().to_string(),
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
    if cfg.disable_wifi_power_save
        && let Some(iface) = wifi_iface.filter(|s| !s.trim().is_empty())
    {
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

    let label = if cfg.name.trim().is_empty() {
        preset_hint
            .map(|p| p.display_name().to_string())
            .unwrap_or_else(|| "Custom".into())
    } else {
        cfg.name.clone()
    };
    let id = preset_hint.map(|p| p.id()).unwrap_or("custom");

    let mut file_diffs = Vec::new();
    let mut persistent_written = false;
    if mode == ApplyMode::Persistent {
        let rendered = render_sysctl_conf_named(&label, id, &applied_sysctl);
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
                format!("Optimizer: {label} ({mode_label})"),
                RiskLevel::Low,
                diff,
            )?;
        }
    }

    Ok(ApplyReport {
        label,
        preset: preset_hint,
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
                && owned_args
                    .iter()
                    .any(|a| a == "net.core.default_qdisc=cake");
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

        {
            let calls = runner.calls.lock().unwrap();
            assert_eq!(calls.iter().filter(|(prog, _)| prog == "sysctl").count(), 1);
            assert!(calls.iter().any(|(prog, args)| {
                prog == "iw" && args == &["dev", "wlan0", "set", "power_save", "off"]
            }));
        }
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

        {
            let calls = runner.calls.lock().unwrap();
            assert!(calls.iter().any(|(prog, _)| prog == "sh"));
        }

        let applier = SystemSnapshotApplier::new(Arc::clone(&pm));
        let undone = snapshots.lock().await.undo(&applier).await.unwrap();
        assert!(undone.is_some());
    }

    #[tokio::test]
    async fn custom_tuning_validation_and_apply_work() {
        let mut bad = CustomTuningConfig::from_preset(OptimizerPreset::GamingLowLatency);
        bad.sysctl.push(CustomSysctlParam {
            key: "kernel.hostname".into(),
            value: "bad".into(),
        });
        assert!(validate_custom_tuning(&bad).is_err());

        let mut custom = CustomTuningConfig::from_preset(OptimizerPreset::GamingLowLatency);
        custom.name = "My Custom Profile".into();
        custom.sysctl[0].value = "cake".into();
        custom.sysctl.push(CustomSysctlParam {
            key: "net.core.somaxconn".into(),
            value: "4096".into(),
        });

        let runner = Arc::new(MockOptRunner {
            fail_cake: true,
            ..Default::default()
        });
        let pm = Arc::new(PrivilegeManager::with_runner(
            Duration::from_secs(60),
            runner,
        ));
        pm.cache_password(Zeroizing::new("pw".into()));
        let snapshots = Mutex::new(SnapshotStore::in_memory(10));

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let fake_conf = std::env::temp_dir().join(format!("yanm-custom-{nanos}.conf"));

        let rep = apply_custom_tuning_with_paths(
            &custom,
            None,
            ApplyMode::Persistent,
            Some("wlan0"),
            &fake_conf,
            &pm,
            Some(&snapshots),
        )
        .await
        .unwrap();
        assert_eq!(rep.label, "My Custom Profile");
        assert!(rep.preset.is_none());
        assert!(rep.persistent_written);
        assert!(
            rep.applied_sysctl
                .iter()
                .any(|(k, v)| k == "net.core.somaxconn" && v == "4096")
        );
        let snap_guard = snapshots.lock().await;
        let snap_desc = &snap_guard.entries()[0].description;
        assert!(snap_desc.contains("My Custom Profile"));
    }

    #[test]
    fn param_metadata_covers_wifi_standard_and_custom_keys() {
        let wifi = param_metadata(WIFI_POWER_SAVE_KEY);
        assert_eq!(wifi.name, "Wi-Fi Power Save Off");
        assert!(!wifi.description.is_empty());

        for key in STANDARD_SYSCTL_KEYS {
            let meta = param_metadata(key);
            assert!(!meta.name.is_empty(), "missing name for {key}");
            assert!(!meta.description.is_empty(), "missing desc for {key}");
            assert!(
                !meta.recommended.is_empty(),
                "missing recommended for {key}"
            );
            assert_ne!(meta.name, *key);
        }

        let custom = param_metadata("net.ipv4.tcp_ecn");
        assert_eq!(custom.name, "Tcp Ecn");
        assert!(custom.description.contains("Custom Linux kernel"));
    }
}
