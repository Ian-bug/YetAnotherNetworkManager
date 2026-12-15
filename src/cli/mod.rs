use crate::core::diagnostics::{
    DiagnosticProber, DiagnosticsSnapshot, SystemDiagnosticProber, detect_default_gateway,
    detect_default_route_interface, probe_three_hops,
};
use crate::core::nm_dbus::{
    AccessPoint, NetworkBackend, WifiSecurity, render_qr_lines, wifi_qr_payload,
};
use crate::core::optimizer::{TuningStatus, read_current_tuning_status};
use crate::core::privilege::{
    DEFAULT_TTL, PrivilegeError, PrivilegeManager, is_polkit_desktop_available,
};
use crate::core::profile::ProfileStore;
use crate::core::snapshot::{
    DEFAULT_MAX_ENTRIES, SnapshotApplier, SnapshotEntry, SnapshotStore, SystemSnapshotApplier,
    default_db_path,
};
use anyhow::{Result, anyhow};
use clap::Subcommand;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use serde::Serialize;
use std::io::{IsTerminal, Write};
use std::sync::Arc;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

#[derive(Debug, Subcommand)]
pub enum CliCommand {
    /// Manage and apply portable network/optimizer profiles
    Profile {
        #[command(subcommand)]
        cmd: ProfileCmd,
    },
    /// Undo the latest network/sysctl snapshot
    Undo {
        #[arg(long)]
        json: bool,
    },
    /// Redo a previously undone snapshot
    Redo {
        #[arg(long)]
        json: bool,
    },
    /// Wi-Fi utilities (QR code export)
    Wifi {
        #[command(subcommand)]
        cmd: WifiCmd,
    },
    /// Show current network, optimizer, diagnostics, and snapshot status
    Status {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ProfileCmd {
    /// Apply a saved profile by name
    Apply {
        name: String,
        #[arg(long)]
        json: bool,
    },
    /// List available portable profiles
    List {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum WifiCmd {
    /// Render terminal QR code for active or specified Wi-Fi SSID
    Qr {
        #[arg(long)]
        ssid: Option<String>,
        #[arg(long)]
        ascii: bool,
    },
}

pub struct CliContext {
    pub backend: Option<Arc<dyn NetworkBackend>>,
    pub privilege: Arc<PrivilegeManager>,
    pub snapshots: Arc<Mutex<SnapshotStore>>,
    pub applier: Arc<dyn SnapshotApplier>,
    pub profile_store: ProfileStore,
    pub prober: Arc<dyn DiagnosticProber>,
    pub password_prompter: Option<Arc<dyn Fn() -> Result<Zeroizing<String>> + Send + Sync>>,
}

impl CliContext {
    pub fn live(backend: Option<Arc<dyn NetworkBackend>>) -> Self {
        Self::live_with_privilege(backend, PrivilegeManager::new(DEFAULT_TTL))
    }

    pub fn live_mcp(backend: Option<Arc<dyn NetworkBackend>>) -> Self {
        Self::live_with_privilege(
            backend,
            PrivilegeManager::new(DEFAULT_TTL).with_polkit_fallback(is_polkit_desktop_available()),
        )
    }

    fn live_with_privilege(
        backend: Option<Arc<dyn NetworkBackend>>,
        privilege_mgr: PrivilegeManager,
    ) -> Self {
        let store = SnapshotStore::open(default_db_path(), DEFAULT_MAX_ENTRIES)
            .unwrap_or_else(|_| SnapshotStore::in_memory(DEFAULT_MAX_ENTRIES));
        let privilege = Arc::new(privilege_mgr);
        let applier: Arc<dyn SnapshotApplier> =
            Arc::new(SystemSnapshotApplier::new(Arc::clone(&privilege)));
        Self {
            backend,
            privilege,
            snapshots: Arc::new(Mutex::new(store)),
            applier,
            profile_store: ProfileStore::default_store(),
            prober: Arc::new(SystemDiagnosticProber),
            password_prompter: None,
        }
    }
}

#[derive(Debug, Serialize)]
struct SnapshotSummary {
    count: usize,
    cursor: usize,
    can_undo: bool,
    can_redo: bool,
}

#[derive(Debug, Serialize)]
struct ConnectedWifiSummary {
    ssid: String,
    bssid: String,
    dbm: i32,
    security: WifiSecurity,
}

#[derive(Debug, Serialize)]
struct StatusOutput {
    default_interface: Option<String>,
    default_gateway: Option<String>,
    connected_wifi: Option<ConnectedWifiSummary>,
    portal_url: Option<String>,
    tuning: TuningStatus,
    diagnostics: DiagnosticsSnapshot,
    snapshots: SnapshotSummary,
}

#[derive(Debug, Serialize)]
struct UndoRedoOutput {
    action: &'static str,
    applied: bool,
    entry: Option<SnapshotEntry>,
}

pub fn map_privilege_hint(err: anyhow::Error) -> anyhow::Error {
    if matches!(
        err.downcast_ref::<PrivilegeError>(),
        Some(PrivilegeError::AuthRequired | PrivilegeError::AuthFailed(_))
    ) {
        anyhow!("privileged operation requires root; rerun with sudo yanm ...")
    } else {
        err
    }
}

fn read_password_from_tty(prompt: &str) -> Result<Zeroizing<String>> {
    struct RawModeGuard;
    impl Drop for RawModeGuard {
        fn drop(&mut self) {
            let _ = disable_raw_mode();
        }
    }

    let mut stderr = std::io::stderr();
    stderr.write_all(prompt.as_bytes())?;
    stderr.flush()?;

    enable_raw_mode()?;
    let _guard = RawModeGuard;

    let mut pw = Zeroizing::new(String::new());
    loop {
        if let Event::Key(key) = event::read()? {
            if key.kind == KeyEventKind::Release {
                continue;
            }
            if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
                drop(_guard);
                let _ = stderr.write_all(b"\r\n");
                let _ = stderr.flush();
                return Err(anyhow!("cancelled by user"));
            }
            match key.code {
                KeyCode::Enter => {
                    drop(_guard);
                    let _ = stderr.write_all(b"\r\n");
                    let _ = stderr.flush();
                    return Ok(pw);
                }
                KeyCode::Esc => {
                    drop(_guard);
                    let _ = stderr.write_all(b"\r\n");
                    let _ = stderr.flush();
                    return Err(anyhow!("cancelled by user"));
                }
                KeyCode::Backspace => {
                    pw.pop();
                }
                KeyCode::Char(c) => {
                    pw.push(c);
                }
                _ => {}
            }
        }
    }
}

async fn authenticate_cli_sudo(err: anyhow::Error, ctx: &CliContext) -> Result<bool> {
    if !matches!(
        err.downcast_ref::<PrivilegeError>(),
        Some(PrivilegeError::AuthRequired | PrivilegeError::AuthFailed(_))
    ) {
        return Err(err);
    }

    for _ in 0..3 {
        let pw = if let Some(prompter) = &ctx.password_prompter {
            prompter()?
        } else if std::io::stdin().is_terminal() {
            read_password_from_tty("[sudo] password for yanm: ")?
        } else {
            return Err(map_privilege_hint(err));
        };

        match ctx.privilege.verify_and_cache(pw).await {
            Ok(()) => return Ok(true),
            Err(PrivilegeError::AuthFailed(_)) => {
                let mut stderr = std::io::stderr();
                let _ = stderr.write_all(b"Sorry, try again.\n");
                let _ = stderr.flush();
            }
            Err(other) => return Err(anyhow::Error::new(other)),
        }
    }

    Err(anyhow!("sudo: 3 incorrect password attempts"))
}

pub async fn execute(cmd: CliCommand, global_ascii: bool, ctx: &CliContext) -> Result<String> {
    match cmd {
        CliCommand::Profile { cmd } => match cmd {
            ProfileCmd::List { json } => {
                let list = ctx.profile_store.list()?;
                if json {
                    return Ok(serde_json::to_string_pretty(&list)?);
                }
                if list.is_empty() {
                    return Ok(format!(
                        "No profiles found in {}",
                        ctx.profile_store.dir().display()
                    ));
                }
                let lines: Vec<String> = list
                    .into_iter()
                    .map(|p| {
                        let preset = p.optimizer_preset.map(|o| o.id()).unwrap_or("-");
                        let ssid = p.ssid.as_deref().unwrap_or("-");
                        format!(
                            "{:<24} type={:<16} ssid={:<20} preset={preset}",
                            p.name, p.connection_type, ssid
                        )
                    })
                    .collect();
                Ok(lines.join("\n"))
            }
            ProfileCmd::Apply { name, json } => {
                let res = match ctx
                    .profile_store
                    .apply_profile(
                        &name,
                        ctx.backend.as_deref(),
                        &ctx.privilege,
                        Some(&ctx.snapshots),
                    )
                    .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        authenticate_cli_sudo(e, ctx).await?;
                        ctx.profile_store
                            .apply_profile(
                                &name,
                                ctx.backend.as_deref(),
                                &ctx.privilege,
                                Some(&ctx.snapshots),
                            )
                            .await
                            .map_err(map_privilege_hint)?
                    }
                };
                if json {
                    return Ok(serde_json::to_string_pretty(&res)?);
                }
                Ok(format!(
                    "Applied profile '{}' (optimizer={}, wifi_activated={})",
                    res.profile_name,
                    res.optimizer_report.is_some(),
                    res.nm_activated
                ))
            }
        },
        CliCommand::Undo { json } => {
            let entry = {
                let mut guard = ctx.snapshots.lock().await;
                guard.undo(&*ctx.applier).await
            };
            let entry = match entry {
                Ok(e) => e,
                Err(err) => {
                    authenticate_cli_sudo(err, ctx).await?;
                    let mut guard = ctx.snapshots.lock().await;
                    guard
                        .undo(&*ctx.applier)
                        .await
                        .map_err(map_privilege_hint)?
                }
            };
            if json {
                return Ok(serde_json::to_string_pretty(&UndoRedoOutput {
                    action: "undo",
                    applied: entry.is_some(),
                    entry,
                })?);
            }
            match entry {
                Some(e) => Ok(format!("Undid snapshot #{}: {}", e.id, e.description)),
                None => Ok("Nothing to undo".into()),
            }
        }
        CliCommand::Redo { json } => {
            let entry = {
                let mut guard = ctx.snapshots.lock().await;
                guard.redo(&*ctx.applier).await
            };
            let entry = match entry {
                Ok(e) => e,
                Err(err) => {
                    authenticate_cli_sudo(err, ctx).await?;
                    let mut guard = ctx.snapshots.lock().await;
                    guard
                        .redo(&*ctx.applier)
                        .await
                        .map_err(map_privilege_hint)?
                }
            };
            if json {
                return Ok(serde_json::to_string_pretty(&UndoRedoOutput {
                    action: "redo",
                    applied: entry.is_some(),
                    entry,
                })?);
            }
            match entry {
                Some(e) => Ok(format!("Redid snapshot #{}: {}", e.id, e.description)),
                None => Ok("Nothing to redo".into()),
            }
        }
        CliCommand::Wifi { cmd } => match cmd {
            WifiCmd::Qr { ssid, ascii } => {
                let use_ascii = ascii || global_ascii;
                let aps: Vec<AccessPoint> = if let Some(b) = &ctx.backend {
                    b.scan_wifi().await.unwrap_or_default()
                } else {
                    Vec::new()
                };

                let (target_ssid, sec, hidden) = if let Some(req_ssid) = ssid {
                    if let Some(ap) = aps.iter().find(|a| a.ssid == req_ssid) {
                        (ap.ssid.clone(), ap.security, ap.hidden)
                    } else {
                        (req_ssid, WifiSecurity::Wpa2, false)
                    }
                } else if let Some(ap) = aps.into_iter().find(|a| a.connected) {
                    (ap.ssid, ap.security, ap.hidden)
                } else {
                    return Err(anyhow!(
                        "no connected Wi-Fi AP found; specify --ssid <SSID>"
                    ));
                };

                let psk = if sec.requires_password() {
                    if let Some(b) = &ctx.backend {
                        b.get_wifi_psk(&target_ssid).await.ok().flatten()
                    } else {
                        None
                    }
                } else {
                    None
                };

                let payload = wifi_qr_payload(
                    &target_ssid,
                    sec,
                    psk.as_deref().map(String::as_str),
                    hidden,
                );
                let lines = render_qr_lines(&payload, use_ascii)?;
                Ok(format!(
                    "{}\nSSID: {} ({})\nPayload: {}",
                    lines.join("\n"),
                    target_ssid,
                    sec.label(),
                    payload
                ))
            }
        },
        CliCommand::Status { json } => {
            let (connected_wifi, portal_url) = if let Some(b) = &ctx.backend {
                let aps = b.scan_wifi().await.unwrap_or_default();
                let conn = aps
                    .into_iter()
                    .find(|a| a.connected)
                    .map(|a| ConnectedWifiSummary {
                        ssid: a.ssid,
                        bssid: a.bssid,
                        dbm: a.dbm,
                        security: a.security,
                    });
                let portal = b.check_portal().await.ok().flatten();
                (conn, portal)
            } else {
                (None, None)
            };

            let diagnostics = probe_three_hops(&*ctx.prober).await;
            let guard = ctx.snapshots.lock().await;
            let status = StatusOutput {
                default_interface: detect_default_route_interface(),
                default_gateway: detect_default_gateway(),
                connected_wifi,
                portal_url,
                tuning: read_current_tuning_status(),
                diagnostics,
                snapshots: SnapshotSummary {
                    count: guard.entries().len(),
                    cursor: guard.cursor(),
                    can_undo: guard.can_undo(),
                    can_redo: guard.can_redo(),
                },
            };

            if json {
                return Ok(serde_json::to_string_pretty(&status)?);
            }

            let wifi_str = status
                .connected_wifi
                .as_ref()
                .map(|w| format!("{} ({} dBm)", w.ssid, w.dbm))
                .unwrap_or_else(|| "none".into());
            let gw_ms = status
                .diagnostics
                .gateway
                .rtt_ms
                .map(|v| format!("{v:.1}ms"))
                .unwrap_or_else(|| "--".into());
            let wan_ms = status
                .diagnostics
                .wan
                .rtt_ms
                .map(|v| format!("{v:.1}ms"))
                .unwrap_or_else(|| "--".into());
            let dns_ms = status
                .diagnostics
                .dns
                .rtt_ms
                .map(|v| format!("{v:.1}ms"))
                .unwrap_or_else(|| "--".into());

            Ok(format!(
                "iface={} gw={} wifi={}\ncc={} qdisc={} tfo={}\nhops: GW={gw_ms} WAN={wan_ms} DNS={dns_ms}\nsnapshots: {}/{}",
                status.default_interface.as_deref().unwrap_or("-"),
                status.default_gateway.as_deref().unwrap_or("-"),
                wifi_str,
                status.tuning.congestion_control,
                status.tuning.default_qdisc,
                status.tuning.tcp_fastopen,
                status.snapshots.cursor,
                status.snapshots.count,
            ))
        }
    }
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use super::*;
    use crate::core::diagnostics::BoxFuture as DiagFuture;
    use crate::core::nm_dbus::BoxFuture as NmFuture;
    use crate::core::privilege::{BoxFuture as PrivFuture, CommandOutput, PrivilegedRunner};
    use std::path::PathBuf;
    use std::sync::Mutex as StdMutex;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    pub struct TempDirGuard(pub PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    pub fn temp_dir(label: &str) -> TempDirGuard {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        TempDirGuard(
            std::env::temp_dir().join(format!("yanm-cli-{label}-{}-{nanos}", std::process::id())),
        )
    }

    pub struct MockBackend {
        pub aps: Vec<AccessPoint>,
        pub connected_calls: StdMutex<Vec<String>>,
    }

    impl NetworkBackend for MockBackend {
        fn scan_wifi(&self) -> NmFuture<'_, Result<Vec<AccessPoint>>> {
            let list = self.aps.clone();
            Box::pin(async move { Ok(list) })
        }

        fn connect_wifi<'a>(
            &'a self,
            ap: &'a AccessPoint,
            _password: Option<&'a str>,
        ) -> NmFuture<'a, Result<()>> {
            self.connected_calls.lock().unwrap().push(ap.ssid.clone());
            Box::pin(async { Ok(()) })
        }

        fn disconnect_wifi<'a>(&'a self, _ap: &'a AccessPoint) -> NmFuture<'a, Result<()>> {
            Box::pin(async { Ok(()) })
        }

        fn check_portal(&self) -> NmFuture<'_, Result<Option<String>>> {
            Box::pin(async { Ok(None) })
        }

        fn get_wifi_psk<'a>(
            &'a self,
            ssid: &'a str,
        ) -> NmFuture<'a, Result<Option<zeroize::Zeroizing<String>>>> {
            let psk = (ssid == "Office5G").then(|| zeroize::Zeroizing::new("pass1234".into()));
            Box::pin(async move { Ok(psk) })
        }
    }

    pub struct MockRunner;
    impl PrivilegedRunner for MockRunner {
        fn is_root(&self) -> bool {
            false
        }
        fn run_direct<'a>(
            &'a self,
            _p: &'a str,
            _a: &'a [&'a str],
        ) -> PrivFuture<'a, std::result::Result<CommandOutput, PrivilegeError>> {
            Box::pin(async {
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            })
        }
        fn run_sudo<'a>(
            &'a self,
            _pw: &'a str,
            _p: &'a str,
            _a: &'a [&'a str],
        ) -> PrivFuture<'a, std::result::Result<CommandOutput, PrivilegeError>> {
            Box::pin(async {
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            })
        }
    }

    pub struct MockProber;
    impl DiagnosticProber for MockProber {
        fn default_gateway(&self) -> Option<String> {
            Some("192.168.1.1".into())
        }
        fn ping_host<'a>(
            &'a self,
            _host: &'a str,
            _timeout: Duration,
        ) -> DiagFuture<'a, Result<f64>> {
            Box::pin(async { Ok(10.0) })
        }
        fn probe_dns<'a>(
            &'a self,
            _hostname: &'a str,
            _timeout: Duration,
        ) -> DiagFuture<'a, Result<f64>> {
            Box::pin(async { Ok(5.0) })
        }
        fn run_load_worker(&self, _stop: Arc<std::sync::atomic::AtomicBool>) -> DiagFuture<'_, ()> {
            Box::pin(async {})
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_helpers::*;
    use super::*;
    use crate::core::optimizer::{ApplyMode, OptimizerPreset};
    use crate::core::profile::YanmProfile;
    use std::sync::Mutex as StdMutex;
    use std::time::Duration;
    use zeroize::Zeroizing;

    fn mock_ctx(dir: &TempDirGuard) -> (CliContext, Arc<MockBackend>) {
        let backend = Arc::new(MockBackend {
            aps: vec![AccessPoint {
                ssid: "Office5G".into(),
                bssid: "00:11:22:33:44:55".into(),
                strength: 85,
                dbm: -40,
                frequency: 5180,
                security: WifiSecurity::Wpa2,
                connected: true,
                saved: true,
                hidden: false,
                ap_path: "/ap/1".into(),
                device_path: "/dev/wlan0".into(),
                active_conn_path: Some("/active/1".into()),
            }],
            connected_calls: StdMutex::new(Vec::new()),
        });
        let priv_mgr = Arc::new(PrivilegeManager::with_runner(
            Duration::from_secs(60),
            Arc::new(MockRunner),
        ));
        priv_mgr.cache_password(Zeroizing::new("pw".into()));
        let applier: Arc<dyn SnapshotApplier> =
            Arc::new(SystemSnapshotApplier::new(Arc::clone(&priv_mgr)));
        let ctx = CliContext {
            backend: Some(backend.clone()),
            privilege: priv_mgr,
            snapshots: Arc::new(Mutex::new(SnapshotStore::in_memory(20))),
            applier,
            profile_store: ProfileStore::new(dir.0.clone()),
            prober: Arc::new(MockProber),
            password_prompter: None,
        };
        (ctx, backend)
    }

    #[tokio::test]
    async fn cli_status_profile_undo_redo_and_qr_work() {
        let dir = temp_dir("all");
        let (ctx, backend) = mock_ctx(&dir);

        ctx.profile_store
            .save(
                &YanmProfile {
                    name: "gaming".into(),
                    source: "user".into(),
                    nm_uuid: None,
                    connection_type: "802-11-wireless".into(),
                    ssid: Some("Office5G".into()),
                    interface: Some("wlan0".into()),
                    ipv4_method: Some("auto".into()),
                    static_ip: None,
                    gateway: None,
                    dns: vec![],
                    optimizer_preset: Some(OptimizerPreset::GamingLowLatency),
                    optimizer_mode: Some(ApplyMode::Runtime),
                },
                true,
            )
            .unwrap();

        let status_json = execute(CliCommand::Status { json: true }, false, &ctx)
            .await
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&status_json).unwrap();
        assert_eq!(parsed["connected_wifi"]["ssid"], "Office5G");
        assert_eq!(parsed["diagnostics"]["wan"]["rtt_ms"], 10.0);

        let apply_out = execute(
            CliCommand::Profile {
                cmd: ProfileCmd::Apply {
                    name: "gaming".into(),
                    json: true,
                },
            },
            false,
            &ctx,
        )
        .await
        .unwrap();
        let apply_val: serde_json::Value = serde_json::from_str(&apply_out).unwrap();
        assert_eq!(apply_val["nm_activated"], true);
        assert_eq!(*backend.connected_calls.lock().unwrap(), vec!["Office5G"]);

        let undo_out = execute(CliCommand::Undo { json: true }, false, &ctx)
            .await
            .unwrap();
        let undo_val: serde_json::Value = serde_json::from_str(&undo_out).unwrap();
        assert_eq!(undo_val["applied"], true);

        let redo_out = execute(CliCommand::Redo { json: true }, false, &ctx)
            .await
            .unwrap();
        let redo_val: serde_json::Value = serde_json::from_str(&redo_out).unwrap();
        assert_eq!(redo_val["applied"], true);

        let qr_ascii = execute(
            CliCommand::Wifi {
                cmd: WifiCmd::Qr {
                    ssid: None,
                    ascii: true,
                },
            },
            false,
            &ctx,
        )
        .await
        .unwrap();
        assert!(qr_ascii.contains("WIFI:T:WPA;S:Office5G;P:pass1234;;"));
        assert!(qr_ascii.contains("##"));
    }

    #[tokio::test]
    async fn cli_prompts_sudo_password_like_yay_without_polkit() {
        use crate::core::privilege::{BoxFuture as PrivFuture, CommandOutput, PrivilegedRunner};
        use crate::core::snapshot::{RiskLevel, StateDiff, SysctlDiff};
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingRunner {
            sudo_calls: AtomicUsize,
            pkexec_calls: AtomicUsize,
        }
        impl PrivilegedRunner for CountingRunner {
            fn is_root(&self) -> bool {
                false
            }
            fn run_direct<'a>(
                &'a self,
                _p: &'a str,
                _a: &'a [&'a str],
            ) -> PrivFuture<'a, std::result::Result<CommandOutput, PrivilegeError>> {
                Box::pin(async { unreachable!() })
            }
            fn run_sudo<'a>(
                &'a self,
                pw: &'a str,
                _p: &'a str,
                _a: &'a [&'a str],
            ) -> PrivFuture<'a, std::result::Result<CommandOutput, PrivilegeError>> {
                self.sudo_calls.fetch_add(1, Ordering::SeqCst);
                let ok = pw == "rightpw";
                Box::pin(async move {
                    if ok {
                        Ok(CommandOutput {
                            status_code: 0,
                            stdout: String::new(),
                            stderr: String::new(),
                        })
                    } else {
                        Err(PrivilegeError::AuthFailed("Sorry, try again.".into()))
                    }
                })
            }
            fn run_pkexec<'a>(
                &'a self,
                _p: &'a str,
                _a: &'a [&'a str],
            ) -> PrivFuture<'a, std::result::Result<CommandOutput, PrivilegeError>> {
                self.pkexec_calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { unreachable!("CLI must not invoke pkexec") })
            }
        }

        let dir = temp_dir("yay_sudo");
        let runner = Arc::new(CountingRunner {
            sudo_calls: AtomicUsize::new(0),
            pkexec_calls: AtomicUsize::new(0),
        });
        let priv_mgr = Arc::new(PrivilegeManager::with_runner(
            Duration::from_secs(60),
            runner.clone(),
        ));
        let applier: Arc<dyn SnapshotApplier> =
            Arc::new(SystemSnapshotApplier::new(Arc::clone(&priv_mgr)));

        let store = SnapshotStore::in_memory(10);
        let prompt_attempts = Arc::new(AtomicUsize::new(0));
        let pa = Arc::clone(&prompt_attempts);

        let ctx = CliContext {
            backend: None,
            privilege: priv_mgr,
            snapshots: Arc::new(Mutex::new(store)),
            applier,
            profile_store: ProfileStore::new(dir.0.clone()),
            prober: Arc::new(MockProber),
            password_prompter: Some(Arc::new(move || {
                let n = pa.fetch_add(1, Ordering::SeqCst);
                Ok(Zeroizing::new(if n == 0 {
                    "wrong".into()
                } else {
                    "rightpw".into()
                }))
            })),
        };

        {
            let mut s = ctx.snapshots.lock().await;
            s.record(
                "BBR",
                RiskLevel::Low,
                StateDiff {
                    sysctl: vec![SysctlDiff {
                        key: "net.ipv4.tcp_congestion_control".into(),
                        before: Some("cubic".into()),
                        after: Some("bbr".into()),
                    }],
                    ..Default::default()
                },
            )
            .unwrap();
        }

        let out = execute(CliCommand::Undo { json: true }, false, &ctx)
            .await
            .unwrap();
        let val: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(val["applied"], true);
        assert_eq!(prompt_attempts.load(Ordering::SeqCst), 2);
        assert_eq!(runner.pkexec_calls.load(Ordering::SeqCst), 0);
        assert!(runner.sudo_calls.load(Ordering::SeqCst) >= 2);
    }
}
