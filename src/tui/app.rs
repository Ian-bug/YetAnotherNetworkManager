use crate::core::diagnostics::{
    BufferbloatResult, DiagnosticProber, DiagnosticsSnapshot, SystemDiagnosticProber,
    probe_three_hops, run_bufferbloat_test,
};
use crate::core::nm_dbus::{
    AccessPoint, ActiveHotspotInfo, EapMethod, EnterpriseCredentials, HotspotConfig,
    MissingHotspotDepsError, NetworkBackend, VIRTUAL_AP_ACTIVE_PATH, VIRTUAL_AP_IFACE,
    WifiSecurity, install_hotspot_packages, portal_qr_lines, render_qr_lines,
    stop_virtual_ap_hotspot, wifi_qr_payload,
};
use crate::core::optimizer::{
    ApplyMode, ApplyReport, CustomSysctlParam, CustomTuningConfig, OptimizerPreset, TuningStatus,
    apply_custom_tuning, read_current_tuning_status, validate_custom_tuning, validate_sysctl_key,
};
use crate::core::privilege::{DEFAULT_TTL, PrivilegeError, PrivilegeManager};
use crate::core::profile::{ImportReport, ProfileStore, YanmProfile};
use crate::core::snapshot::{
    BoxFuture, DEFAULT_MAX_ENTRIES, NmConnectionDiff, RiskLevel, SAFE_REVERT_SECS, SafeRevertGuard,
    SafeRevertOutcome, SnapshotApplier, SnapshotEntry, SnapshotStore, StateDiff,
    SystemSnapshotApplier, default_db_path,
};
use crate::tui::icons::Icons;
use crate::tui::keymap::{Action, KeyMapper};
use crate::tui::theme::Theme;
use crate::tui::{SUPPORTED_LOCALES, tr, views};
use anyhow::Result;
use crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEvent, KeyEventKind,
    KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, mpsc};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputMode {
    Normal,
    Filter,
    Password,
}

pub enum Modal {
    None,
    Qr {
        title: String,
        lines: Vec<String>,
        subtitle: String,
    },
    Password {
        ssid: String,
        buffer: Zeroizing<String>,
    },
    Enterprise {
        ssid: String,
        eap: EapMethod,
        identity: String,
        password: Zeroizing<String>,
        focus_field: usize,
    },
    Hotspot {
        ssid: String,
        password: Zeroizing<String>,
        share_wifi: bool,
        focus_field: usize,
    },
    HotspotInfo,
    InstallDeps {
        packages: Vec<String>,
        command: String,
        pending_hotspot: HotspotConfig,
    },
    EditSysctlParam {
        index: usize,
        key: String,
        value: String,
        error: Option<String>,
    },
    AddSysctlParam {
        key: String,
        value: String,
        focus_field: usize,
        error: Option<String>,
    },
    SaveProfile {
        name: String,
        mode: ApplyMode,
        focus_field: usize,
        error: Option<String>,
    },
    HiddenWifi {
        device_path: String,
        ssid: String,
        password: Zeroizing<String>,
        focus_field: usize,
    },
    SudoPassword {
        buffer: Zeroizing<String>,
        error: Option<String>,
    },
    SafeRevert {
        description: String,
    },
    Help,
}

#[derive(Debug, Clone)]
enum PendingPrivOp {
    Undo,
    Redo,
    OptimizerApplyCustom {
        config: CustomTuningConfig,
        preset_hint: Option<OptimizerPreset>,
        mode: ApplyMode,
    },
    StartHotspot(HotspotConfig),
    StopHotspot,
    InstallDepsAndStartHotspot {
        packages: Vec<String>,
        cfg: HotspotConfig,
    },
}

enum BgEvent {
    ScanFinished(Result<Vec<AccessPoint>>),
    PortalChecked(Option<String>),
    HotspotRefreshed(Option<ActiveHotspotInfo>),
    DepsMissing {
        packages: Vec<String>,
        command: String,
        cfg: HotspotConfig,
    },
    DepsInstalled {
        result: Result<()>,
        cfg: HotspotConfig,
    },
    OpResult(Result<String>),
    HighRiskRecorded {
        entry: SnapshotEntry,
        entries: Vec<SnapshotEntry>,
        cursor: usize,
    },
    UndoRedoFinished {
        is_undo: bool,
        result: Result<Option<SnapshotEntry>>,
        entries: Vec<SnapshotEntry>,
        cursor: usize,
    },
    PrivilegeNeeded {
        pending: PendingPrivOp,
        error: Option<String>,
    },
    PrivilegeVerified(std::result::Result<(), String>),
    DiagnosticsUpdated(DiagnosticsSnapshot),
    BufferbloatFinished(Result<BufferbloatResult>),
    OptimizerFinished {
        result: Result<ApplyReport>,
        entries: Vec<SnapshotEntry>,
        cursor: usize,
    },
    HotspotStarted(Result<ActiveHotspotInfo>),
    HotspotStopped(Result<()>),
    QrReady {
        title: String,
        lines: Vec<String>,
        subtitle: String,
    },
    ProfilesLoaded(Vec<YanmProfile>, Option<ImportReport>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OptimizerSource {
    Preset(OptimizerPreset),
    LiveSystem,
    SavedProfile(usize),
}

struct TuiSnapshotApplier {
    system: SystemSnapshotApplier,
    backend: Option<Arc<dyn NetworkBackend>>,
    last_disconnected_ap: Arc<StdMutex<Option<AccessPoint>>>,
}

impl TuiSnapshotApplier {
    fn new(
        privilege: Arc<PrivilegeManager>,
        backend: Option<Arc<dyn NetworkBackend>>,
        last_disconnected_ap: Arc<StdMutex<Option<AccessPoint>>>,
    ) -> Self {
        Self {
            system: SystemSnapshotApplier::new(privilege),
            backend,
            last_disconnected_ap,
        }
    }
}

impl SnapshotApplier for TuiSnapshotApplier {
    fn apply_before<'a>(&'a self, diff: &'a StateDiff) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            self.system.apply_before(diff).await?;
            if let Some(backend) = &self.backend {
                for nm in &diff.nm_connections {
                    if nm.before.get("state").and_then(|v| v.as_deref()) == Some("connected") {
                        let cached = self.last_disconnected_ap.lock().unwrap().clone();
                        if let Some(ap) =
                            cached.filter(|a| a.ssid == nm.name || a.ap_path == nm.uuid)
                        {
                            backend.connect_wifi(&ap, None).await?;
                        }
                    }
                }
            }
            Ok(())
        })
    }

    fn apply_after<'a>(&'a self, diff: &'a StateDiff) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            self.system.apply_after(diff).await?;
            if let Some(backend) = &self.backend {
                for nm in &diff.nm_connections {
                    if nm.after.get("state").and_then(|v| v.as_deref()) == Some("disconnected") {
                        let cached = self.last_disconnected_ap.lock().unwrap().clone();
                        if let Some(ap) =
                            cached.filter(|a| a.ssid == nm.name || a.ap_path == nm.uuid)
                        {
                            backend.disconnect_wifi(&ap).await?;
                        }
                    }
                }
            }
            Ok(())
        })
    }
}

pub struct App {
    pub backend: Option<Arc<dyn NetworkBackend>>,
    pub privilege: Arc<PrivilegeManager>,
    pub snapshots: Arc<Mutex<SnapshotStore>>,
    pub applier: Arc<dyn SnapshotApplier>,
    pub cached_snapshots: Vec<SnapshotEntry>,
    pub snapshot_cursor: usize,
    pub history_selected: usize,
    pub safe_revert: Option<SafeRevertGuard>,
    pub optimizer_selected: usize,
    pub optimizer_focus_params: bool,
    pub optimizer_param_selected: usize,
    pub optimizer_draft: CustomTuningConfig,
    pub optimizer_dirty: bool,
    pub tuning_status: TuningStatus,
    pub last_apply_report: Option<ApplyReport>,
    pub profiles: Vec<YanmProfile>,
    pub profile_store: ProfileStore,
    pub prober: Arc<dyn DiagnosticProber>,
    pub diagnostics: DiagnosticsSnapshot,
    pub bufferbloat_running: bool,
    pub bufferbloat_result: Option<BufferbloatResult>,
    pub networks: Vec<AccessPoint>,
    pub active_hotspot: Option<ActiveHotspotInfo>,
    pub show_hotspot_password: bool,
    pub selected_index: usize,
    pub active_tab: usize,
    pub filter_query: String,
    pub input_mode: InputMode,
    pub modal: Modal,
    pub themes: Vec<Theme>,
    pub theme_idx: usize,
    pub locale_idx: usize,
    pub icons: Icons,
    pub scanning: bool,
    pub portal_url: Option<String>,
    pub status_message: Option<String>,
    pub should_quit: bool,
    pub hit_map: StdMutex<views::HitMap>,
    last_click: Option<(Instant, views::MouseTarget)>,
    last_disconnected_ap: Arc<StdMutex<Option<AccessPoint>>>,
    pending_priv_op: Option<PendingPrivOp>,
    key_mapper: KeyMapper,
    bg_tx: mpsc::UnboundedSender<BgEvent>,
    bg_rx: mpsc::UnboundedReceiver<BgEvent>,
    revert_tx: mpsc::UnboundedSender<SafeRevertOutcome>,
    revert_rx: mpsc::UnboundedReceiver<SafeRevertOutcome>,
}

impl App {
    pub fn new(backend: Option<Arc<dyn NetworkBackend>>, force_ascii: bool) -> Self {
        let store = SnapshotStore::open(default_db_path(), DEFAULT_MAX_ENTRIES)
            .unwrap_or_else(|_| SnapshotStore::in_memory(DEFAULT_MAX_ENTRIES));
        let privilege = Arc::new(PrivilegeManager::new(DEFAULT_TTL));
        let profile_store = ProfileStore::default_store();
        let prober: Arc<dyn DiagnosticProber> = Arc::new(SystemDiagnosticProber);
        Self::with_deps(
            backend,
            force_ascii,
            store,
            privilege,
            profile_store,
            prober,
        )
    }

    pub fn new_in_memory(
        backend: Option<Arc<dyn NetworkBackend>>,
        force_ascii: bool,
        privilege: Arc<PrivilegeManager>,
    ) -> Self {
        let store = SnapshotStore::in_memory(DEFAULT_MAX_ENTRIES);
        let profile_store = ProfileStore::new(PathBuf::from("/nonexistent-yanm-test-profiles"));
        let prober: Arc<dyn DiagnosticProber> = Arc::new(SystemDiagnosticProber);
        Self::with_deps(
            backend,
            force_ascii,
            store,
            privilege,
            profile_store,
            prober,
        )
    }

    fn with_deps(
        backend: Option<Arc<dyn NetworkBackend>>,
        force_ascii: bool,
        store: SnapshotStore,
        privilege: Arc<PrivilegeManager>,
        profile_store: ProfileStore,
        prober: Arc<dyn DiagnosticProber>,
    ) -> Self {
        let themes = Theme::load_all();
        let current_loc = rust_i18n::locale();
        let locale_idx = SUPPORTED_LOCALES
            .iter()
            .position(|l| *l == &*current_loc)
            .unwrap_or(0);
        let (bg_tx, bg_rx) = mpsc::unbounded_channel();
        let (revert_tx, revert_rx) = mpsc::unbounded_channel();

        let cached_snapshots = store.entries().to_vec();
        let snapshot_cursor = store.cursor();
        let history_selected = cached_snapshots.len().saturating_sub(1);
        let profiles = profile_store.list().unwrap_or_default();

        let last_disconnected_ap = Arc::new(StdMutex::new(None));
        let applier: Arc<dyn SnapshotApplier> = Arc::new(TuiSnapshotApplier::new(
            Arc::clone(&privilege),
            backend.clone(),
            Arc::clone(&last_disconnected_ap),
        ));

        Self {
            backend,
            privilege,
            snapshots: Arc::new(Mutex::new(store)),
            applier,
            cached_snapshots,
            snapshot_cursor,
            history_selected,
            safe_revert: None,
            optimizer_selected: 0,
            optimizer_focus_params: false,
            optimizer_param_selected: 0,
            optimizer_draft: CustomTuningConfig::from_preset(OptimizerPreset::GamingLowLatency),
            optimizer_dirty: false,
            tuning_status: read_current_tuning_status(),
            last_apply_report: None,
            profiles,
            profile_store,
            prober,
            diagnostics: DiagnosticsSnapshot::default(),
            bufferbloat_running: false,
            bufferbloat_result: None,
            networks: Vec::new(),
            active_hotspot: None,
            show_hotspot_password: false,
            selected_index: 0,
            active_tab: 0,
            filter_query: String::new(),
            input_mode: InputMode::Normal,
            modal: Modal::None,
            themes,
            theme_idx: 0,
            locale_idx,
            icons: Icons::detect(force_ascii),
            scanning: false,
            portal_url: None,
            status_message: None,
            should_quit: false,
            hit_map: StdMutex::new(views::HitMap::default()),
            last_click: None,
            last_disconnected_ap,
            pending_priv_op: None,
            key_mapper: KeyMapper::default(),
            bg_tx,
            bg_rx,
            revert_tx,
            revert_rx,
        }
    }

    pub fn current_theme(&self) -> &Theme {
        &self.themes[self.theme_idx % self.themes.len()]
    }

    pub fn optimizer_sources(&self) -> Vec<OptimizerSource> {
        let mut sources: Vec<OptimizerSource> = OptimizerPreset::all()
            .iter()
            .copied()
            .map(OptimizerSource::Preset)
            .collect();
        sources.push(OptimizerSource::LiveSystem);
        for (idx, p) in self.profiles.iter().enumerate() {
            if !p.custom_sysctl.is_empty() || p.optimizer_preset.is_some() {
                sources.push(OptimizerSource::SavedProfile(idx));
            }
        }
        sources
    }

    pub fn selected_optimizer_preset_hint(&self) -> Option<OptimizerPreset> {
        if self.optimizer_dirty {
            return None;
        }
        match self.optimizer_sources().get(self.optimizer_selected) {
            Some(OptimizerSource::Preset(p)) => Some(*p),
            Some(OptimizerSource::SavedProfile(idx)) => self
                .profiles
                .get(*idx)
                .filter(|p| p.custom_sysctl.is_empty())
                .and_then(|p| p.optimizer_preset),
            _ => None,
        }
    }

    pub fn load_selected_optimizer_source(&mut self) {
        let sources = self.optimizer_sources();
        if sources.is_empty() {
            return;
        }
        if self.optimizer_selected >= sources.len() {
            self.optimizer_selected = sources.len() - 1;
        }
        let draft = match sources[self.optimizer_selected] {
            OptimizerSource::Preset(p) => CustomTuningConfig::from_preset(p),
            OptimizerSource::LiveSystem => CustomTuningConfig::from_live_system(),
            OptimizerSource::SavedProfile(idx) => {
                if let Some(p) = self.profiles.get(idx) {
                    if !p.custom_sysctl.is_empty() {
                        CustomTuningConfig {
                            name: p.name.clone(),
                            sysctl: p.custom_sysctl.clone(),
                            disable_wifi_power_save: p.disable_wifi_power_save.unwrap_or(false),
                        }
                    } else if let Some(preset) = p.optimizer_preset {
                        let mut cfg = CustomTuningConfig::from_preset(preset);
                        cfg.name = p.name.clone();
                        cfg
                    } else {
                        CustomTuningConfig::from_live_system()
                    }
                } else {
                    CustomTuningConfig::from_live_system()
                }
            }
        };
        self.optimizer_draft = draft;
        self.optimizer_dirty = false;
        self.optimizer_param_selected = 0;
    }

    pub fn filtered_networks(&self) -> Vec<&AccessPoint> {
        if self.filter_query.trim().is_empty() {
            return self.networks.iter().collect();
        }
        let q = self.filter_query.to_lowercase();
        self.networks
            .iter()
            .filter(|ap| {
                fuzzy_match(&ap.ssid.to_lowercase(), &q) || ap.bssid.to_lowercase().contains(&q)
            })
            .collect()
    }

    pub fn clamp_selection(&mut self) {
        let len = self.filtered_networks().len();
        if len == 0 {
            self.selected_index = 0;
        } else if self.selected_index >= len {
            self.selected_index = len - 1;
        }
        let hlen = self.cached_snapshots.len();
        if hlen == 0 {
            self.history_selected = 0;
        } else if self.history_selected >= hlen {
            self.history_selected = hlen - 1;
        }
    }

    pub fn trigger_scan(&mut self) {
        let Some(backend) = self.backend.clone() else {
            self.status_message = Some("D-Bus unavailable".into());
            return;
        };
        self.scanning = true;
        let tx = self.bg_tx.clone();
        tokio::spawn(async move {
            let scan_res = backend.scan_wifi().await;
            let _ = tx.send(BgEvent::ScanFinished(scan_res));
            if let Ok(portal) = backend.check_portal().await {
                let _ = tx.send(BgEvent::PortalChecked(portal));
            }
            if let Ok(hs) = backend.get_active_hotspot().await {
                let _ = tx.send(BgEvent::HotspotRefreshed(hs));
            }
        });
    }

    pub fn trigger_diagnostics_probe(&self) {
        let prober = Arc::clone(&self.prober);
        let tx = self.bg_tx.clone();
        tokio::spawn(async move {
            let snap = probe_three_hops(&*prober).await;
            let _ = tx.send(BgEvent::DiagnosticsUpdated(snap));
        });
    }

    pub fn trigger_profile_auto_import(&self) {
        let Some(backend) = self.backend.clone() else {
            return;
        };
        let dir = self.profile_store.dir().to_path_buf();
        let tx = self.bg_tx.clone();
        tokio::spawn(async move {
            let store = ProfileStore::new(dir);
            let import_rep = store.auto_import_from_nm(&*backend).await.ok();
            let list = store.list().unwrap_or_default();
            let _ = tx.send(BgEvent::ProfilesLoaded(list, import_rep));
        });
    }

    pub fn trigger_bufferbloat_test(&mut self) {
        if self.bufferbloat_running {
            return;
        }
        self.bufferbloat_running = true;
        self.status_message = Some(tr("diag.running"));
        let prober = Arc::clone(&self.prober);
        let tx = self.bg_tx.clone();
        tokio::spawn(async move {
            let res =
                run_bufferbloat_test(prober, Duration::from_secs(5), Duration::from_millis(250))
                    .await;
            let _ = tx.send(BgEvent::BufferbloatFinished(res));
        });
    }

    pub fn handle_key(&mut self, key: KeyEvent) {
        if key.kind == KeyEventKind::Release {
            return;
        }

        // Modal dismissal/input takes priority
        match &mut self.modal {
            Modal::Qr { .. } | Modal::Help => {
                if matches!(
                    key.code,
                    KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') | KeyCode::Char('?')
                ) {
                    self.modal = Modal::None;
                }
                return;
            }
            Modal::Password { ssid, buffer } => {
                match key.code {
                    KeyCode::Esc => {
                        self.modal = Modal::None;
                        self.input_mode = InputMode::Normal;
                    }
                    KeyCode::Backspace => {
                        buffer.pop();
                    }
                    KeyCode::Enter => {
                        let target_ssid = ssid.clone();
                        let pw = buffer.clone();
                        self.modal = Modal::None;
                        self.input_mode = InputMode::Normal;
                        self.spawn_connect_by_ssid(&target_ssid, Some(pw));
                    }
                    KeyCode::Char(c) => {
                        buffer.push(c);
                    }
                    _ => {}
                }
                return;
            }
            Modal::Enterprise {
                ssid,
                eap,
                identity,
                password,
                focus_field,
            } => {
                match key.code {
                    KeyCode::Esc => {
                        self.modal = Modal::None;
                        self.input_mode = InputMode::Normal;
                    }
                    KeyCode::Tab | KeyCode::Down => {
                        *focus_field = (*focus_field + 1) % 3;
                    }
                    KeyCode::BackTab | KeyCode::Up => {
                        *focus_field = (*focus_field + 2) % 3;
                    }
                    KeyCode::Char(' ') if *focus_field == 0 => {
                        *eap = match *eap {
                            EapMethod::Peap => EapMethod::Ttls,
                            EapMethod::Ttls => EapMethod::Peap,
                        };
                    }
                    KeyCode::Backspace => {
                        if *focus_field == 1 {
                            identity.pop();
                        } else if *focus_field == 2 {
                            password.pop();
                        }
                    }
                    KeyCode::Enter => {
                        let target_ssid = ssid.clone();
                        let creds = EnterpriseCredentials {
                            eap: *eap,
                            identity: identity.clone(),
                            password: password.clone(),
                            phase2_auth: "mschapv2".into(),
                        };
                        self.modal = Modal::None;
                        self.input_mode = InputMode::Normal;
                        self.spawn_connect_enterprise(&target_ssid, creds);
                    }
                    KeyCode::Char(c) => {
                        if *focus_field == 1 {
                            identity.push(c);
                        } else if *focus_field == 2 {
                            password.push(c);
                        }
                    }
                    _ => {}
                }
                return;
            }
            Modal::Hotspot {
                ssid,
                password,
                share_wifi,
                focus_field,
            } => {
                match key.code {
                    KeyCode::Esc => {
                        self.modal = Modal::None;
                        self.input_mode = InputMode::Normal;
                    }
                    KeyCode::Tab | KeyCode::Down => {
                        *focus_field = (*focus_field + 1) % 3;
                    }
                    KeyCode::BackTab | KeyCode::Up => {
                        *focus_field = (*focus_field + 2) % 3;
                    }
                    KeyCode::Char(' ') if *focus_field == 2 => {
                        *share_wifi = !*share_wifi;
                    }
                    KeyCode::Backspace => {
                        if *focus_field == 0 {
                            ssid.pop();
                        } else if *focus_field == 1 {
                            password.pop();
                        }
                    }
                    KeyCode::Enter => {
                        let cfg = HotspotConfig {
                            ssid: ssid.clone(),
                            password: password.as_str().to_string(),
                            band: None,
                            share_wifi: *share_wifi,
                        };
                        self.modal = Modal::None;
                        self.input_mode = InputMode::Normal;
                        self.spawn_start_hotspot(cfg);
                    }
                    KeyCode::Char(c) => {
                        if *focus_field == 0 {
                            ssid.push(c);
                        } else if *focus_field == 1 {
                            password.push(c);
                        }
                    }
                    _ => {}
                }
                return;
            }
            Modal::HotspotInfo => {
                match key.code {
                    KeyCode::Esc | KeyCode::Char('c') => {
                        self.modal = Modal::None;
                    }
                    KeyCode::Char('v') => {
                        self.show_hotspot_password = !self.show_hotspot_password;
                    }
                    KeyCode::Char('q') => {
                        if let Some(hs) = self.active_hotspot.clone()
                            && let Ok(lines) = render_qr_lines(&hs.qr_payload(), self.icons.ascii)
                        {
                            self.modal = Modal::Qr {
                                title: tr("hotspot.qr_title").replace("%{ssid}", &hs.ssid),
                                lines,
                                subtitle: hs.ssid,
                            };
                        }
                    }
                    KeyCode::Char('x') | KeyCode::Char('X') | KeyCode::Enter => {
                        self.modal = Modal::None;
                        self.spawn_stop_hotspot();
                    }
                    KeyCode::Char('n') => {
                        self.input_mode = InputMode::Password;
                        self.modal = Modal::Hotspot {
                            ssid: "yanm-hotspot".into(),
                            password: Zeroizing::new(String::new()),
                            share_wifi: true,
                            focus_field: 0,
                        };
                    }
                    _ => {}
                }
                return;
            }
            Modal::InstallDeps {
                packages,
                pending_hotspot,
                ..
            } => {
                match key.code {
                    KeyCode::Enter | KeyCode::Char('y') | KeyCode::Char('Y') => {
                        let pkgs = packages.clone();
                        let cfg = pending_hotspot.clone();
                        self.modal = Modal::None;
                        self.input_mode = InputMode::Normal;
                        self.spawn_install_hotspot_deps(pkgs, cfg);
                    }
                    KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {
                        self.modal = Modal::None;
                        self.input_mode = InputMode::Normal;
                        self.status_message = Some(tr("deps.cancelled"));
                    }
                    _ => {}
                }
                return;
            }
            Modal::EditSysctlParam {
                index,
                value,
                error,
                ..
            } => {
                let idx = *index;
                match key.code {
                    KeyCode::Esc => {
                        self.modal = Modal::None;
                        self.input_mode = InputMode::Normal;
                    }
                    KeyCode::Backspace => {
                        value.pop();
                        *error = None;
                    }
                    KeyCode::Enter => {
                        let trimmed = value.trim().to_string();
                        if trimmed.is_empty() {
                            *error = Some(tr("common.value_empty"));
                        } else {
                            if let Some(param) = self.optimizer_draft.sysctl.get_mut(idx) {
                                param.value = trimmed;
                                self.optimizer_dirty = true;
                            }
                            self.modal = Modal::None;
                            self.input_mode = InputMode::Normal;
                        }
                    }
                    KeyCode::Char(c) => {
                        value.push(c);
                        *error = None;
                    }
                    _ => {}
                }
                return;
            }
            Modal::AddSysctlParam {
                key: param_key,
                value,
                focus_field,
                error,
            } => {
                match key.code {
                    KeyCode::Esc => {
                        self.modal = Modal::None;
                        self.input_mode = InputMode::Normal;
                    }
                    KeyCode::Tab | KeyCode::Down | KeyCode::Up | KeyCode::BackTab => {
                        *focus_field = (*focus_field + 1) % 2;
                    }
                    KeyCode::Backspace => {
                        if *focus_field == 0 {
                            param_key.pop();
                        } else {
                            value.pop();
                        }
                        *error = None;
                    }
                    KeyCode::Enter => {
                        let k = param_key.trim().to_string();
                        let v = value.trim().to_string();
                        if let Err(msg) = validate_sysctl_key(&k) {
                            *error = Some(msg);
                        } else if v.is_empty() || v.contains('\n') || v.contains('\r') {
                            *error = Some(tr("common.value_empty"));
                        } else {
                            if let Some((pos, existing)) = self
                                .optimizer_draft
                                .sysctl
                                .iter_mut()
                                .enumerate()
                                .find(|(_, p)| p.key == k)
                            {
                                existing.value = v;
                                self.optimizer_param_selected = pos + 1;
                            } else {
                                self.optimizer_draft
                                    .sysctl
                                    .push(CustomSysctlParam { key: k, value: v });
                                self.optimizer_param_selected = self.optimizer_draft.sysctl.len();
                            }
                            self.optimizer_dirty = true;
                            self.optimizer_focus_params = true;
                            self.modal = Modal::None;
                            self.input_mode = InputMode::Normal;
                        }
                    }
                    KeyCode::Char(c) => {
                        if *focus_field == 0 {
                            param_key.push(c);
                        } else {
                            value.push(c);
                        }
                        *error = None;
                    }
                    _ => {}
                }
                return;
            }
            Modal::SaveProfile {
                name,
                mode,
                focus_field,
                error,
            } => {
                match key.code {
                    KeyCode::Esc => {
                        self.modal = Modal::None;
                        self.input_mode = InputMode::Normal;
                    }
                    KeyCode::Tab | KeyCode::Down | KeyCode::Up | KeyCode::BackTab => {
                        *focus_field = (*focus_field + 1) % 2;
                    }
                    KeyCode::Char(' ') if *focus_field == 1 => {
                        *mode = match *mode {
                            ApplyMode::Runtime => ApplyMode::Persistent,
                            ApplyMode::Persistent => ApplyMode::Runtime,
                        };
                    }
                    KeyCode::Backspace if *focus_field == 0 => {
                        name.pop();
                        *error = None;
                    }
                    KeyCode::Enter => {
                        let clean_name = name.trim().to_string();
                        let chosen_mode = *mode;
                        if clean_name.is_empty() {
                            *error = Some(tr("common.name_empty"));
                        } else if let Err(e) = validate_custom_tuning(&self.optimizer_draft) {
                            *error = Some(e.to_string());
                        } else {
                            let prof = YanmProfile::from_custom_tuning(
                                clean_name.clone(),
                                &self.optimizer_draft,
                                chosen_mode,
                            );
                            match self.profile_store.save(&prof, true) {
                                Ok(_) => {
                                    self.profiles = self.profile_store.list().unwrap_or_default();
                                    self.optimizer_draft.name = clean_name.clone();
                                    self.optimizer_dirty = false;
                                    self.status_message = Some(
                                        tr("opt.profile_saved").replace("%{name}", &clean_name),
                                    );
                                    self.modal = Modal::None;
                                    self.input_mode = InputMode::Normal;
                                }
                                Err(e) => {
                                    *error = Some(e.to_string());
                                }
                            }
                        }
                    }
                    KeyCode::Char(c) if *focus_field == 0 => {
                        name.push(c);
                        *error = None;
                    }
                    _ => {}
                }
                return;
            }
            Modal::HiddenWifi {
                device_path,
                ssid,
                password,
                focus_field,
            } => {
                match key.code {
                    KeyCode::Esc => {
                        self.modal = Modal::None;
                        self.input_mode = InputMode::Normal;
                    }
                    KeyCode::Tab | KeyCode::Down | KeyCode::Up | KeyCode::BackTab => {
                        *focus_field = (*focus_field + 1) % 2;
                    }
                    KeyCode::Backspace => {
                        if *focus_field == 0 {
                            ssid.pop();
                        } else {
                            password.pop();
                        }
                    }
                    KeyCode::Enter => {
                        let dev = device_path.clone();
                        let target_ssid = ssid.clone();
                        let pw = password.clone();
                        self.modal = Modal::None;
                        self.input_mode = InputMode::Normal;
                        self.spawn_connect_hidden(dev, target_ssid, pw);
                    }
                    KeyCode::Char(c) => {
                        if *focus_field == 0 {
                            ssid.push(c);
                        } else {
                            password.push(c);
                        }
                    }
                    _ => {}
                }
                return;
            }
            Modal::SudoPassword { buffer, .. } => {
                match key.code {
                    KeyCode::Esc => {
                        self.modal = Modal::None;
                        self.input_mode = InputMode::Normal;
                        self.pending_priv_op = None;
                    }
                    KeyCode::Backspace => {
                        buffer.pop();
                    }
                    KeyCode::Enter => {
                        let pw = buffer.clone();
                        self.modal = Modal::None;
                        self.input_mode = InputMode::Normal;
                        self.spawn_verify_sudo(pw);
                    }
                    KeyCode::Char(c) => {
                        buffer.push(c);
                    }
                    _ => {}
                }
                return;
            }
            Modal::SafeRevert { .. } => {
                match key.code {
                    KeyCode::Enter | KeyCode::Char('y') | KeyCode::Char('Y') => {
                        if let Some(guard) = &mut self.safe_revert {
                            guard.confirm();
                        }
                        self.safe_revert = None;
                        self.modal = Modal::None;
                        self.status_message = Some(tr("revert.confirmed"));
                    }
                    KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {
                        if let Some(guard) = &mut self.safe_revert {
                            guard.revert_now();
                        }
                        self.safe_revert = None;
                        self.modal = Modal::None;
                    }
                    _ => {}
                }
                return;
            }
            Modal::None => {}
        }

        if self.input_mode == InputMode::Filter {
            match key.code {
                KeyCode::Esc | KeyCode::Enter => {
                    self.input_mode = InputMode::Normal;
                }
                KeyCode::Backspace => {
                    self.filter_query.pop();
                    self.clamp_selection();
                }
                KeyCode::Char(c) => {
                    self.filter_query.push(c);
                    self.selected_index = 0;
                }
                _ => {}
            }
            return;
        }

        if self.active_tab == 1 && self.optimizer_focus_params && key.code == KeyCode::Esc {
            self.optimizer_focus_params = false;
            return;
        }

        let action = self.key_mapper.map_normal(key);
        self.dispatch_action(action);
    }

    pub fn dispatch_action(&mut self, action: Action) {
        match action {
            Action::Quit => self.should_quit = true,
            Action::MoveUp => match self.active_tab {
                1 => {
                    if self.optimizer_focus_params {
                        self.optimizer_param_selected =
                            self.optimizer_param_selected.saturating_sub(1);
                    } else if self.optimizer_selected > 0 {
                        self.optimizer_selected -= 1;
                        self.load_selected_optimizer_source();
                    }
                }
                3 => self.history_selected = self.history_selected.saturating_sub(1),
                _ => self.selected_index = self.selected_index.saturating_sub(1),
            },
            Action::MoveDown => match self.active_tab {
                1 => {
                    if self.optimizer_focus_params {
                        let max_idx = self.optimizer_draft.sysctl.len();
                        self.optimizer_param_selected =
                            (self.optimizer_param_selected + 1).min(max_idx);
                    } else {
                        let len = self.optimizer_sources().len();
                        if len > 0 && self.optimizer_selected + 1 < len {
                            self.optimizer_selected += 1;
                            self.load_selected_optimizer_source();
                        }
                    }
                }
                3 => {
                    let len = self.cached_snapshots.len();
                    if len > 0 {
                        self.history_selected = (self.history_selected + 1).min(len - 1);
                    }
                }
                _ => {
                    let len = self.filtered_networks().len();
                    if len > 0 {
                        self.selected_index = (self.selected_index + 1).min(len - 1);
                    }
                }
            },
            Action::MoveTop => match self.active_tab {
                1 => {
                    if self.optimizer_focus_params {
                        self.optimizer_param_selected = 0;
                    } else if self.optimizer_selected != 0 {
                        self.optimizer_selected = 0;
                        self.load_selected_optimizer_source();
                    }
                }
                3 => self.history_selected = 0,
                _ => self.selected_index = 0,
            },
            Action::MoveBottom => match self.active_tab {
                1 => {
                    if self.optimizer_focus_params {
                        self.optimizer_param_selected = self.optimizer_draft.sysctl.len();
                    } else {
                        let last = self.optimizer_sources().len().saturating_sub(1);
                        if self.optimizer_selected != last {
                            self.optimizer_selected = last;
                            self.load_selected_optimizer_source();
                        }
                    }
                }
                3 => self.history_selected = self.cached_snapshots.len().saturating_sub(1),
                _ => self.selected_index = self.filtered_networks().len().saturating_sub(1),
            },
            Action::NextTab => self.active_tab = (self.active_tab + 1) % 4,
            Action::PrevTab => self.active_tab = (self.active_tab + 3) % 4,
            Action::SelectTab(i) => self.active_tab = i.min(3),
            Action::Rescan => {
                if self.active_tab == 2 {
                    self.trigger_diagnostics_probe();
                } else {
                    self.trigger_scan();
                }
            }
            Action::StartFilter => {
                self.active_tab = 0;
                self.input_mode = InputMode::Filter;
            }
            Action::CycleTheme => {
                self.theme_idx = (self.theme_idx + 1) % self.themes.len();
            }
            Action::CycleLanguage => {
                self.locale_idx = (self.locale_idx + 1) % SUPPORTED_LOCALES.len();
                rust_i18n::set_locale(SUPPORTED_LOCALES[self.locale_idx]);
            }
            Action::ToggleHelp => {
                self.modal = Modal::Help;
            }
            Action::ShowQr => self.open_qr_modal(),
            Action::Undo => self.spawn_undo_redo(true),
            Action::Redo => self.spawn_undo_redo(false),
            Action::ApplyRuntime => {
                if self.active_tab == 1 {
                    let hint = self.selected_optimizer_preset_hint();
                    self.spawn_apply_custom_optimizer(
                        self.optimizer_draft.clone(),
                        hint,
                        ApplyMode::Runtime,
                    );
                }
            }
            Action::ApplyPersistent => {
                if self.active_tab == 1 {
                    let hint = self.selected_optimizer_preset_hint();
                    self.spawn_apply_custom_optimizer(
                        self.optimizer_draft.clone(),
                        hint,
                        ApplyMode::Persistent,
                    );
                }
            }
            Action::EditOptimizer => {
                if self.active_tab == 1 {
                    if !self.optimizer_focus_params {
                        self.optimizer_focus_params = true;
                    } else {
                        self.open_optimizer_param_editor();
                    }
                }
            }
            Action::AddOptimizerParam => {
                if self.active_tab == 1 {
                    self.input_mode = InputMode::Password;
                    self.modal = Modal::AddSysctlParam {
                        key: "net.".into(),
                        value: String::new(),
                        focus_field: 0,
                        error: None,
                    };
                }
            }
            Action::DeleteOptimizerParam => {
                if self.active_tab == 1
                    && self.optimizer_focus_params
                    && self.optimizer_param_selected > 0
                {
                    let sys_idx = self.optimizer_param_selected - 1;
                    if sys_idx < self.optimizer_draft.sysctl.len() {
                        self.optimizer_draft.sysctl.remove(sys_idx);
                        self.optimizer_dirty = true;
                        let max_idx = self.optimizer_draft.sysctl.len();
                        self.optimizer_param_selected = self.optimizer_param_selected.min(max_idx);
                    }
                }
            }
            Action::SaveOptimizerProfile => {
                if self.active_tab == 1 {
                    let default_name = self
                        .optimizer_draft
                        .name
                        .to_lowercase()
                        .replace([' ', '/'], "-")
                        .trim_matches('-')
                        .to_string();
                    self.input_mode = InputMode::Password;
                    self.modal = Modal::SaveProfile {
                        name: if default_name.is_empty() {
                            "custom-tuning".into()
                        } else {
                            default_name
                        },
                        mode: ApplyMode::Runtime,
                        focus_field: 0,
                        error: None,
                    };
                }
            }
            Action::StartHotspot => {
                if self.active_hotspot.is_some() {
                    self.modal = Modal::HotspotInfo;
                } else {
                    self.input_mode = InputMode::Password;
                    self.modal = Modal::Hotspot {
                        ssid: "yanm-hotspot".into(),
                        password: Zeroizing::new(String::new()),
                        share_wifi: true,
                        focus_field: 0,
                    };
                }
            }
            Action::StopHotspot => self.spawn_stop_hotspot(),
            Action::ToggleHotspotSecret => {
                if self.active_hotspot.is_some() {
                    self.show_hotspot_password = !self.show_hotspot_password;
                }
            }
            Action::ConnectHidden => {
                let device_path = self
                    .networks
                    .first()
                    .map(|a| a.device_path.clone())
                    .unwrap_or_default();
                self.input_mode = InputMode::Password;
                self.modal = Modal::HiddenWifi {
                    device_path,
                    ssid: String::new(),
                    password: Zeroizing::new(String::new()),
                    focus_field: 0,
                };
            }
            Action::RunBufferbloat => {
                self.active_tab = 2;
                self.trigger_bufferbloat_test();
            }
            Action::Activate => self.activate_selected(),
            Action::None => {}
        }
    }

    pub fn handle_mouse(&mut self, mouse: MouseEvent) {
        use views::MouseTarget;

        let (hit_target, modal_rect, outside_closes, opt_left, opt_right, header_rect) = {
            let map = self.hit_map.lock().unwrap();
            (
                map.hit_test(mouse.column, mouse.row),
                map.modal_rect,
                map.modal_outside_closes,
                map.opt_left_pane,
                map.opt_right_pane,
                map.header_rect,
            )
        };

        let in_rect = |r: ratatui::layout::Rect| {
            mouse.column >= r.x
                && mouse.column < r.right()
                && mouse.row >= r.y
                && mouse.row < r.bottom()
        };

        match mouse.kind {
            MouseEventKind::ScrollUp | MouseEventKind::ScrollDown => {
                let is_up = matches!(mouse.kind, MouseEventKind::ScrollUp);
                if !matches!(self.modal, Modal::None) {
                    if matches!(
                        self.modal,
                        Modal::Enterprise { .. }
                            | Modal::Hotspot { .. }
                            | Modal::AddSysctlParam { .. }
                            | Modal::SaveProfile { .. }
                            | Modal::HiddenWifi { .. }
                    ) {
                        let code = if is_up { KeyCode::Up } else { KeyCode::Down };
                        self.handle_key(KeyEvent::new(code, KeyModifiers::NONE));
                    }
                    return;
                }
                if header_rect.is_some_and(in_rect) {
                    self.dispatch_action(if is_up {
                        Action::PrevTab
                    } else {
                        Action::NextTab
                    });
                    return;
                }
                if self.active_tab == 1 {
                    if opt_left.is_some_and(in_rect) {
                        self.optimizer_focus_params = false;
                    } else if opt_right.is_some_and(in_rect) {
                        self.optimizer_focus_params = true;
                    }
                }
                self.dispatch_action(if is_up {
                    Action::MoveUp
                } else {
                    Action::MoveDown
                });
            }
            MouseEventKind::Down(MouseButton::Right) => {
                if !matches!(self.modal, Modal::None) {
                    if outside_closes {
                        self.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
                    }
                    return;
                }
                if self.active_tab == 0
                    && let Some(MouseTarget::ConnectionRow(idx)) = hit_target
                {
                    self.selected_index = idx;
                    self.clamp_selection();
                    self.open_qr_modal();
                } else if self.active_tab == 1 && self.optimizer_focus_params {
                    self.optimizer_focus_params = false;
                }
            }
            MouseEventKind::Down(MouseButton::Left) => {
                let now = Instant::now();
                let is_double_click = hit_target.is_some_and(|t| {
                    self.last_click.is_some_and(|(prev_t, prev_target)| {
                        prev_target == t && now.duration_since(prev_t) <= Duration::from_millis(450)
                    })
                });
                self.last_click = hit_target.map(|t| (now, t));

                if !matches!(self.modal, Modal::None) {
                    match hit_target {
                        Some(MouseTarget::ModalClose) => {
                            self.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
                        }
                        Some(MouseTarget::ModalSubmit) => {
                            self.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
                        }
                        Some(MouseTarget::ModalKey('\t')) => {
                            self.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
                        }
                        Some(MouseTarget::ModalKey(ch)) => {
                            self.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
                        }
                        Some(MouseTarget::ModalFocusField(idx)) => {
                            self.set_modal_focus(idx, false);
                        }
                        Some(MouseTarget::ModalToggleAndFocus(idx)) => {
                            self.set_modal_focus(idx, true);
                        }
                        _ => {
                            if outside_closes && modal_rect.is_some_and(|r| !in_rect(r)) {
                                self.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
                            }
                        }
                    }
                    return;
                }

                if self.input_mode == InputMode::Filter
                    && !matches!(hit_target, Some(MouseTarget::FooterFilterInput))
                {
                    self.input_mode = InputMode::Normal;
                }

                let Some(target) = hit_target else {
                    return;
                };
                match target {
                    MouseTarget::Tab(i) => self.active_tab = i.min(3),
                    MouseTarget::CycleTheme => self.dispatch_action(Action::CycleTheme),
                    MouseTarget::CycleLocale => self.dispatch_action(Action::CycleLanguage),
                    MouseTarget::HeaderHops => {
                        self.active_tab = 2;
                        self.trigger_diagnostics_probe();
                    }
                    MouseTarget::StartFilter => self.dispatch_action(Action::StartFilter),
                    MouseTarget::HotspotBannerInfo => self.modal = Modal::HotspotInfo,
                    MouseTarget::HotspotBannerStop => self.spawn_stop_hotspot(),
                    MouseTarget::HotspotBannerTogglePass => {
                        self.dispatch_action(Action::ToggleHotspotSecret);
                    }
                    MouseTarget::PortalBanner => self.open_qr_modal(),
                    MouseTarget::EmptyConnectionsRescan => self.trigger_scan(),
                    MouseTarget::ConnectionRow(idx) => {
                        if self.selected_index == idx {
                            self.activate_selected();
                        } else {
                            self.selected_index = idx;
                            self.clamp_selection();
                        }
                    }
                    MouseTarget::OptimizerLiveBar => {
                        self.tuning_status = read_current_tuning_status();
                    }
                    MouseTarget::OptimizerFocusPresets => {
                        self.optimizer_focus_params = false;
                    }
                    MouseTarget::OptimizerFocusParams => {
                        self.optimizer_focus_params = true;
                    }
                    MouseTarget::OptimizerSourceRow(idx) => {
                        let was_same =
                            !self.optimizer_focus_params && self.optimizer_selected == idx;
                        self.optimizer_focus_params = false;
                        if self.optimizer_selected != idx {
                            self.optimizer_selected = idx;
                            self.load_selected_optimizer_source();
                        } else if was_same && is_double_click {
                            self.dispatch_action(Action::ApplyRuntime);
                        }
                    }
                    MouseTarget::OptimizerParamRow(idx) => {
                        let was_same =
                            self.optimizer_focus_params && self.optimizer_param_selected == idx;
                        self.optimizer_focus_params = true;
                        self.optimizer_param_selected = idx.min(self.optimizer_draft.sysctl.len());
                        if was_same {
                            self.open_optimizer_param_editor();
                        }
                    }
                    MouseTarget::OptimizerEdit => {
                        self.active_tab = 1;
                        self.optimizer_focus_params = true;
                        self.open_optimizer_param_editor();
                    }
                    MouseTarget::OptimizerAction(act) | MouseTarget::FooterAction(act) => {
                        if matches!(
                            act,
                            Action::EditOptimizer
                                | Action::AddOptimizerParam
                                | Action::ApplyRuntime
                                | Action::ApplyPersistent
                                | Action::SaveOptimizerProfile
                        ) {
                            self.active_tab = 1;
                        }
                        self.dispatch_action(act);
                    }
                    MouseTarget::DiagnosticsHops => self.trigger_diagnostics_probe(),
                    MouseTarget::DiagnosticsBufferbloat => self.trigger_bufferbloat_test(),
                    MouseTarget::HistoryRow(idx) => {
                        self.history_selected = idx;
                        self.clamp_selection();
                    }
                    MouseTarget::HistoryUndo => self.spawn_undo_redo(true),
                    MouseTarget::HistoryRedo => self.spawn_undo_redo(false),
                    MouseTarget::FooterFilterInput => self.input_mode = InputMode::Normal,
                    MouseTarget::ModalClose
                    | MouseTarget::ModalSubmit
                    | MouseTarget::ModalFocusField(_)
                    | MouseTarget::ModalToggleAndFocus(_)
                    | MouseTarget::ModalKey(_) => {}
                }
            }
            _ => {}
        }
    }

    fn set_modal_focus(&mut self, idx: usize, toggle: bool) {
        match &mut self.modal {
            Modal::Enterprise {
                eap, focus_field, ..
            } => {
                *focus_field = idx.min(2);
                if toggle && *focus_field == 0 {
                    *eap = match *eap {
                        EapMethod::Peap => EapMethod::Ttls,
                        EapMethod::Ttls => EapMethod::Peap,
                    };
                }
            }
            Modal::Hotspot {
                share_wifi,
                focus_field,
                ..
            } => {
                *focus_field = idx.min(2);
                if toggle && *focus_field == 2 {
                    *share_wifi = !*share_wifi;
                }
            }
            Modal::AddSysctlParam { focus_field, .. } | Modal::HiddenWifi { focus_field, .. } => {
                *focus_field = idx.min(1);
            }
            Modal::SaveProfile {
                mode, focus_field, ..
            } => {
                *focus_field = idx.min(1);
                if toggle && *focus_field == 1 {
                    *mode = match *mode {
                        ApplyMode::Runtime => ApplyMode::Persistent,
                        ApplyMode::Persistent => ApplyMode::Runtime,
                    };
                }
            }
            _ => {}
        }
    }

    fn spawn_verify_sudo(&self, pw: Zeroizing<String>) {
        let priv_mgr = Arc::clone(&self.privilege);
        let tx = self.bg_tx.clone();
        tokio::spawn(async move {
            let res = priv_mgr
                .verify_and_cache(pw)
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(BgEvent::PrivilegeVerified(res));
        });
    }

    pub fn spawn_undo_redo(&self, is_undo: bool) {
        let store = Arc::clone(&self.snapshots);
        let applier = Arc::clone(&self.applier);
        let tx = self.bg_tx.clone();
        tokio::spawn(async move {
            let mut guard = store.lock().await;
            let op_res = if is_undo {
                guard.undo(&*applier).await
            } else {
                guard.redo(&*applier).await
            };

            if let Err(err) = &op_res
                && let Some(priv_err) = err.downcast_ref::<PrivilegeError>()
            {
                match priv_err {
                    PrivilegeError::AuthRequired => {
                        let _ = tx.send(BgEvent::PrivilegeNeeded {
                            pending: if is_undo {
                                PendingPrivOp::Undo
                            } else {
                                PendingPrivOp::Redo
                            },
                            error: None,
                        });
                        return;
                    }
                    PrivilegeError::AuthFailed(_) => {
                        let _ = tx.send(BgEvent::PrivilegeNeeded {
                            pending: if is_undo {
                                PendingPrivOp::Undo
                            } else {
                                PendingPrivOp::Redo
                            },
                            error: Some(tr("sudo.auth_failed")),
                        });
                        return;
                    }
                    _ => {}
                }
            }

            let entries = guard.entries().to_vec();
            let cursor = guard.cursor();
            let _ = tx.send(BgEvent::UndoRedoFinished {
                is_undo,
                result: op_res,
                entries,
                cursor,
            });
        });
    }

    pub fn spawn_apply_optimizer(&self, preset: OptimizerPreset, mode: ApplyMode) {
        self.spawn_apply_custom_optimizer(
            CustomTuningConfig::from_preset(preset),
            Some(preset),
            mode,
        );
    }

    pub fn spawn_apply_custom_optimizer(
        &self,
        config: CustomTuningConfig,
        preset_hint: Option<OptimizerPreset>,
        mode: ApplyMode,
    ) {
        let priv_mgr = Arc::clone(&self.privilege);
        let store = Arc::clone(&self.snapshots);
        let backend = self.backend.clone();
        let tx = self.bg_tx.clone();

        tokio::spawn(async move {
            let wifi_iface = if let Some(b) = &backend {
                b.detect_wifi_interface().await.ok().flatten()
            } else {
                None
            };
            let res = apply_custom_tuning(
                &config,
                preset_hint,
                mode,
                wifi_iface.as_deref(),
                &priv_mgr,
                Some(&store),
            )
            .await;

            if let Err(err) = &res
                && let Some(priv_err) = err.downcast_ref::<PrivilegeError>()
            {
                match priv_err {
                    PrivilegeError::AuthRequired => {
                        let _ = tx.send(BgEvent::PrivilegeNeeded {
                            pending: PendingPrivOp::OptimizerApplyCustom {
                                config,
                                preset_hint,
                                mode,
                            },
                            error: None,
                        });
                        return;
                    }
                    PrivilegeError::AuthFailed(_) => {
                        let _ = tx.send(BgEvent::PrivilegeNeeded {
                            pending: PendingPrivOp::OptimizerApplyCustom {
                                config,
                                preset_hint,
                                mode,
                            },
                            error: Some(tr("sudo.auth_failed")),
                        });
                        return;
                    }
                    _ => {}
                }
            }

            let guard = store.lock().await;
            let entries = guard.entries().to_vec();
            let cursor = guard.cursor();
            let _ = tx.send(BgEvent::OptimizerFinished {
                result: res,
                entries,
                cursor,
            });
        });
    }

    fn open_optimizer_param_editor(&mut self) {
        if self.optimizer_param_selected == 0 {
            self.optimizer_draft.disable_wifi_power_save =
                !self.optimizer_draft.disable_wifi_power_save;
            self.optimizer_dirty = true;
            return;
        }
        let idx = self.optimizer_param_selected - 1;
        if let Some(param) = self.optimizer_draft.sysctl.get(idx) {
            self.input_mode = InputMode::Password;
            self.modal = Modal::EditSysctlParam {
                index: idx,
                key: param.key.clone(),
                value: param.value.clone(),
                error: None,
            };
        }
    }

    fn spawn_connect_enterprise(&mut self, ssid: &str, creds: EnterpriseCredentials) {
        let Some(ap) = self.networks.iter().find(|a| a.ssid == ssid).cloned() else {
            return;
        };
        let Some(backend) = self.backend.clone() else {
            return;
        };
        let tx = self.bg_tx.clone();
        let ssid_owned = ap.ssid.clone();
        self.status_message = Some(tr("conn.connecting_eap").replace("%{ssid}", &ssid_owned));
        let ok_msg = tr("conn.connected_eap").replace("%{ssid}", &ssid_owned);
        tokio::spawn(async move {
            let res = backend
                .connect_enterprise(&ap, &creds)
                .await
                .map(|()| ok_msg);
            let _ = tx.send(BgEvent::OpResult(res));
        });
    }

    fn spawn_start_hotspot(&mut self, cfg: HotspotConfig) {
        let Some(backend) = self.backend.clone() else {
            self.status_message = Some(tr("common.dbus_unavailable"));
            return;
        };
        let priv_mgr = Arc::clone(&self.privilege);
        let tx = self.bg_tx.clone();
        let ssid = cfg.ssid.clone();
        self.status_message = Some(tr("hotspot.starting").replace("%{ssid}", &ssid));
        tokio::spawn(async move {
            let res = backend.start_hotspot_with_privilege(&cfg, &priv_mgr).await;
            if let Err(err) = &res {
                if let Some(dep) = err.downcast_ref::<MissingHotspotDepsError>() {
                    let _ = tx.send(BgEvent::DepsMissing {
                        packages: dep.packages.clone(),
                        command: dep.install_hint.clone(),
                        cfg,
                    });
                    return;
                }
                if let Some(priv_err) = err.downcast_ref::<PrivilegeError>() {
                    match priv_err {
                        PrivilegeError::AuthRequired => {
                            let _ = tx.send(BgEvent::PrivilegeNeeded {
                                pending: PendingPrivOp::StartHotspot(cfg),
                                error: None,
                            });
                            return;
                        }
                        PrivilegeError::AuthFailed(_) => {
                            let _ = tx.send(BgEvent::PrivilegeNeeded {
                                pending: PendingPrivOp::StartHotspot(cfg),
                                error: Some(tr("sudo.auth_failed")),
                            });
                            return;
                        }
                        _ => {}
                    }
                }
            }
            let _ = tx.send(BgEvent::HotspotStarted(res));
        });
    }

    fn spawn_install_hotspot_deps(&mut self, packages: Vec<String>, cfg: HotspotConfig) {
        let priv_mgr = Arc::clone(&self.privilege);
        let tx = self.bg_tx.clone();
        self.status_message = Some(tr("deps.installing").replace("%{pkgs}", &packages.join(", ")));
        tokio::spawn(async move {
            let res = install_hotspot_packages(&packages, &priv_mgr).await;
            if let Err(err) = &res
                && let Some(priv_err) = err.downcast_ref::<PrivilegeError>()
            {
                match priv_err {
                    PrivilegeError::AuthRequired => {
                        let _ = tx.send(BgEvent::PrivilegeNeeded {
                            pending: PendingPrivOp::InstallDepsAndStartHotspot { packages, cfg },
                            error: None,
                        });
                        return;
                    }
                    PrivilegeError::AuthFailed(_) => {
                        let _ = tx.send(BgEvent::PrivilegeNeeded {
                            pending: PendingPrivOp::InstallDepsAndStartHotspot { packages, cfg },
                            error: Some(tr("sudo.auth_failed")),
                        });
                        return;
                    }
                    _ => {}
                }
            }
            let _ = tx.send(BgEvent::DepsInstalled { result: res, cfg });
        });
    }

    fn spawn_stop_hotspot(&mut self) {
        let priv_mgr = Arc::clone(&self.privilege);
        let tx = self.bg_tx.clone();

        if let Some(hs) = self.active_hotspot.clone() {
            if hs.active_conn_path == VIRTUAL_AP_ACTIVE_PATH {
                self.status_message = Some(tr("hotspot.stopping").replace("%{ssid}", &hs.ssid));
                tokio::spawn(async move {
                    let res = stop_virtual_ap_hotspot(&priv_mgr).await;
                    if let Err(err) = &res
                        && let Some(priv_err) = err.downcast_ref::<PrivilegeError>()
                    {
                        match priv_err {
                            PrivilegeError::AuthRequired => {
                                let _ = tx.send(BgEvent::PrivilegeNeeded {
                                    pending: PendingPrivOp::StopHotspot,
                                    error: None,
                                });
                                return;
                            }
                            PrivilegeError::AuthFailed(_) => {
                                let _ = tx.send(BgEvent::PrivilegeNeeded {
                                    pending: PendingPrivOp::StopHotspot,
                                    error: Some(tr("sudo.auth_failed")),
                                });
                                return;
                            }
                            _ => {}
                        }
                    }
                    let _ = tx.send(BgEvent::HotspotStopped(res));
                });
                return;
            }
            let Some(backend) = self.backend.clone() else {
                self.status_message = Some(tr("common.dbus_unavailable"));
                return;
            };
            self.status_message = Some(tr("hotspot.stopping").replace("%{ssid}", &hs.ssid));
            tokio::spawn(async move {
                let res = backend.stop_hotspot(&hs.active_conn_path).await;
                let _ = tx.send(BgEvent::HotspotStopped(res));
            });
            return;
        }

        if Path::new("/sys/class/net").join(VIRTUAL_AP_IFACE).exists() {
            self.status_message =
                Some(tr("hotspot.cleaning_ap").replace("%{iface}", VIRTUAL_AP_IFACE));
            tokio::spawn(async move {
                let res = stop_virtual_ap_hotspot(&priv_mgr).await;
                if let Err(err) = &res
                    && let Some(priv_err) = err.downcast_ref::<PrivilegeError>()
                {
                    match priv_err {
                        PrivilegeError::AuthRequired => {
                            let _ = tx.send(BgEvent::PrivilegeNeeded {
                                pending: PendingPrivOp::StopHotspot,
                                error: None,
                            });
                            return;
                        }
                        PrivilegeError::AuthFailed(_) => {
                            let _ = tx.send(BgEvent::PrivilegeNeeded {
                                pending: PendingPrivOp::StopHotspot,
                                error: Some(tr("sudo.auth_failed")),
                            });
                            return;
                        }
                        _ => {}
                    }
                }
                let _ = tx.send(BgEvent::HotspotStopped(res));
            });
            return;
        }

        self.status_message = Some(tr("hotspot.none_active"));
    }

    fn spawn_connect_hidden(&mut self, device_path: String, ssid: String, pw: Zeroizing<String>) {
        let Some(backend) = self.backend.clone() else {
            self.status_message = Some(tr("common.dbus_unavailable"));
            return;
        };
        let tx = self.bg_tx.clone();
        let display_ssid = ssid.clone();
        self.status_message = Some(tr("conn.connecting_hidden").replace("%{ssid}", &display_ssid));
        let ok_msg = tr("conn.connected_to").replace("%{ssid}", &display_ssid);
        tokio::spawn(async move {
            let sec = if pw.is_empty() {
                WifiSecurity::Open
            } else {
                WifiSecurity::Wpa2
            };
            let pw_opt = (!pw.is_empty()).then_some(pw.as_str());
            let res = backend
                .connect_hidden(&device_path, &ssid, sec, pw_opt)
                .await
                .map(|()| ok_msg);
            let _ = tx.send(BgEvent::OpResult(res));
        });
    }

    fn open_qr_modal(&mut self) {
        if let Some(portal_url) = &self.portal_url
            && let Ok(lines) = portal_qr_lines(portal_url, self.icons.ascii)
        {
            self.modal = Modal::Qr {
                title: tr("conn.captive_portal"),
                lines,
                subtitle: portal_url.clone(),
            };
            return;
        }

        let Some(ap) = self
            .filtered_networks()
            .get(self.selected_index)
            .copied()
            .cloned()
        else {
            return;
        };
        let subtitle = format!(
            "{} ({})",
            if ap.ssid.is_empty() {
                tr("conn.hidden_ssid")
            } else {
                ap.ssid.clone()
            },
            ap.security.label()
        );
        let title = tr("qr.title");

        if ap.saved
            && ap.security.requires_password()
            && let Some(backend) = self.backend.clone()
        {
            let tx = self.bg_tx.clone();
            let ascii = self.icons.ascii;
            tokio::spawn(async move {
                let psk = backend.get_wifi_psk(&ap.ssid).await.ok().flatten();
                let payload = wifi_qr_payload(
                    &ap.ssid,
                    ap.security,
                    psk.as_deref().map(String::as_str),
                    ap.hidden,
                );
                if let Ok(lines) = render_qr_lines(&payload, ascii) {
                    let _ = tx.send(BgEvent::QrReady {
                        title,
                        lines,
                        subtitle,
                    });
                }
            });
            return;
        }

        let payload = wifi_qr_payload(&ap.ssid, ap.security, None, ap.hidden);
        if let Ok(lines) = render_qr_lines(&payload, self.icons.ascii) {
            self.modal = Modal::Qr {
                title,
                lines,
                subtitle,
            };
        }
    }

    fn activate_selected(&mut self) {
        match self.active_tab {
            1 => {
                if self.optimizer_focus_params {
                    self.open_optimizer_param_editor();
                } else {
                    let hint = self.selected_optimizer_preset_hint();
                    self.spawn_apply_custom_optimizer(
                        self.optimizer_draft.clone(),
                        hint,
                        ApplyMode::Runtime,
                    );
                }
                return;
            }
            2 => {
                self.trigger_bufferbloat_test();
                return;
            }
            0 => {}
            _ => return,
        }

        let Some(ap) = self
            .filtered_networks()
            .get(self.selected_index)
            .copied()
            .cloned()
        else {
            return;
        };

        if ap.connected {
            let Some(backend) = self.backend.clone() else {
                return;
            };
            *self.last_disconnected_ap.lock().unwrap() = Some(ap.clone());
            let tx = self.bg_tx.clone();
            let store = Arc::clone(&self.snapshots);
            let ssid = ap.ssid.clone();
            tokio::spawn(async move {
                match backend.disconnect_wifi(&ap).await {
                    Ok(()) => {
                        let diff = StateDiff {
                            nm_connections: vec![NmConnectionDiff {
                                uuid: ap.ap_path.clone(),
                                name: ssid.clone(),
                                before: BTreeMap::from([(
                                    "state".into(),
                                    Some("connected".into()),
                                )]),
                                after: BTreeMap::from([(
                                    "state".into(),
                                    Some("disconnected".into()),
                                )]),
                            }],
                            ..Default::default()
                        };
                        let mut guard = store.lock().await;
                        match guard.record(format!("Disconnect {ssid}"), RiskLevel::High, diff) {
                            Ok(entry) => {
                                let entries = guard.entries().to_vec();
                                let cursor = guard.cursor();
                                let _ = tx.send(BgEvent::HighRiskRecorded {
                                    entry,
                                    entries,
                                    cursor,
                                });
                            }
                            Err(e) => {
                                let _ = tx.send(BgEvent::OpResult(Err(e)));
                            }
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(BgEvent::OpResult(Err(e)));
                    }
                }
            });
        } else if ap.hidden || ap.ssid.is_empty() {
            self.input_mode = InputMode::Password;
            self.modal = Modal::HiddenWifi {
                device_path: ap.device_path,
                ssid: String::new(),
                password: Zeroizing::new(String::new()),
                focus_field: 0,
            };
        } else if ap.security == WifiSecurity::Enterprise && !ap.saved {
            self.input_mode = InputMode::Password;
            self.modal = Modal::Enterprise {
                ssid: ap.ssid,
                eap: EapMethod::Peap,
                identity: String::new(),
                password: Zeroizing::new(String::new()),
                focus_field: 1,
            };
        } else if ap.security.requires_password() && !ap.saved {
            self.input_mode = InputMode::Password;
            self.modal = Modal::Password {
                ssid: ap.ssid,
                buffer: Zeroizing::new(String::new()),
            };
        } else {
            self.spawn_connect_ap(ap, None);
        }
    }

    fn spawn_connect_by_ssid(&mut self, ssid: &str, pw: Option<Zeroizing<String>>) {
        if let Some(ap) = self.networks.iter().find(|a| a.ssid == ssid).cloned() {
            self.spawn_connect_ap(ap, pw);
        }
    }

    fn spawn_connect_ap(&mut self, ap: AccessPoint, pw: Option<Zeroizing<String>>) {
        let Some(backend) = self.backend.clone() else {
            return;
        };
        let tx = self.bg_tx.clone();
        let ssid = ap.ssid.clone();
        self.status_message = Some(tr("conn.connecting").replace("%{ssid}", &ssid));
        let ok_msg = tr("conn.connected_to").replace("%{ssid}", &ssid);
        tokio::spawn(async move {
            let res = backend
                .connect_wifi(&ap, pw.as_deref().map(String::as_str))
                .await
                .map(|()| ok_msg);
            let _ = tx.send(BgEvent::OpResult(res));
        });
    }

    fn handle_bg_event(&mut self, ev: BgEvent) {
        match ev {
            BgEvent::ScanFinished(Ok(list)) => {
                self.scanning = false;
                self.networks = list;
                self.clamp_selection();
            }
            BgEvent::ScanFinished(Err(e)) => {
                self.scanning = false;
                self.status_message = Some(format!("Scan error: {e}"));
            }
            BgEvent::PortalChecked(portal) => {
                if let Some(url) = &portal {
                    maybe_open_desktop_portal(url);
                }
                self.portal_url = portal;
            }
            BgEvent::HotspotRefreshed(hs) => {
                self.active_hotspot = hs;
            }
            BgEvent::DepsMissing {
                packages,
                command,
                cfg,
            } => {
                self.status_message = None;
                self.modal = Modal::InstallDeps {
                    packages,
                    command,
                    pending_hotspot: cfg,
                };
            }
            BgEvent::DepsInstalled {
                result: Ok(()),
                cfg,
            } => {
                self.status_message = Some(tr("deps.installed"));
                self.spawn_start_hotspot(cfg);
            }
            BgEvent::DepsInstalled { result: Err(e), .. } => {
                self.status_message = Some(format!("{}: {e}", tr("deps.failed")));
            }
            BgEvent::OpResult(Ok(msg)) => {
                self.status_message = Some(msg);
                self.trigger_scan();
            }
            BgEvent::OpResult(Err(e)) => {
                self.status_message = Some(format!("Error: {e}"));
            }
            BgEvent::HighRiskRecorded {
                entry,
                entries,
                cursor,
            } => {
                self.cached_snapshots = entries;
                self.snapshot_cursor = cursor;
                self.history_selected = self.cached_snapshots.len().saturating_sub(1);
                let guard = SafeRevertGuard::start(
                    entry.id,
                    entry.description.clone(),
                    Duration::from_secs(SAFE_REVERT_SECS),
                    Arc::clone(&self.snapshots),
                    Arc::clone(&self.applier),
                    Some(self.revert_tx.clone()),
                );
                self.safe_revert = Some(guard);
                self.modal = Modal::SafeRevert {
                    description: entry.description,
                };
            }
            BgEvent::UndoRedoFinished {
                is_undo,
                result,
                entries,
                cursor,
            } => {
                self.cached_snapshots = entries;
                self.snapshot_cursor = cursor;
                self.clamp_selection();
                self.tuning_status = read_current_tuning_status();
                match result {
                    Ok(Some(entry)) => {
                        let key = if is_undo {
                            "history.undo_done"
                        } else {
                            "history.redo_done"
                        };
                        self.status_message = Some(
                            tr(key)
                                .replace("%{id}", &entry.id.to_string())
                                .replace("%{desc}", &entry.description),
                        );
                        self.trigger_scan();
                    }
                    Ok(None) => {
                        let key = if is_undo {
                            "history.nothing_undo"
                        } else {
                            "history.nothing_redo"
                        };
                        self.status_message = Some(tr(key));
                    }
                    Err(e) => {
                        self.status_message = Some(format!("Error: {e}"));
                    }
                }
            }
            BgEvent::PrivilegeNeeded { pending, error } => {
                self.pending_priv_op = Some(pending);
                self.input_mode = InputMode::Password;
                self.modal = Modal::SudoPassword {
                    buffer: Zeroizing::new(String::new()),
                    error,
                };
            }
            BgEvent::PrivilegeVerified(Ok(())) => {
                if let Some(op) = self.pending_priv_op.take() {
                    match op {
                        PendingPrivOp::Undo => self.spawn_undo_redo(true),
                        PendingPrivOp::Redo => self.spawn_undo_redo(false),
                        PendingPrivOp::OptimizerApplyCustom {
                            config,
                            preset_hint,
                            mode,
                        } => {
                            self.spawn_apply_custom_optimizer(config, preset_hint, mode);
                        }
                        PendingPrivOp::StartHotspot(cfg) => self.spawn_start_hotspot(cfg),
                        PendingPrivOp::StopHotspot => self.spawn_stop_hotspot(),
                        PendingPrivOp::InstallDepsAndStartHotspot { packages, cfg } => {
                            self.spawn_install_hotspot_deps(packages, cfg);
                        }
                    }
                }
            }
            BgEvent::PrivilegeVerified(Err(_)) => {
                self.input_mode = InputMode::Password;
                self.modal = Modal::SudoPassword {
                    buffer: Zeroizing::new(String::new()),
                    error: Some(tr("sudo.auth_failed")),
                };
            }
            BgEvent::DiagnosticsUpdated(snap) => {
                self.diagnostics = snap;
            }
            BgEvent::BufferbloatFinished(res) => {
                self.bufferbloat_running = false;
                match res {
                    Ok(bloat) => {
                        self.status_message = Some(format!(
                            "Bufferbloat Grade {} (+{:.1} ms)",
                            bloat.grade, bloat.bloat_delta_ms
                        ));
                        self.bufferbloat_result = Some(bloat);
                    }
                    Err(e) => {
                        self.status_message = Some(format!("Bufferbloat error: {e}"));
                    }
                }
            }
            BgEvent::OptimizerFinished {
                result,
                entries,
                cursor,
            } => {
                self.cached_snapshots = entries;
                self.snapshot_cursor = cursor;
                self.tuning_status = read_current_tuning_status();
                match result {
                    Ok(rep) => {
                        let mode_s = match rep.mode {
                            ApplyMode::Runtime => "runtime",
                            ApplyMode::Persistent => "persistent",
                        };
                        self.status_message = Some(
                            tr("opt.applied")
                                .replace("%{preset}", &rep.label)
                                .replace("%{mode}", mode_s),
                        );
                        self.last_apply_report = Some(rep);
                    }
                    Err(e) => {
                        self.status_message = Some(format!("Optimizer error: {e}"));
                    }
                }
            }
            BgEvent::HotspotStarted(Ok(info)) => {
                let ssid = info.ssid.clone();
                let payload = info.qr_payload();
                self.active_hotspot = Some(info);
                self.status_message = Some(
                    tr("hotspot.active_status")
                        .replace("%{ssid}", &ssid)
                        .replace("%{note}", &tr("hotspot.persists_note")),
                );
                if let Ok(lines) = render_qr_lines(&payload, self.icons.ascii) {
                    self.modal = Modal::Qr {
                        title: tr("hotspot.qr_title").replace("%{ssid}", &ssid),
                        lines,
                        subtitle: ssid,
                    };
                }
            }
            BgEvent::HotspotStarted(Err(e)) => {
                self.status_message = Some(format!("Hotspot error: {e}"));
            }
            BgEvent::HotspotStopped(Ok(())) => {
                self.active_hotspot = None;
                self.status_message = Some(tr("hotspot.stopped"));
                self.trigger_scan();
            }
            BgEvent::HotspotStopped(Err(e)) => {
                self.status_message = Some(format!("Hotspot stop error: {e}"));
            }
            BgEvent::QrReady {
                title,
                lines,
                subtitle,
            } => {
                self.modal = Modal::Qr {
                    title,
                    lines,
                    subtitle,
                };
            }
            BgEvent::ProfilesLoaded(list, import_rep) => {
                self.profiles = list;
                let max_src = self.optimizer_sources().len().saturating_sub(1);
                if self.optimizer_selected > max_src {
                    self.optimizer_selected = max_src;
                }
                if let Some(rep) = import_rep.filter(|r| r.imported > 0) {
                    self.status_message = Some(
                        tr("conn.imported_profiles").replace("%{count}", &rep.imported.to_string()),
                    );
                }
            }
        }
    }

    fn handle_revert_outcome(&mut self, outcome: SafeRevertOutcome) {
        self.safe_revert = None;
        if matches!(self.modal, Modal::SafeRevert { .. }) {
            self.modal = Modal::None;
        }
        match outcome {
            SafeRevertOutcome::Confirmed => {
                self.status_message = Some(tr("revert.confirmed"));
            }
            SafeRevertOutcome::Reverted(Ok(Some(_))) => {
                self.status_message = Some(tr("revert.reverted"));
                let store = Arc::clone(&self.snapshots);
                if let Ok(guard) = store.try_lock() {
                    self.cached_snapshots = guard.entries().to_vec();
                    self.snapshot_cursor = guard.cursor();
                }
                self.trigger_scan();
            }
            SafeRevertOutcome::Reverted(Ok(None)) => {}
            SafeRevertOutcome::Reverted(Err(e)) => {
                self.status_message = Some(format!("Revert error: {e}"));
            }
        }
    }
}

fn fuzzy_match(haystack: &str, needle: &str) -> bool {
    if haystack.contains(needle) {
        return true;
    }
    let mut chars = needle.chars().peekable();
    for ch in haystack.chars() {
        if chars.peek() == Some(&ch) {
            chars.next();
        }
    }
    chars.peek().is_none()
}

fn is_headless_session() -> bool {
    let ssh = std::env::var("SSH_CONNECTION").is_ok() || std::env::var("SSH_TTY").is_ok();
    let gui = std::env::var("DISPLAY").is_ok() || std::env::var("WAYLAND_DISPLAY").is_ok();
    ssh || !gui
}

fn maybe_open_desktop_portal(url: &str) {
    if !is_headless_session() {
        let _ = std::process::Command::new("xdg-open")
            .arg(url)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }
}

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), DisableMouseCapture, LeaveAlternateScreen);
    }
}

pub async fn run_tui(backend: Option<Arc<dyn NetworkBackend>>, force_ascii: bool) -> Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    let _guard = TerminalGuard;

    let term_backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(term_backend)?;

    let mut app = App::new(backend, force_ascii);
    app.trigger_scan();
    app.trigger_diagnostics_probe();
    app.trigger_profile_auto_import();

    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<io::Result<Event>>();
    std::thread::spawn(move || {
        loop {
            match event::poll(Duration::from_millis(250)) {
                Ok(true) => {
                    if ev_tx.send(event::read()).is_err() {
                        break;
                    }
                }
                Ok(false) => {}
                Err(e) => {
                    let _ = ev_tx.send(Err(e));
                    break;
                }
            }
        }
    });

    let mut refresh_tick = tokio::time::interval(Duration::from_secs(10));
    refresh_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    refresh_tick.tick().await;

    let mut diag_tick = tokio::time::interval(Duration::from_secs(15));
    diag_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    diag_tick.tick().await;

    let mut ui_tick = tokio::time::interval(Duration::from_millis(250));
    ui_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        terminal.draw(|frame| views::draw(frame, &app))?;
        if app.should_quit {
            break;
        }

        tokio::select! {
            maybe_ev = ev_rx.recv() => {
                match maybe_ev {
                    Some(Ok(Event::Key(key))) => app.handle_key(key),
                    Some(Ok(Event::Mouse(mouse))) => app.handle_mouse(mouse),
                    Some(Ok(_)) => {}
                    Some(Err(_)) | None => break,
                }
            }
            Some(bg) = app.bg_rx.recv() => {
                app.handle_bg_event(bg);
            }
            Some(outcome) = app.revert_rx.recv() => {
                app.handle_revert_outcome(outcome);
            }
            _ = ui_tick.tick() => {
                // Keeps SafeRevert countdown & animations fresh
            }
            _ = diag_tick.tick() => {
                app.trigger_diagnostics_probe();
            }
            _ = refresh_tick.tick() => {
                if !app.scanning && matches!(app.modal, Modal::None) {
                    app.trigger_scan();
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::diagnostics::HopLatency;
    use crate::core::privilege::{CommandOutput, PrivilegedRunner};
    use crate::core::snapshot::SysctlDiff;
    use crossterm::event::KeyModifiers;
    use ratatui::backend::TestBackend;

    struct DummyRunner;
    impl PrivilegedRunner for DummyRunner {
        fn is_root(&self) -> bool {
            false
        }
        fn run_direct<'a>(
            &'a self,
            _program: &'a str,
            _args: &'a [&'a str],
        ) -> crate::core::privilege::BoxFuture<'a, std::result::Result<CommandOutput, PrivilegeError>>
        {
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
            _password: &'a str,
            _program: &'a str,
            _args: &'a [&'a str],
        ) -> crate::core::privilege::BoxFuture<'a, std::result::Result<CommandOutput, PrivilegeError>>
        {
            Box::pin(async {
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            })
        }
    }

    fn test_privilege() -> Arc<PrivilegeManager> {
        Arc::new(PrivilegeManager::with_runner(
            Duration::from_secs(60),
            Arc::new(DummyRunner),
        ))
    }

    fn sample_aps() -> Vec<AccessPoint> {
        vec![
            AccessPoint {
                ssid: "Alpha_5G".into(),
                bssid: "00:11:22:33:44:55".into(),
                strength: 90,
                dbm: -37,
                frequency: 5180,
                security: WifiSecurity::Wpa3,
                connected: true,
                saved: true,
                hidden: false,
                ap_path: "/ap/1".into(),
                device_path: "/dev/1".into(),
                active_conn_path: Some("/active/1".into()),
            },
            AccessPoint {
                ssid: "辦公室網路".into(),
                bssid: "00:11:22:33:44:66".into(),
                strength: 65,
                dbm: -55,
                frequency: 2412,
                security: WifiSecurity::Wpa2,
                connected: false,
                saved: false,
                hidden: false,
                ap_path: "/ap/2".into(),
                device_path: "/dev/1".into(),
                active_conn_path: None,
            },
        ]
    }

    #[test]
    fn hot_language_theme_filter_and_qr_modal_render() {
        let _lock = crate::tui::LOCALE_TEST_LOCK.lock().unwrap();
        rust_i18n::set_locale("en");
        let mut app = App::new_in_memory(None, true, test_privilege());
        app.networks = sample_aps();

        let backend = TestBackend::new(100, 28);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| views::draw(f, &app)).unwrap();

        app.handle_key(KeyEvent::new(KeyCode::Char('L'), KeyModifiers::SHIFT));
        assert_eq!(&*rust_i18n::locale(), "zh-TW");
        app.handle_key(KeyEvent::new(KeyCode::Char('t'), KeyModifiers::NONE));
        assert_eq!(app.theme_idx, 1);

        app.handle_key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE));
        assert!(matches!(app.modal, Modal::Qr { .. }));
        terminal.draw(|f| views::draw(f, &app)).unwrap();

        app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        assert!(matches!(app.modal, Modal::None));

        app.handle_key(KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE));
        app.handle_key(KeyEvent::new(KeyCode::Char('辦'), KeyModifiers::NONE));
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(app.filtered_networks().len(), 1);
        assert_eq!(app.filtered_networks()[0].ssid, "辦公室網路");
    }

    #[tokio::test]
    async fn history_tab_undo_redo_and_modals_work() {
        let priv_mgr = test_privilege();
        priv_mgr.cache_password(Zeroizing::new("secret".into()));
        let mut app = App::new_in_memory(None, true, priv_mgr);

        {
            let mut store = app.snapshots.lock().await;
            let entry = store
                .record(
                    "Enable BBR",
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
            app.cached_snapshots = store.entries().to_vec();
            app.snapshot_cursor = store.cursor();
            assert_eq!(entry.id, 1);
        }

        app.handle_key(KeyEvent::new(KeyCode::Char('4'), KeyModifiers::NONE));
        assert_eq!(app.active_tab, 3);
        let mut terminal = Terminal::new(TestBackend::new(100, 28)).unwrap();
        terminal.draw(|f| views::draw(f, &app)).unwrap();

        app.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::NONE));
        let ev = tokio::time::timeout(Duration::from_secs(1), app.bg_rx.recv())
            .await
            .unwrap()
            .unwrap();
        app.handle_bg_event(ev);
        assert_eq!(app.snapshot_cursor, 0);

        app.handle_key(KeyEvent::new(KeyCode::Char('r'), KeyModifiers::NONE));
        let ev2 = tokio::time::timeout(Duration::from_secs(1), app.bg_rx.recv())
            .await
            .unwrap()
            .unwrap();
        app.handle_bg_event(ev2);
        assert_eq!(app.snapshot_cursor, 1);

        app.modal = Modal::SudoPassword {
            buffer: Zeroizing::new(String::new()),
            error: Some("bad".into()),
        };
        app.handle_key(KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE));
        app.handle_key(KeyEvent::new(KeyCode::Char('b'), KeyModifiers::NONE));
        terminal.draw(|f| views::draw(f, &app)).unwrap();
        app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        assert!(matches!(app.modal, Modal::None));

        app.safe_revert = Some(SafeRevertGuard::start(
            1,
            "Disconnect Wi-Fi".into(),
            Duration::from_secs(15),
            Arc::clone(&app.snapshots),
            Arc::clone(&app.applier),
            Some(app.revert_tx.clone()),
        ));
        app.modal = Modal::SafeRevert {
            description: "Disconnect Wi-Fi".into(),
        };
        terminal.draw(|f| views::draw(f, &app)).unwrap();
        app.handle_key(KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE));
        assert!(matches!(app.modal, Modal::None));
        assert!(app.safe_revert.is_none());
    }

    #[tokio::test]
    async fn saved_wifi_connects_without_password_prompt() {
        struct RecordingBackend {
            calls: StdMutex<Vec<(String, Option<String>)>>,
        }
        impl NetworkBackend for RecordingBackend {
            fn scan_wifi(&self) -> crate::core::nm_dbus::BoxFuture<'_, Result<Vec<AccessPoint>>> {
                Box::pin(async { Ok(Vec::new()) })
            }
            fn connect_wifi<'a>(
                &'a self,
                ap: &'a AccessPoint,
                password: Option<&'a str>,
            ) -> crate::core::nm_dbus::BoxFuture<'a, Result<()>> {
                self.calls
                    .lock()
                    .unwrap()
                    .push((ap.ssid.clone(), password.map(str::to_string)));
                Box::pin(async { Ok(()) })
            }
            fn disconnect_wifi<'a>(
                &'a self,
                _ap: &'a AccessPoint,
            ) -> crate::core::nm_dbus::BoxFuture<'a, Result<()>> {
                Box::pin(async { Ok(()) })
            }
            fn check_portal(&self) -> crate::core::nm_dbus::BoxFuture<'_, Result<Option<String>>> {
                Box::pin(async { Ok(None) })
            }
        }

        let backend = Arc::new(RecordingBackend {
            calls: StdMutex::new(Vec::new()),
        });
        let mut app = App::new_in_memory(Some(backend.clone()), true, test_privilege());
        app.networks = vec![
            AccessPoint {
                ssid: "SavedNet".into(),
                bssid: "00:11:22:33:44:01".into(),
                strength: 80,
                dbm: -44,
                frequency: 5180,
                security: WifiSecurity::Wpa2,
                connected: false,
                saved: true,
                hidden: false,
                ap_path: "/ap/saved".into(),
                device_path: "/dev/1".into(),
                active_conn_path: None,
            },
            AccessPoint {
                ssid: "NewNet".into(),
                bssid: "00:11:22:33:44:02".into(),
                strength: 70,
                dbm: -51,
                frequency: 2412,
                security: WifiSecurity::Wpa3,
                connected: false,
                saved: false,
                hidden: false,
                ap_path: "/ap/new".into(),
                device_path: "/dev/1".into(),
                active_conn_path: None,
            },
        ];

        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert!(matches!(app.modal, Modal::None));
        let ev = tokio::time::timeout(Duration::from_secs(1), app.bg_rx.recv())
            .await
            .unwrap()
            .unwrap();
        app.handle_bg_event(ev);
        assert_eq!(
            *backend.calls.lock().unwrap(),
            vec![("SavedNet".into(), None)]
        );

        app.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE));
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert!(matches!(app.modal, Modal::Password { .. }));
    }

    #[tokio::test]
    async fn optimizer_diagnostics_enterprise_and_hotspot_modals_render() {
        let priv_mgr = test_privilege();
        priv_mgr.cache_password(Zeroizing::new("pw".into()));
        let mut app = App::new_in_memory(None, true, priv_mgr);

        // Tab 1: Optimizer apply
        app.handle_key(KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE));
        assert_eq!(app.active_tab, 1);
        app.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE));
        assert_eq!(app.optimizer_selected, 1);

        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        terminal.draw(|f| views::draw(f, &app)).unwrap();

        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        let ev = tokio::time::timeout(Duration::from_secs(1), app.bg_rx.recv())
            .await
            .unwrap()
            .unwrap();
        app.handle_bg_event(ev);
        assert!(app.last_apply_report.is_some());

        // Tab 2: Diagnostics + Bufferbloat render
        app.handle_key(KeyEvent::new(KeyCode::Char('3'), KeyModifiers::NONE));
        app.diagnostics = DiagnosticsSnapshot {
            gateway: HopLatency {
                target: "192.168.1.1".into(),
                rtt_ms: Some(1.4),
                error: None,
            },
            wan: HopLatency {
                target: "1.1.1.1".into(),
                rtt_ms: Some(11.2),
                error: None,
            },
            dns: HopLatency {
                target: "cloudflare.com".into(),
                rtt_ms: Some(7.8),
                error: None,
            },
            timestamp_unix: 100,
        };
        app.bufferbloat_result = Some(BufferbloatResult {
            idle_avg_ms: 11.2,
            loaded_avg_ms: 13.8,
            loaded_p95_ms: 16.0,
            bloat_delta_ms: 2.6,
            grade: "A+".into(),
            samples_idle: 3,
            samples_loaded: 15,
            duration_secs: 5.0,
        });
        terminal.draw(|f| views::draw(f, &app)).unwrap();

        // Tab 0: Enterprise 802.1X modal
        app.handle_key(KeyEvent::new(KeyCode::Char('1'), KeyModifiers::NONE));
        app.networks = vec![AccessPoint {
            ssid: "Corp8021X".into(),
            bssid: "00:11:22:33:44:99".into(),
            strength: 85,
            dbm: -40,
            frequency: 5200,
            security: WifiSecurity::Enterprise,
            connected: false,
            saved: false,
            hidden: false,
            ap_path: "/ap/corp".into(),
            device_path: "/dev/1".into(),
            active_conn_path: None,
        }];
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert!(matches!(app.modal, Modal::Enterprise { .. }));
        app.handle_key(KeyEvent::new(KeyCode::BackTab, KeyModifiers::SHIFT));
        app.handle_key(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));
        terminal.draw(|f| views::draw(f, &app)).unwrap();
        app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        assert!(matches!(app.modal, Modal::None));

        // Hotspot modal
        app.handle_key(KeyEvent::new(KeyCode::Char('H'), KeyModifiers::SHIFT));
        assert!(matches!(app.modal, Modal::Hotspot { .. }));
        terminal.draw(|f| views::draw(f, &app)).unwrap();
        app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        assert!(matches!(app.modal, Modal::None));

        // Hidden SSID modal
        app.handle_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::NONE));
        assert!(matches!(app.modal, Modal::HiddenWifi { .. }));
        app.handle_key(KeyEvent::new(KeyCode::Char('S'), KeyModifiers::SHIFT));
        app.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
        app.handle_key(KeyEvent::new(KeyCode::Char('p'), KeyModifiers::NONE));
        terminal.draw(|f| views::draw(f, &app)).unwrap();
        app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        assert!(matches!(app.modal, Modal::None));
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn hotspot_info_toggle_stop_and_custom_optimizer_profile_save_work() {
        let _lock = crate::tui::LOCALE_TEST_LOCK.lock().unwrap();
        let prev_loc = rust_i18n::locale().to_string();
        rust_i18n::set_locale("en");

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let prof_dir =
            std::env::temp_dir().join(format!("yanm-tui-opt-{}-{nanos}", std::process::id()));

        struct HotspotMockBackend {
            stopped: StdMutex<Vec<String>>,
        }
        impl NetworkBackend for HotspotMockBackend {
            fn scan_wifi(&self) -> crate::core::nm_dbus::BoxFuture<'_, Result<Vec<AccessPoint>>> {
                Box::pin(async { Ok(Vec::new()) })
            }
            fn connect_wifi<'a>(
                &'a self,
                _ap: &'a AccessPoint,
                _password: Option<&'a str>,
            ) -> crate::core::nm_dbus::BoxFuture<'a, Result<()>> {
                Box::pin(async { Ok(()) })
            }
            fn disconnect_wifi<'a>(
                &'a self,
                _ap: &'a AccessPoint,
            ) -> crate::core::nm_dbus::BoxFuture<'a, Result<()>> {
                Box::pin(async { Ok(()) })
            }
            fn check_portal(&self) -> crate::core::nm_dbus::BoxFuture<'_, Result<Option<String>>> {
                Box::pin(async { Ok(None) })
            }
            fn stop_hotspot<'a>(
                &'a self,
                path: &'a str,
            ) -> crate::core::nm_dbus::BoxFuture<'a, Result<()>> {
                self.stopped.lock().unwrap().push(path.to_string());
                Box::pin(async { Ok(()) })
            }
        }

        let backend = Arc::new(HotspotMockBackend {
            stopped: StdMutex::new(Vec::new()),
        });
        let priv_mgr = test_privilege();
        priv_mgr.cache_password(Zeroizing::new("pw".into()));
        let mut app = App::new_in_memory(Some(backend.clone()), true, priv_mgr);
        app.profile_store = ProfileStore::new(prof_dir.clone());
        app.active_hotspot = Some(ActiveHotspotInfo {
            active_conn_path: "/org/freedesktop/NetworkManager/ActiveConnection/9".into(),
            connection_name: "yanm-hotspot".into(),
            ssid: "YanmShare".into(),
            password: Some("secretpw".into()),
            interface: "wlan1_mock".into(),
            uplink_interface: Some("wlan0".into()),
            uplink_ssid: Some("UpstreamWifi".into()),
            ip_address: Some("10.42.0.1/24".into()),
            band: Some("bg".into()),
            channel: Some(13),
            frequency: Some(2472),
            security: WifiSecurity::Wpa2,
            connected_clients: 2,
            is_virtual_ap: true,
        });

        let mut terminal = Terminal::new(TestBackend::new(110, 32)).unwrap();
        terminal.draw(|f| views::draw(f, &app)).unwrap();

        // Toggle secret, open HotspotInfo modal, then stop hotspot
        app.handle_key(KeyEvent::new(KeyCode::Char('v'), KeyModifiers::NONE));
        assert!(app.show_hotspot_password);
        app.handle_key(KeyEvent::new(KeyCode::Char('H'), KeyModifiers::SHIFT));
        assert!(matches!(app.modal, Modal::HotspotInfo));
        terminal.draw(|f| views::draw(f, &app)).unwrap();
        app.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE));
        let ev = tokio::time::timeout(Duration::from_secs(1), app.bg_rx.recv())
            .await
            .unwrap()
            .unwrap();
        app.handle_bg_event(ev);
        assert!(app.active_hotspot.is_none());
        assert_eq!(
            *backend.stopped.lock().unwrap(),
            vec!["/org/freedesktop/NetworkManager/ActiveConnection/9"]
        );

        // Switch to Optimizer tab, edit parameter, add custom sysctl, delete, save profile
        app.handle_key(KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE));
        assert_eq!(app.active_tab, 1);

        // Select High-Throughput preset (has 20-char "4096 131072 16777216" tcp_rmem) and render wide terminal
        app.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE));
        let mut wide_term = Terminal::new(TestBackend::new(140, 34)).unwrap();
        wide_term.draw(|f| views::draw(f, &app)).unwrap();
        let buf_text: String = wide_term
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(buf_text.contains("TCP Recv Window"));
        assert!(buf_text.contains("4096 131072 16777216"));

        // Hot-switch to zh-TW and verify localized preset/parameter text appears
        app.handle_key(KeyEvent::new(KeyCode::Char('L'), KeyModifiers::SHIFT));
        assert_eq!(&*rust_i18n::locale(), "zh-TW");
        let mut zh_term = Terminal::new(TestBackend::new(140, 34)).unwrap();
        zh_term.draw(|f| views::draw(f, &app)).unwrap();
        let zh_compact: String = zh_term
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect::<String>()
            .replace(' ', "");
        assert!(
            zh_compact.contains("TCP接收視窗"),
            "zh_compact was: {zh_compact}"
        );
        assert!(zh_compact.contains("高吞吐量"));

        // Verify DepsMissing opens InstallDeps modal, renders cleanly, Esc cancels
        app.handle_bg_event(BgEvent::DepsMissing {
            packages: vec!["hostapd".into()],
            command: "sudo pacman -S --noconfirm --needed hostapd".into(),
            cfg: HotspotConfig {
                ssid: "TestHotspot".into(),
                password: "password123".into(),
                band: None,
                share_wifi: true,
            },
        });
        assert!(matches!(app.modal, Modal::InstallDeps { .. }));
        zh_term.draw(|f| views::draw(f, &app)).unwrap();
        app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        assert!(matches!(app.modal, Modal::None));

        // Reset back to "en" before editing
        rust_i18n::set_locale("en");

        app.handle_key(KeyEvent::new(KeyCode::Char('g'), KeyModifiers::NONE));
        app.handle_key(KeyEvent::new(KeyCode::Char('g'), KeyModifiers::NONE));
        app.handle_key(KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE));
        assert!(app.optimizer_focus_params);
        terminal.draw(|f| views::draw(f, &app)).unwrap();

        // Toggle wifi.power_save_off at param 0
        let before_ps = app.optimizer_draft.disable_wifi_power_save;
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(app.optimizer_draft.disable_wifi_power_save, !before_ps);
        assert!(app.optimizer_dirty);

        // Edit param 1 (net.core.default_qdisc -> cake)
        app.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE));
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert!(matches!(app.modal, Modal::EditSysctlParam { .. }));
        terminal.draw(|f| views::draw(f, &app)).unwrap();
        for _ in 0..10 {
            app.handle_key(KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE));
        }
        for c in "cake".chars() {
            app.handle_key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE));
        }
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(app.optimizer_draft.sysctl[0].value, "cake");

        // Add custom net.core.somaxconn=4096
        app.handle_key(KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE));
        assert!(matches!(app.modal, Modal::AddSysctlParam { .. }));
        terminal.draw(|f| views::draw(f, &app)).unwrap();
        for c in "core.somaxconn".chars() {
            app.handle_key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE));
        }
        app.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
        for c in "4096".chars() {
            app.handle_key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE));
        }
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert!(
            app.optimizer_draft
                .sysctl
                .iter()
                .any(|p| p.key == "net.core.somaxconn" && p.value == "4096")
        );

        // Save as profile "my-custom"
        app.handle_key(KeyEvent::new(KeyCode::Char('S'), KeyModifiers::SHIFT));
        assert!(matches!(app.modal, Modal::SaveProfile { .. }));
        terminal.draw(|f| views::draw(f, &app)).unwrap();
        for _ in 0..40 {
            app.handle_key(KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE));
        }
        for c in "my-custom".chars() {
            app.handle_key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE));
        }
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert!(matches!(app.modal, Modal::None));
        let loaded = app.profile_store.load("my-custom").unwrap();
        assert!(!loaded.custom_sysctl.is_empty());

        // Esc exits param focus without quitting app
        app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        assert!(!app.optimizer_focus_params);
        assert!(!app.should_quit);

        let _ = std::fs::remove_dir_all(&prof_dir);
        rust_i18n::set_locale(&prev_loc);
    }

    fn find_text_pos(term: &Terminal<TestBackend>, needle: &str) -> Option<(u16, u16)> {
        let buf = term.backend().buffer();
        for y in 0..buf.area.height {
            let mut line = String::new();
            let mut col_map = Vec::new();
            let mut x = 0u16;
            while x < buf.area.width {
                let sym = buf[(x, y)].symbol();
                let w = unicode_width::UnicodeWidthStr::width(sym).max(1) as u16;
                if !sym.is_empty() {
                    let byte_idx = line.len();
                    line.push_str(sym);
                    col_map.push((byte_idx, x));
                }
                x = x.saturating_add(w);
            }
            if let Some(byte_pos) = line.find(needle) {
                for (b, col) in col_map {
                    if b >= byte_pos {
                        return Some((col, y));
                    }
                }
            }
        }
        None
    }

    fn mouse_click(button: MouseButton, col: u16, row: u16) -> MouseEvent {
        MouseEvent {
            kind: MouseEventKind::Down(button),
            column: col,
            row,
            modifiers: KeyModifiers::NONE,
        }
    }

    fn mouse_scroll(up: bool, col: u16, row: u16) -> MouseEvent {
        MouseEvent {
            kind: if up {
                MouseEventKind::ScrollUp
            } else {
                MouseEventKind::ScrollDown
            },
            column: col,
            row,
            modifiers: KeyModifiers::NONE,
        }
    }

    #[test]
    fn rounded_borders_render_unicode_and_fallback_ascii() {
        let _lock = crate::tui::LOCALE_TEST_LOCK.lock().unwrap();
        let prev = rust_i18n::locale().to_string();
        rust_i18n::set_locale("en");

        let mut app_unicode = App::new_in_memory(None, false, test_privilege());
        app_unicode.icons = Icons::nerd();
        let mut term = Terminal::new(TestBackend::new(100, 28)).unwrap();
        term.draw(|f| views::draw(f, &app_unicode)).unwrap();
        let buf = term.backend().buffer();
        assert_eq!(buf[(0, 0)].symbol(), "╭");
        assert_eq!(buf[(99, 0)].symbol(), "╮");
        assert_eq!(buf[(0, 2)].symbol(), "╰");
        assert_eq!(buf[(99, 2)].symbol(), "╯");

        let app_ascii = App::new_in_memory(None, true, test_privilege());
        term.draw(|f| views::draw(f, &app_ascii)).unwrap();
        assert_eq!(term.backend().buffer()[(0, 0)].symbol(), "┌");

        rust_i18n::set_locale(&prev);
    }

    #[test]
    fn mouse_navigation_clicks_and_scroll_bring_everywhere() {
        let _lock = crate::tui::LOCALE_TEST_LOCK.lock().unwrap();
        let prev = rust_i18n::locale().to_string();
        rust_i18n::set_locale("en");

        let mut app = App::new_in_memory(None, false, test_privilege());
        app.networks = sample_aps();

        let mut term = Terminal::new(TestBackend::new(120, 32)).unwrap();
        term.draw(|f| views::draw(f, &app)).unwrap();

        // Click second connection row -> selects it; click again -> opens Password modal
        let (rx, ry) = find_text_pos(&term, "辦公室網路").unwrap();
        app.handle_mouse(mouse_click(MouseButton::Left, rx, ry));
        assert_eq!(app.selected_index, 1);
        assert!(matches!(app.modal, Modal::None));

        app.handle_mouse(mouse_click(MouseButton::Left, rx, ry));
        assert!(matches!(app.modal, Modal::Password { .. }));

        // Redraw modal, then click outside password modal -> closes modal
        term.draw(|f| views::draw(f, &app)).unwrap();
        app.handle_mouse(mouse_click(MouseButton::Left, 1, 1));
        assert!(matches!(app.modal, Modal::None));

        // Right-click first connection row -> opens QR modal, redraw, click inside -> closes
        term.draw(|f| views::draw(f, &app)).unwrap();
        let (ax, ay) = find_text_pos(&term, "Alpha_5G").unwrap();
        app.handle_mouse(mouse_click(MouseButton::Right, ax, ay));
        assert!(matches!(app.modal, Modal::Qr { .. }));
        term.draw(|f| views::draw(f, &app)).unwrap();
        app.handle_mouse(mouse_click(MouseButton::Left, 60, 15));
        assert!(matches!(app.modal, Modal::None));
        term.draw(|f| views::draw(f, &app)).unwrap();

        // Click Optimizer tab in header
        let (ox, oy) = find_text_pos(&term, "Optimizer (TCP/Sysctl)").unwrap();
        app.handle_mouse(mouse_click(MouseButton::Left, ox, oy));
        assert_eq!(app.active_tab, 1);
        term.draw(|f| views::draw(f, &app)).unwrap();

        // Click High-Throughput preset row
        let (px, py) = find_text_pos(&term, "High-Throughput").unwrap();
        app.handle_mouse(mouse_click(MouseButton::Left, px, py));
        assert_eq!(app.optimizer_selected, 1);
        assert!(!app.optimizer_focus_params);

        // Click a parameter row -> focuses params pane; click again -> toggles/edits
        let (wx, wy) = find_text_pos(&term, "wifi.power_save").unwrap();
        let before_ps = app.optimizer_draft.disable_wifi_power_save;
        app.handle_mouse(mouse_click(MouseButton::Left, wx, wy));
        assert!(app.optimizer_focus_params);
        assert_eq!(app.optimizer_param_selected, 0);
        app.handle_mouse(mouse_click(MouseButton::Left, wx, wy));
        assert_eq!(app.optimizer_draft.disable_wifi_power_save, !before_ps);

        // Scroll down on params pane -> moves param selection down
        app.handle_mouse(mouse_scroll(false, wx, wy));
        assert_eq!(app.optimizer_param_selected, 1);

        // Click Diagnostics & History tabs
        let (dx, dy) = find_text_pos(&term, "Diagnostics (Ping/Bufferbloat)").unwrap();
        app.handle_mouse(mouse_click(MouseButton::Left, dx, dy));
        assert_eq!(app.active_tab, 2);

        let (hx, hy) = find_text_pos(&term, "History (Snapshots)").unwrap();
        app.handle_mouse(mouse_click(MouseButton::Left, hx, hy));
        assert_eq!(app.active_tab, 3);

        // Click theme & locale in header
        let theme_name = app.current_theme().name.clone();
        let (tx, ty) = find_text_pos(&term, &theme_name).unwrap();
        app.handle_mouse(mouse_click(MouseButton::Left, tx, ty));
        assert_eq!(app.theme_idx, 1);

        term.draw(|f| views::draw(f, &app)).unwrap();
        let (lx, ly) = find_text_pos(&term, "| en |").unwrap();
        app.handle_mouse(mouse_click(MouseButton::Left, lx + 2, ly));
        assert_eq!(&*rust_i18n::locale(), "zh-TW");

        // Click ?:Help in footer -> opens Help modal; redraw & click outside -> closes
        term.draw(|f| views::draw(f, &app)).unwrap();
        let (helpx, helpy) = find_text_pos(&term, "?:說明").unwrap();
        app.handle_mouse(mouse_click(MouseButton::Left, helpx, helpy));
        assert!(matches!(app.modal, Modal::Help));
        term.draw(|f| views::draw(f, &app)).unwrap();
        app.handle_mouse(mouse_click(MouseButton::Left, 0, 0));
        assert!(matches!(app.modal, Modal::None));

        rust_i18n::set_locale(&prev);
    }
}
