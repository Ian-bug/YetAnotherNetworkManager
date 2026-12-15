use crate::core::nm_dbus::{
    AccessPoint, NetworkBackend, render_qr_lines, wifi_qr_payload,
};
use crate::core::privilege::{DEFAULT_TTL, PrivilegeError, PrivilegeManager};
use crate::core::snapshot::{
    BoxFuture, DEFAULT_MAX_ENTRIES, NmConnectionDiff, RiskLevel, SAFE_REVERT_SECS,
    SafeRevertGuard, SafeRevertOutcome, SnapshotApplier, SnapshotEntry, SnapshotStore, StateDiff,
    SystemSnapshotApplier, default_db_path,
};
use crate::tui::icons::Icons;
use crate::tui::keymap::{Action, KeyMapper};
use crate::tui::theme::Theme;
use crate::tui::{SUPPORTED_LOCALES, tr, views};
use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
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
    SudoPassword {
        buffer: Zeroizing<String>,
        error: Option<String>,
    },
    SafeRevert {
        description: String,
    },
    Help,
}

#[derive(Debug, Clone, Copy)]
enum PendingPrivOp {
    Undo,
    Redo,
}

enum BgEvent {
    ScanFinished(Result<Vec<AccessPoint>>),
    PortalChecked(Option<String>),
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
                        if let Some(ap) = cached.filter(|a| a.ssid == nm.name || a.ap_path == nm.uuid)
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
                        if let Some(ap) = cached.filter(|a| a.ssid == nm.name || a.ap_path == nm.uuid)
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
    pub networks: Vec<AccessPoint>,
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
        Self::with_store_and_privilege(backend, force_ascii, store, privilege)
    }

    pub fn new_in_memory(
        backend: Option<Arc<dyn NetworkBackend>>,
        force_ascii: bool,
        privilege: Arc<PrivilegeManager>,
    ) -> Self {
        let store = SnapshotStore::in_memory(DEFAULT_MAX_ENTRIES);
        Self::with_store_and_privilege(backend, force_ascii, store, privilege)
    }

    fn with_store_and_privilege(
        backend: Option<Arc<dyn NetworkBackend>>,
        force_ascii: bool,
        store: SnapshotStore,
        privilege: Arc<PrivilegeManager>,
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
            networks: Vec::new(),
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

    pub fn filtered_networks(&self) -> Vec<&AccessPoint> {
        if self.filter_query.trim().is_empty() {
            return self.networks.iter().collect();
        }
        let q = self.filter_query.to_lowercase();
        self.networks
            .iter()
            .filter(|ap| fuzzy_match(&ap.ssid.to_lowercase(), &q) || ap.bssid.to_lowercase().contains(&q))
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

        match self.key_mapper.map_normal(key) {
            Action::Quit => self.should_quit = true,
            Action::MoveUp => {
                if self.active_tab == 3 {
                    self.history_selected = self.history_selected.saturating_sub(1);
                } else {
                    self.selected_index = self.selected_index.saturating_sub(1);
                }
            }
            Action::MoveDown => {
                if self.active_tab == 3 {
                    let len = self.cached_snapshots.len();
                    if len > 0 {
                        self.history_selected = (self.history_selected + 1).min(len - 1);
                    }
                } else {
                    let len = self.filtered_networks().len();
                    if len > 0 {
                        self.selected_index = (self.selected_index + 1).min(len - 1);
                    }
                }
            }
            Action::MoveTop => {
                if self.active_tab == 3 {
                    self.history_selected = 0;
                } else {
                    self.selected_index = 0;
                }
            }
            Action::MoveBottom => {
                if self.active_tab == 3 {
                    self.history_selected = self.cached_snapshots.len().saturating_sub(1);
                } else {
                    self.selected_index = self.filtered_networks().len().saturating_sub(1);
                }
            }
            Action::NextTab => self.active_tab = (self.active_tab + 1) % 4,
            Action::PrevTab => self.active_tab = (self.active_tab + 3) % 4,
            Action::SelectTab(i) => self.active_tab = i.min(3),
            Action::Rescan => self.trigger_scan(),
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
            Action::Activate => self.activate_selected(),
            Action::None => {}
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

            if let Err(err) = &op_res {
                if let Some(priv_err) = err.downcast_ref::<PrivilegeError>() {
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

    fn open_qr_modal(&mut self) {
        if let Some(portal_url) = &self.portal_url {
            if let Ok(lines) = render_qr_lines(portal_url, self.icons.ascii) {
                self.modal = Modal::Qr {
                    title: "Captive Portal".into(),
                    lines,
                    subtitle: portal_url.clone(),
                };
                return;
            }
        }

        let Some(ap) = self.filtered_networks().get(self.selected_index).copied().cloned() else {
            return;
        };
        let payload = wifi_qr_payload(&ap.ssid, ap.security, None, ap.hidden);
        if let Ok(lines) = render_qr_lines(&payload, self.icons.ascii) {
            let subtitle = format!(
                "{} ({})",
                if ap.ssid.is_empty() {
                    tr("conn.hidden_ssid")
                } else {
                    ap.ssid
                },
                ap.security.label()
            );
            self.modal = Modal::Qr {
                title: tr("qr.title"),
                lines,
                subtitle,
            };
        }
    }

    fn activate_selected(&mut self) {
        if self.active_tab != 0 {
            return;
        }
        let Some(ap) = self.filtered_networks().get(self.selected_index).copied().cloned() else {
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
                                before: BTreeMap::from([("state".into(), Some("connected".into()))]),
                                after: BTreeMap::from([(
                                    "state".into(),
                                    Some("disconnected".into()),
                                )]),
                            }],
                            ..Default::default()
                        };
                        let mut guard = store.lock().await;
                        match guard.record(
                            format!("Disconnect {ssid}"),
                            RiskLevel::High,
                            diff,
                        ) {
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
        self.status_message = Some(format!("Connecting to {ssid}..."));
        tokio::spawn(async move {
            let res = backend
                .connect_wifi(&ap, pw.as_deref().map(String::as_str))
                .await
                .map(|()| format!("Connected to {ssid}"));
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
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

pub async fn run_tui(backend: Option<Arc<dyn NetworkBackend>>, force_ascii: bool) -> Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let _guard = TerminalGuard;

    let term_backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(term_backend)?;

    let mut app = App::new(backend, force_ascii);
    app.trigger_scan();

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
                // Redraws loop cleanly when SafeRevert countdown is active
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
    use crate::core::nm_dbus::WifiSecurity;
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
        ) -> crate::core::privilege::BoxFuture<'a, std::result::Result<CommandOutput, PrivilegeError>> {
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
        ) -> crate::core::privilege::BoxFuture<'a, std::result::Result<CommandOutput, PrivilegeError>> {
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

        // Switch to History tab and render
        app.handle_key(KeyEvent::new(KeyCode::Char('4'), KeyModifiers::NONE));
        assert_eq!(app.active_tab, 3);
        let mut terminal = Terminal::new(TestBackend::new(100, 28)).unwrap();
        terminal.draw(|f| views::draw(f, &app)).unwrap();

        // Trigger undo via 'u' and process background event
        app.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::NONE));
        let ev = tokio::time::timeout(Duration::from_secs(1), app.bg_rx.recv())
            .await
            .unwrap()
            .unwrap();
        app.handle_bg_event(ev);
        assert_eq!(app.snapshot_cursor, 0);

        // Trigger redo via 'r'
        app.handle_key(KeyEvent::new(KeyCode::Char('r'), KeyModifiers::NONE));
        let ev2 = tokio::time::timeout(Duration::from_secs(1), app.bg_rx.recv())
            .await
            .unwrap()
            .unwrap();
        app.handle_bg_event(ev2);
        assert_eq!(app.snapshot_cursor, 1);

        // Sudo modal masks input and dismisses on Esc
        app.modal = Modal::SudoPassword {
            buffer: Zeroizing::new(String::new()),
            error: Some("bad".into()),
        };
        app.handle_key(KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE));
        app.handle_key(KeyEvent::new(KeyCode::Char('b'), KeyModifiers::NONE));
        terminal.draw(|f| views::draw(f, &app)).unwrap();
        app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        assert!(matches!(app.modal, Modal::None));

        // Safe revert modal renders countdown and confirms on 'y'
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

        // Saved AP: Enter connects directly without password modal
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

        // Unsaved AP: Enter opens password modal
        app.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE));
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert!(matches!(app.modal, Modal::Password { .. }));
    }
}
