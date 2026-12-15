use crate::core::nm_dbus::{
    AccessPoint, NetworkBackend, render_qr_lines, wifi_qr_payload,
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
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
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
    Help,
}

enum BgEvent {
    ScanFinished(Result<Vec<AccessPoint>>),
    PortalChecked(Option<String>),
    OpResult(Result<String>),
}

pub struct App {
    pub backend: Option<Arc<dyn NetworkBackend>>,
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
    key_mapper: KeyMapper,
    bg_tx: mpsc::UnboundedSender<BgEvent>,
    bg_rx: mpsc::UnboundedReceiver<BgEvent>,
}

impl App {
    pub fn new(backend: Option<Arc<dyn NetworkBackend>>, force_ascii: bool) -> Self {
        let themes = Theme::load_all();
        let current_loc = rust_i18n::locale();
        let locale_idx = SUPPORTED_LOCALES
            .iter()
            .position(|l| *l == &*current_loc)
            .unwrap_or(0);
        let (bg_tx, bg_rx) = mpsc::unbounded_channel();

        Self {
            backend,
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
            key_mapper: KeyMapper::default(),
            bg_tx,
            bg_rx,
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
                self.selected_index = self.selected_index.saturating_sub(1);
            }
            Action::MoveDown => {
                let len = self.filtered_networks().len();
                if len > 0 {
                    self.selected_index = (self.selected_index + 1).min(len - 1);
                }
            }
            Action::MoveTop => self.selected_index = 0,
            Action::MoveBottom => {
                let len = self.filtered_networks().len();
                self.selected_index = len.saturating_sub(1);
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
            Action::Activate => self.activate_selected(),
            Action::None => {}
        }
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
            let tx = self.bg_tx.clone();
            let ssid = ap.ssid.clone();
            tokio::spawn(async move {
                let res = backend
                    .disconnect_wifi(&ap)
                    .await
                    .map(|()| format!("Disconnected {ssid}"));
                let _ = tx.send(BgEvent::OpResult(res));
            });
        } else if ap.security.requires_password() {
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
    // Consume first immediate tick
    refresh_tick.tick().await;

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
    use crossterm::event::KeyModifiers;
    use ratatui::backend::TestBackend;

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
                hidden: false,
                ap_path: "/ap/2".into(),
                device_path: "/dev/1".into(),
                active_conn_path: None,
            },
        ]
    }

    #[test]
    fn hot_language_theme_filter_and_qr_modal_render() {
        rust_i18n::set_locale("en");
        let mut app = App::new(None, true);
        app.networks = sample_aps();

        // Render initial connections table on TestBackend
        let backend = TestBackend::new(100, 28);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| views::draw(f, &app)).unwrap();

        // Switch language with 'L' & theme with 't'
        app.handle_key(KeyEvent::new(KeyCode::Char('L'), KeyModifiers::SHIFT));
        assert_eq!(&*rust_i18n::locale(), "zh-TW");
        app.handle_key(KeyEvent::new(KeyCode::Char('t'), KeyModifiers::NONE));
        assert_eq!(app.theme_idx, 1);

        // Open QR modal with 'q' and render
        app.handle_key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE));
        assert!(matches!(app.modal, Modal::Qr { .. }));
        terminal.draw(|f| views::draw(f, &app)).unwrap();

        // Dismiss QR modal with Esc
        app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        assert!(matches!(app.modal, Modal::None));

        // Fuzzy SSID filter '/'
        app.handle_key(KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE));
        app.handle_key(KeyEvent::new(KeyCode::Char('辦'), KeyModifiers::NONE));
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(app.filtered_networks().len(), 1);
        assert_eq!(app.filtered_networks()[0].ssid, "辦公室網路");
    }
}

