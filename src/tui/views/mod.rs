use crate::core::diagnostics::HopLatency;
use crate::core::nm_dbus::{EapMethod, dbm_to_bars};
use crate::core::optimizer::{
    ApplyMode, OptimizerPreset, SysctlMeta, WIFI_POWER_SAVE_KEY, param_metadata, read_sysctl_key,
};
use crate::core::snapshot::{RiskLevel, SAFE_REVERT_SECS};
use crate::tui::app::{App, InputMode, Modal, OptimizerSource};
use crate::tui::keymap::Action;
use crate::tui::{fit_display_width, tr};
use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Cell, Clear, Paragraph, Row, Table, TableState, Tabs, Wrap,
};
use unicode_width::UnicodeWidthStr;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MouseTarget {
    // Header bar
    Tab(usize),
    CycleTheme,
    CycleLocale,
    HeaderHops,

    // Connections tab (Tab 0)
    StartFilter,
    HotspotBannerInfo,
    HotspotBannerStop,
    HotspotBannerTogglePass,
    PortalBanner,
    ConnectionRow(usize),
    EmptyConnectionsRescan,

    // Optimizer tab (Tab 1)
    OptimizerLiveBar,
    OptimizerFocusPresets,
    OptimizerFocusParams,
    OptimizerSourceRow(usize),
    OptimizerParamRow(usize),
    OptimizerEdit,
    OptimizerAction(Action),

    // Diagnostics tab (Tab 2)
    DiagnosticsHops,
    DiagnosticsBufferbloat,

    // History tab (Tab 3)
    HistoryRow(usize),
    HistoryUndo,
    HistoryRedo,

    // Footer bar
    FooterFilterInput,
    FooterAction(Action),

    // Modals
    ModalClose,
    ModalSubmit,
    ModalFocusField(usize),
    ModalToggleAndFocus(usize),
    ModalKey(char),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HitRegion {
    pub rect: Rect,
    pub target: MouseTarget,
}

#[derive(Debug, Default, Clone)]
pub struct HitMap {
    pub regions: Vec<HitRegion>,
    pub modal_rect: Option<Rect>,
    pub modal_outside_closes: bool,
    pub opt_left_pane: Option<Rect>,
    pub opt_right_pane: Option<Rect>,
    pub header_rect: Option<Rect>,
}

impl HitMap {
    pub fn clear(&mut self) {
        self.regions.clear();
        self.modal_rect = None;
        self.modal_outside_closes = false;
        self.opt_left_pane = None;
        self.opt_right_pane = None;
        self.header_rect = None;
    }

    pub fn push(&mut self, rect: Rect, target: MouseTarget) {
        if rect.width > 0 && rect.height > 0 {
            self.regions.push(HitRegion { rect, target });
        }
    }

    pub fn hit_test(&self, col: u16, row: u16) -> Option<MouseTarget> {
        self.regions
            .iter()
            .rev()
            .find(|r| {
                col >= r.rect.x && col < r.rect.right() && row >= r.rect.y && row < r.rect.bottom()
            })
            .map(|r| r.target)
    }
}

fn rounded_block(app: &App) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(if app.icons.ascii {
            BorderType::Plain
        } else {
            BorderType::Rounded
        })
}

fn push_hint_tokens(
    hit: &mut HitMap,
    x_start: u16,
    y: u16,
    max_x: u16,
    text: &str,
    mapper: impl Fn(&str) -> Option<MouseTarget>,
) {
    let mut cur_x = x_start;
    for seg in text.split("  ") {
        let w = UnicodeWidthStr::width(seg) as u16;
        if w > 0 && cur_x < max_x {
            let clamped_w = w.min(max_x.saturating_sub(cur_x));
            if seg.starts_with("u/r:") {
                let left_w = (clamped_w / 2).max(1);
                let right_w = clamped_w.saturating_sub(left_w);
                hit.push(
                    Rect::new(cur_x, y, left_w, 1),
                    MouseTarget::FooterAction(Action::Undo),
                );
                if right_w > 0 {
                    hit.push(
                        Rect::new(cur_x + left_w, y, right_w, 1),
                        MouseTarget::FooterAction(Action::Redo),
                    );
                }
            } else if let Some(target) = mapper(seg) {
                hit.push(Rect::new(cur_x, y, clamped_w, 1), target);
            }
        }
        cur_x = cur_x.saturating_add(w).saturating_add(2);
    }
}

fn push_table_rows(
    hit: &mut HitMap,
    table_area: Rect,
    has_header: bool,
    offset: usize,
    total_len: usize,
    make_target: impl Fn(usize) -> MouseTarget,
) {
    let header_rows: u16 = if has_header { 1 } else { 0 };
    let first_y = table_area.y.saturating_add(1 + header_rows);
    let max_rows = table_area.height.saturating_sub(2 + header_rows) as usize;
    let width = table_area.width.saturating_sub(2);
    let x = table_area.x.saturating_add(1);
    for vis in 0..max_rows {
        let idx = offset + vis;
        if idx >= total_len {
            break;
        }
        hit.push(
            Rect::new(x, first_y + vis as u16, width, 1),
            make_target(idx),
        );
    }
}

fn localized_preset_name(preset: OptimizerPreset) -> String {
    match preset {
        OptimizerPreset::GamingLowLatency => tr("opt.preset_gaming_name"),
        OptimizerPreset::HighThroughput => tr("opt.preset_throughput_name"),
        OptimizerPreset::CachyOs => tr("opt.preset_cachyos_name"),
    }
}

fn localized_preset_desc(preset: OptimizerPreset) -> String {
    match preset {
        OptimizerPreset::GamingLowLatency => tr("opt.preset_gaming_desc"),
        OptimizerPreset::HighThroughput => tr("opt.preset_throughput_desc"),
        OptimizerPreset::CachyOs => tr("opt.preset_cachyos_desc"),
    }
}

fn localized_param_meta(key: &str) -> SysctlMeta {
    let slug = match key {
        WIFI_POWER_SAVE_KEY => Some("wifi_power_save_off"),
        "net.core.default_qdisc" => Some("default_qdisc"),
        "net.ipv4.tcp_congestion_control" => Some("tcp_congestion_control"),
        "net.core.netdev_max_backlog" => Some("netdev_max_backlog"),
        "net.core.somaxconn" => Some("somaxconn"),
        "net.core.rmem_default" => Some("rmem_default"),
        "net.core.rmem_max" => Some("rmem_max"),
        "net.core.wmem_default" => Some("wmem_default"),
        "net.core.wmem_max" => Some("wmem_max"),
        "net.ipv4.tcp_rmem" => Some("tcp_rmem"),
        "net.ipv4.tcp_wmem" => Some("tcp_wmem"),
        "net.ipv4.tcp_fastopen" => Some("tcp_fastopen"),
        "net.ipv4.tcp_mtu_probing" => Some("tcp_mtu_probing"),
        "net.ipv4.tcp_slow_start_after_idle" => Some("tcp_slow_start_after_idle"),
        "net.ipv4.tcp_keepalive_time" => Some("tcp_keepalive_time"),
        "net.ipv4.tcp_keepalive_intvl" => Some("tcp_keepalive_intvl"),
        "net.ipv4.tcp_keepalive_probes" => Some("tcp_keepalive_probes"),
        "net.ipv4.tcp_notsent_lowat" => Some("tcp_notsent_lowat"),
        _ => None,
    };
    if let Some(s) = slug {
        SysctlMeta {
            key: key.to_string(),
            name: tr(&format!("param.{s}_name")),
            description: tr(&format!("param.{s}_desc")),
            recommended: tr(&format!("param.{s}_rec")),
        }
    } else {
        let base = param_metadata(key);
        SysctlMeta {
            key: base.key,
            name: base.name,
            description: tr("param.custom_desc"),
            recommended: tr("param.custom_rec"),
        }
    }
}

pub fn draw(frame: &mut Frame<'_>, app: &App) {
    let mut hit = HitMap::default();
    let theme = app.current_theme();
    let area = frame.area();

    frame.render_widget(
        Block::default().style(Style::default().bg(theme.bg).fg(theme.fg)),
        area,
    );

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(6),
            Constraint::Length(3),
        ])
        .split(area);

    draw_header(frame, app, chunks[0], &mut hit);
    match app.active_tab {
        0 => draw_connections(frame, app, chunks[1], &mut hit),
        1 => draw_optimizer(frame, app, chunks[1], &mut hit),
        2 => draw_diagnostics(frame, app, chunks[1], &mut hit),
        _ => draw_history(frame, app, chunks[1], &mut hit),
    }
    draw_footer(frame, app, chunks[2], &mut hit);

    match &app.modal {
        Modal::None => {}
        Modal::Qr {
            title,
            lines,
            subtitle,
        } => draw_qr_modal(frame, app, title, lines, subtitle, &mut hit),
        Modal::Password { ssid, buffer } => draw_password_modal(frame, app, ssid, buffer, &mut hit),
        Modal::Enterprise {
            ssid,
            eap,
            identity,
            password,
            focus_field,
        } => draw_enterprise_modal(
            frame,
            app,
            ssid,
            *eap,
            identity,
            password,
            *focus_field,
            &mut hit,
        ),
        Modal::Hotspot {
            ssid,
            password,
            share_wifi,
            focus_field,
        } => draw_hotspot_modal(
            frame,
            app,
            ssid,
            password,
            *share_wifi,
            *focus_field,
            &mut hit,
        ),
        Modal::HotspotInfo => draw_hotspot_info_modal(frame, app, &mut hit),
        Modal::InstallDeps {
            packages, command, ..
        } => draw_install_deps_modal(frame, app, packages, command, &mut hit),
        Modal::EditSysctlParam {
            key, value, error, ..
        } => draw_edit_sysctl_modal(frame, app, key, value, error.as_deref(), &mut hit),
        Modal::AddSysctlParam {
            key,
            value,
            focus_field,
            error,
        } => draw_add_sysctl_modal(
            frame,
            app,
            key,
            value,
            *focus_field,
            error.as_deref(),
            &mut hit,
        ),
        Modal::SaveProfile {
            name,
            mode,
            focus_field,
            error,
        } => draw_save_profile_modal(
            frame,
            app,
            name,
            *mode,
            *focus_field,
            error.as_deref(),
            &mut hit,
        ),
        Modal::HiddenWifi {
            ssid,
            password,
            focus_field,
            ..
        } => draw_hidden_wifi_modal(frame, app, ssid, password, *focus_field, &mut hit),
        Modal::SudoPassword { buffer, error } => {
            draw_sudo_modal(frame, app, buffer, error.as_deref(), &mut hit)
        }
        Modal::SafeRevert { description } => {
            let secs = app
                .safe_revert
                .as_ref()
                .map(|g| g.remaining_secs())
                .unwrap_or(SAFE_REVERT_SECS);
            draw_safe_revert_modal(frame, app, description, secs, &mut hit);
        }
        Modal::Help => draw_help_modal(frame, app, &mut hit),
    }

    *app.hit_map.lock().unwrap() = hit;
}

fn fmt_hop_compact(label: &str, hop: &HopLatency) -> String {
    match hop.rtt_ms {
        Some(ms) => format!("{label}:{ms:.0}ms"),
        None => format!("{label}:--"),
    }
}

fn draw_header(frame: &mut Frame<'_>, app: &App, area: Rect, hit: &mut HitMap) {
    let theme = app.current_theme();
    let raw_titles = [
        tr("app.tab_connections"),
        tr("app.tab_optimizer"),
        tr("app.tab_diagnostics"),
        tr("app.tab_history"),
    ];
    let titles: Vec<Line<'_>> = raw_titles.iter().cloned().map(Line::from).collect();

    let sudo_badge = if app.privilege.is_root() || app.privilege.has_valid_cache() {
        format!(" | {}", tr("sudo.cached"))
    } else {
        String::new()
    };

    let hop_bar = format!(
        " | {} {} {}",
        fmt_hop_compact("GW", &app.diagnostics.gateway),
        fmt_hop_compact("WAN", &app.diagnostics.wan),
        fmt_hop_compact("DNS", &app.diagnostics.dns),
    );

    let loc_str = &*rust_i18n::locale();
    let prefix = format!(" {} {} | ", app.icons.wifi, tr("app.title"));
    let header_title = format!(
        "{prefix}{} | {}{}{hop_bar} ",
        theme.name, loc_str, sudo_badge
    );

    let max_x = area.right().saturating_sub(1);
    let mut cur_x = area
        .x
        .saturating_add(1)
        .saturating_add(UnicodeWidthStr::width(prefix.as_str()) as u16);
    let theme_w = UnicodeWidthStr::width(theme.name.as_str()) as u16;
    if cur_x < max_x {
        hit.push(
            Rect::new(cur_x, area.y, theme_w.min(max_x - cur_x), 1),
            MouseTarget::CycleTheme,
        );
    }
    cur_x = cur_x.saturating_add(theme_w).saturating_add(3); // " | "
    let loc_w = UnicodeWidthStr::width(loc_str) as u16;
    if cur_x < max_x {
        hit.push(
            Rect::new(cur_x, area.y, loc_w.min(max_x - cur_x), 1),
            MouseTarget::CycleLocale,
        );
    }
    cur_x = cur_x
        .saturating_add(loc_w)
        .saturating_add(UnicodeWidthStr::width(sudo_badge.as_str()) as u16)
        .saturating_add(3); // " | "
    let hop_inner_w = UnicodeWidthStr::width(hop_bar.as_str()).saturating_sub(3) as u16;
    if cur_x < max_x && hop_inner_w > 0 {
        hit.push(
            Rect::new(cur_x, area.y, hop_inner_w.min(max_x - cur_x), 1),
            MouseTarget::HeaderHops,
        );
    }

    hit.header_rect = Some(area);
    let mut tab_x = area.x.saturating_add(1);
    for (idx, t) in raw_titles.iter().enumerate() {
        let tab_w = (UnicodeWidthStr::width(t.as_str()) as u16).saturating_add(2);
        if tab_x < max_x {
            hit.push(
                Rect::new(tab_x, area.y.saturating_add(1), tab_w.min(max_x - tab_x), 1),
                MouseTarget::Tab(idx),
            );
        }
        tab_x = tab_x.saturating_add(tab_w).saturating_add(1); // 1-col "│" divider
    }

    let tabs = Tabs::new(titles)
        .select(app.active_tab)
        .block(
            rounded_block(app)
                .border_style(Style::default().fg(theme.border))
                .title(Span::styled(
                    header_title,
                    Style::default()
                        .fg(theme.accent)
                        .add_modifier(Modifier::BOLD),
                )),
        )
        .style(Style::default().fg(theme.muted))
        .highlight_style(
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
        );

    frame.render_widget(tabs, area);
}

fn draw_connections(frame: &mut Frame<'_>, app: &App, area: Rect, hit: &mut HitMap) {
    let theme = app.current_theme();
    let (hs_area_opt, list_area) = if app.active_hotspot.is_some() && area.height >= 10 {
        let split = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(5), Constraint::Min(5)])
            .split(area);
        (Some(split[0]), split[1])
    } else {
        (None, area)
    };

    if let (Some(hs_area), Some(hs)) = (hs_area_opt, &app.active_hotspot) {
        let pw_display = match &hs.password {
            Some(p) if app.show_hotspot_password => p.clone(),
            Some(_) => "********".into(),
            None => tr("common.open"),
        };
        let band_ch = match (&hs.band, hs.channel) {
            (Some(b), Some(ch)) => format!("{b} / ch {ch}"),
            (Some(b), None) => b.clone(),
            (None, Some(ch)) => format!("ch {ch}"),
            (None, None) => "--".into(),
        };
        let uplink = match (&hs.uplink_interface, &hs.uplink_ssid) {
            (Some(iface), Some(ssid)) => format!("{iface} ({ssid})"),
            (Some(iface), None) => iface.clone(),
            (None, Some(ssid)) => ssid.clone(),
            (None, None) => "--".into(),
        };
        let persists = tr("hotspot.persists_note");
        let banner_actions = tr("hotspot.banner_actions");
        let lines = vec![
            Line::from(format!(
                "SSID: {}  |  {}: {}  |  {}: {}  |  {}: {}",
                hs.ssid,
                tr("hotspot.label_sec"),
                hs.security.label(),
                tr("hotspot.label_pass"),
                pw_display,
                tr("hotspot.label_clients"),
                hs.connected_clients
            )),
            Line::from(format!(
                "{}: {}  |  IP: {}  |  {}: {}  |  {}: {}",
                tr("hotspot.label_iface"),
                hs.interface,
                hs.ip_address.as_deref().unwrap_or("--"),
                tr("hotspot.label_band_ch"),
                band_ch,
                tr("hotspot.label_forwarding"),
                uplink
            )),
            Line::from(Span::styled(
                format!("{persists}  |  {banner_actions}"),
                Style::default().fg(theme.muted),
            )),
        ];
        let hs_p = Paragraph::new(lines)
            .block(
                rounded_block(app)
                    .border_style(Style::default().fg(theme.success))
                    .title(Span::styled(
                        format!(" {} {} ", app.icons.wifi, tr("hotspot.active_title")),
                        Style::default()
                            .fg(theme.success)
                            .add_modifier(Modifier::BOLD),
                    )),
            )
            .style(Style::default().fg(theme.fg))
            .wrap(Wrap { trim: true });
        frame.render_widget(hs_p, hs_area);

        hit.push(hs_area, MouseTarget::HotspotBannerInfo);
        let actions_x = hs_area
            .x
            .saturating_add(1)
            .saturating_add(UnicodeWidthStr::width(persists.as_str()) as u16)
            .saturating_add(5); // "  |  "
        push_hint_tokens(
            hit,
            actions_x,
            hs_area.y.saturating_add(3),
            hs_area.right().saturating_sub(1),
            &banner_actions,
            |seg| {
                if seg.starts_with("[H]") {
                    Some(MouseTarget::HotspotBannerInfo)
                } else if seg.starts_with("[X]") {
                    Some(MouseTarget::HotspotBannerStop)
                } else if seg.starts_with("[v]") {
                    Some(MouseTarget::HotspotBannerTogglePass)
                } else {
                    None
                }
            },
        );
    }

    let filtered = app.filtered_networks();

    let tab_title = format!(" {} ", tr("app.tab_connections"));
    let filter_badge = if !app.filter_query.is_empty() {
        format!("[/{}] ", app.filter_query)
    } else {
        String::new()
    };
    let portal_badge = if let Some(portal_url) = &app.portal_url {
        let msg = tr("conn.portal_detected").replace("%{url}", portal_url);
        format!("! {msg} ")
    } else {
        String::new()
    };
    let block_title = format!("{tab_title}{filter_badge}{portal_badge}");

    let max_x = list_area.right().saturating_sub(1);
    let title_x = list_area.x.saturating_add(1);
    let title_w = (UnicodeWidthStr::width(tab_title.as_str())
        + UnicodeWidthStr::width(filter_badge.as_str())) as u16;
    if title_x < max_x && title_w > 0 {
        hit.push(
            Rect::new(title_x, list_area.y, title_w.min(max_x - title_x), 1),
            MouseTarget::StartFilter,
        );
    }
    if !portal_badge.is_empty() {
        let px = title_x.saturating_add(title_w);
        let pw = UnicodeWidthStr::width(portal_badge.as_str()) as u16;
        if px < max_x {
            hit.push(
                Rect::new(px, list_area.y, pw.min(max_x - px), 1),
                MouseTarget::PortalBanner,
            );
        }
    }

    let block = rounded_block(app)
        .border_style(Style::default().fg(theme.border))
        .title(Span::styled(
            block_title,
            Style::default()
                .fg(if app.portal_url.is_some() {
                    theme.warning
                } else {
                    theme.fg
                })
                .add_modifier(Modifier::BOLD),
        ));

    if filtered.is_empty() {
        let empty_text = if app.scanning {
            tr("conn.scanning")
        } else {
            tr("conn.no_networks")
        };
        let p = Paragraph::new(empty_text)
            .block(block)
            .style(Style::default().fg(theme.muted))
            .alignment(Alignment::Center);
        frame.render_widget(p, list_area);
        hit.push(list_area, MouseTarget::EmptyConnectionsRescan);
        return;
    }

    let ssid_col_width = list_area.width.saturating_sub(62).max(16) as usize;

    let header = Row::new(vec![
        Cell::from(" "),
        Cell::from(fit_display_width(&tr("conn.ssid"), ssid_col_width)),
        Cell::from(fit_display_width(&tr("conn.security"), 18)),
        Cell::from(fit_display_width(&tr("conn.signal"), 18)),
        Cell::from(fit_display_width(&tr("conn.status"), 20)),
    ])
    .style(
        Style::default()
            .fg(theme.accent)
            .add_modifier(Modifier::BOLD),
    );

    let rows: Vec<Row<'_>> = filtered
        .iter()
        .enumerate()
        .map(|(idx, ap)| {
            let selected = idx == app.selected_index;
            let state_icon = if ap.connected {
                app.icons.connected
            } else {
                " "
            };
            let disp_ssid = if ap.hidden || ap.ssid.is_empty() {
                tr("conn.hidden_ssid")
            } else {
                ap.ssid.clone()
            };
            let lock_icon = if ap.security.requires_password() {
                app.icons.lock
            } else {
                app.icons.unlock
            };
            let sec_text = format!("{lock_icon} {}", ap.security.label());
            let bars = app.icons.signal_bars(dbm_to_bars(ap.dbm));
            let sig_text = format!("{bars} {:>4} dBm", ap.dbm);
            let status_text = if ap.connected {
                tr("conn.connected")
            } else {
                tr("conn.disconnected")
            };

            let base_style = if selected {
                Style::default()
                    .bg(theme.surface)
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD)
            } else if ap.connected {
                Style::default().fg(theme.success)
            } else {
                Style::default().fg(theme.fg)
            };

            Row::new(vec![
                Cell::from(state_icon),
                Cell::from(fit_display_width(&disp_ssid, ssid_col_width)),
                Cell::from(fit_display_width(&sec_text, 18)),
                Cell::from(fit_display_width(&sig_text, 18)),
                Cell::from(fit_display_width(&status_text, 20)),
            ])
            .style(base_style)
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(2),
            Constraint::Length(ssid_col_width as u16),
            Constraint::Length(18),
            Constraint::Length(18),
            Constraint::Min(20),
        ],
    )
    .header(header)
    .block(block);

    let mut conn_state = TableState::default().with_selected(Some(app.selected_index));
    frame.render_stateful_widget(table, list_area, &mut conn_state);
    push_table_rows(
        hit,
        list_area,
        true,
        conn_state.offset(),
        filtered.len(),
        MouseTarget::ConnectionRow,
    );
}

fn draw_optimizer(frame: &mut Frame<'_>, app: &App, area: Rect, hit: &mut HitMap) {
    let theme = app.current_theme();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Min(8),
            Constraint::Length(3),
        ])
        .split(area);

    let t = &app.tuning_status;
    let live_text = format!(
        "CC: {}  |  qdisc: {}  |  TFO: {}  |  rmem_max: {}  |  wmem_max: {}  |  99-yanm.conf: {}",
        t.congestion_control,
        t.default_qdisc,
        t.tcp_fastopen,
        t.rmem_max,
        t.wmem_max,
        if t.persistent_conf_exists {
            tr("common.yes")
        } else {
            tr("common.no")
        }
    );
    let live_p = Paragraph::new(live_text)
        .block(
            rounded_block(app)
                .border_style(Style::default().fg(theme.border))
                .title(Span::styled(
                    format!(" {} ", tr("opt.live_title")),
                    Style::default()
                        .fg(theme.accent)
                        .add_modifier(Modifier::BOLD),
                )),
        )
        .style(Style::default().fg(theme.fg))
        .wrap(Wrap { trim: true });
    frame.render_widget(live_p, chunks[0]);
    hit.push(chunks[0], MouseTarget::OptimizerLiveBar);

    let mid_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(30), Constraint::Percentage(70)])
        .split(chunks[1]);
    hit.opt_left_pane = Some(mid_chunks[0]);
    hit.opt_right_pane = Some(mid_chunks[1]);

    // Left Pane: Presets/Profiles table (top) + Preset description box (bottom)
    let left_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(6), Constraint::Length(5)])
        .split(mid_chunks[0]);

    let sources = app.optimizer_sources();
    let src_width = left_chunks[0].width.saturating_sub(6).max(16) as usize;
    let prof_badge = tr("opt.badge_profile");
    let left_rows: Vec<Row<'_>> = sources
        .iter()
        .enumerate()
        .map(|(idx, src)| {
            let selected = idx == app.optimizer_selected;
            let marker = if selected { app.icons.connected } else { " " };
            let label = match src {
                OptimizerSource::Preset(p) => localized_preset_name(*p),
                OptimizerSource::LiveSystem => tr("opt.live_preset"),
                OptimizerSource::SavedProfile(p_idx) => app
                    .profiles
                    .get(*p_idx)
                    .map(|p| format!("[{prof_badge}] {}", p.name))
                    .unwrap_or_else(|| format!("[{prof_badge}]")),
            };
            let style = if selected {
                Style::default()
                    .bg(theme.surface)
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(theme.fg)
            };
            Row::new(vec![
                Cell::from(marker),
                Cell::from(fit_display_width(&label, src_width)),
            ])
            .style(style)
        })
        .collect();

    let left_border = if app.optimizer_focus_params {
        theme.border
    } else {
        theme.accent
    };
    let left_table = Table::new(left_rows, [Constraint::Length(2), Constraint::Min(14)]).block(
        rounded_block(app)
            .border_style(Style::default().fg(left_border))
            .title(Span::styled(
                format!(" {} ", tr("opt.presets_short")),
                Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
            )),
    );
    let mut left_state = TableState::default().with_selected(Some(app.optimizer_selected));
    frame.render_stateful_widget(left_table, left_chunks[0], &mut left_state);
    hit.push(left_chunks[0], MouseTarget::OptimizerFocusPresets);
    push_table_rows(
        hit,
        left_chunks[0],
        false,
        left_state.offset(),
        sources.len(),
        MouseTarget::OptimizerSourceRow,
    );

    let preset_desc = match sources.get(app.optimizer_selected) {
        Some(OptimizerSource::Preset(p)) => localized_preset_desc(*p),
        Some(OptimizerSource::LiveSystem) => tr("opt.live_preset_desc"),
        Some(OptimizerSource::SavedProfile(p_idx)) => app
            .profiles
            .get(*p_idx)
            .map(|p| {
                tr("opt.saved_profile_desc")
                    .replace("%{name}", &p.name)
                    .replace("%{count}", &p.custom_sysctl.len().to_string())
                    .replace(
                        "%{ps}",
                        &if p.disable_wifi_power_save.unwrap_or(false) {
                            tr("common.yes")
                        } else {
                            tr("common.no")
                        },
                    )
            })
            .unwrap_or_default(),
        None => String::new(),
    };
    let desc_p = Paragraph::new(preset_desc)
        .block(
            rounded_block(app)
                .border_style(Style::default().fg(theme.border))
                .title(Span::styled(
                    format!(" {} ", tr("opt.preset_desc_title")),
                    Style::default().fg(theme.muted),
                )),
        )
        .style(Style::default().fg(theme.fg))
        .wrap(Wrap { trim: true });
    frame.render_widget(desc_p, left_chunks[1]);
    hit.push(left_chunks[1], MouseTarget::OptimizerFocusPresets);

    // Right Pane: Parameters Table (top) + Selected Parameter Detail Box (bottom)
    let right_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(8), Constraint::Length(5)])
        .split(mid_chunks[1]);

    let val_col_width = 21usize;
    let avail = right_chunks[0]
        .width
        .saturating_sub(6)
        .saturating_sub(2 + (val_col_width as u16) * 2) as usize;
    let name_col_width = (avail * 52 / 100).clamp(16, 26);
    let key_col_width = avail.saturating_sub(name_col_width).max(12);

    let param_header = Row::new(vec![
        Cell::from(" "),
        Cell::from(fit_display_width(&tr("opt.col_name"), name_col_width)),
        Cell::from(fit_display_width(&tr("opt.col_key"), key_col_width)),
        Cell::from(fit_display_width(&tr("opt.col_target"), val_col_width)),
        Cell::from(fit_display_width(&tr("opt.col_live"), val_col_width)),
    ])
    .style(
        Style::default()
            .fg(theme.accent)
            .add_modifier(Modifier::BOLD),
    );

    let mut param_rows = Vec::with_capacity(app.optimizer_draft.sysctl.len() + 1);
    let ps_selected = app.optimizer_focus_params && app.optimizer_param_selected == 0;
    let ps_meta = localized_param_meta(WIFI_POWER_SAVE_KEY);
    let ps_target = if app.optimizer_draft.disable_wifi_power_save {
        "true"
    } else {
        "false"
    };
    param_rows.push(
        Row::new(vec![
            Cell::from(if ps_selected {
                app.icons.connected
            } else {
                " "
            }),
            Cell::from(fit_display_width(&ps_meta.name, name_col_width)),
            Cell::from(fit_display_width(WIFI_POWER_SAVE_KEY, key_col_width)),
            Cell::from(fit_display_width(ps_target, val_col_width)),
            Cell::from(fit_display_width("-", val_col_width)),
        ])
        .style(if ps_selected {
            Style::default()
                .bg(theme.surface)
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.fg)
        }),
    );

    for (i, p) in app.optimizer_draft.sysctl.iter().enumerate() {
        let row_idx = i + 1;
        let selected = app.optimizer_focus_params && app.optimizer_param_selected == row_idx;
        let meta = localized_param_meta(&p.key);
        let live_val = read_sysctl_key(&p.key).unwrap_or_else(|| "--".into());
        let differs = live_val != "--" && live_val != p.value;
        let style = if selected {
            Style::default()
                .bg(theme.surface)
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD)
        } else if differs {
            Style::default().fg(theme.warning)
        } else {
            Style::default().fg(theme.fg)
        };
        param_rows.push(
            Row::new(vec![
                Cell::from(if selected { app.icons.connected } else { " " }),
                Cell::from(fit_display_width(&meta.name, name_col_width)),
                Cell::from(fit_display_width(&p.key, key_col_width)),
                Cell::from(fit_display_width(&p.value, val_col_width)),
                Cell::from(fit_display_width(&live_val, val_col_width)),
            ])
            .style(style),
        );
    }

    let right_border = if app.optimizer_focus_params {
        theme.accent
    } else {
        theme.border
    };
    let dirty_badge = if app.optimizer_dirty { " *" } else { "" };
    let draft_title = match app.selected_optimizer_preset_hint() {
        Some(p) => localized_preset_name(p),
        None if !app.optimizer_dirty
            && matches!(
                sources.get(app.optimizer_selected),
                Some(OptimizerSource::LiveSystem)
            ) =>
        {
            tr("opt.live_preset")
        }
        _ => app.optimizer_draft.name.clone(),
    };
    let total_params = param_rows.len();
    let right_table = Table::new(
        param_rows,
        [
            Constraint::Length(2),
            Constraint::Length(name_col_width as u16),
            Constraint::Length(key_col_width as u16),
            Constraint::Length(val_col_width as u16),
            Constraint::Min(val_col_width as u16),
        ],
    )
    .header(param_header)
    .block(
        rounded_block(app)
            .border_style(Style::default().fg(right_border))
            .title(Span::styled(
                format!(
                    " {}: {}{} ",
                    tr("opt.params_title"),
                    draft_title,
                    dirty_badge
                ),
                Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
            )),
    );
    let mut right_state = TableState::default().with_selected(Some(app.optimizer_param_selected));
    frame.render_stateful_widget(right_table, right_chunks[0], &mut right_state);
    hit.push(right_chunks[0], MouseTarget::OptimizerFocusParams);
    push_table_rows(
        hit,
        right_chunks[0],
        true,
        right_state.offset(),
        total_params,
        MouseTarget::OptimizerParamRow,
    );

    // Parameter Detail Box for currently highlighted parameter
    let (sel_key, sel_target, sel_live) = if app.optimizer_param_selected == 0 {
        (
            WIFI_POWER_SAVE_KEY.to_string(),
            ps_target.to_string(),
            "-".to_string(),
        )
    } else if let Some(p) = app
        .optimizer_draft
        .sysctl
        .get(app.optimizer_param_selected - 1)
    {
        (
            p.key.clone(),
            p.value.clone(),
            read_sysctl_key(&p.key).unwrap_or_else(|| "--".into()),
        )
    } else {
        (
            WIFI_POWER_SAVE_KEY.to_string(),
            ps_target.to_string(),
            "-".into(),
        )
    };
    let sel_meta = localized_param_meta(&sel_key);
    let detail_lines = vec![
        Line::from(Span::styled(
            format!("{} ({})", sel_meta.name, sel_meta.key),
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            sel_meta.description,
            Style::default().fg(theme.fg),
        )),
        Line::from(Span::styled(
            format!(
                "{}: {sel_target}  |  {}: {sel_live}  |  {}: {}",
                tr("opt.label_target"),
                tr("opt.label_live"),
                tr("opt.label_recommended"),
                sel_meta.recommended
            ),
            Style::default().fg(theme.muted),
        )),
    ];
    let detail_p = Paragraph::new(detail_lines)
        .block(
            rounded_block(app)
                .border_style(Style::default().fg(theme.border))
                .title(Span::styled(
                    format!(" {} ", tr("opt.detail_title")),
                    Style::default().fg(theme.accent),
                )),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(detail_p, right_chunks[1]);
    hit.push(right_chunks[1], MouseTarget::OptimizerFocusParams);

    let controls_hint = tr("opt.controls_hint");
    let hint_p = Paragraph::new(format!(
        "{controls_hint} | {}: {}",
        tr("opt.label_profiles"),
        app.profiles.len()
    ))
    .block(rounded_block(app).border_style(Style::default().fg(theme.border)))
    .style(Style::default().fg(theme.muted));
    frame.render_widget(hint_p, chunks[2]);
    push_hint_tokens(
        hit,
        chunks[2].x.saturating_add(1),
        chunks[2].y.saturating_add(1),
        chunks[2].right().saturating_sub(1),
        &controls_hint,
        |seg| {
            if seg.starts_with("e:") {
                Some(MouseTarget::OptimizerEdit)
            } else if seg.starts_with("a:") {
                Some(MouseTarget::OptimizerAction(Action::AddOptimizerParam))
            } else if seg.starts_with("d:") {
                Some(MouseTarget::OptimizerAction(Action::DeleteOptimizerParam))
            } else if seg.starts_with("Enter/A:") {
                Some(MouseTarget::OptimizerAction(Action::ApplyRuntime))
            } else if seg.starts_with("P:") {
                Some(MouseTarget::OptimizerAction(Action::ApplyPersistent))
            } else if seg.starts_with("S:") {
                Some(MouseTarget::OptimizerAction(Action::SaveOptimizerProfile))
            } else if seg.starts_with("Esc:") {
                Some(MouseTarget::OptimizerFocusPresets)
            } else {
                None
            }
        },
    );
}

fn draw_diagnostics(frame: &mut Frame<'_>, app: &App, area: Rect, hit: &mut HitMap) {
    let theme = app.current_theme();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(7), Constraint::Min(6)])
        .split(area);

    let d = &app.diagnostics;
    let hop_row = |name: &str, hop: &HopLatency| {
        let rtt_str = hop
            .rtt_ms
            .map(|ms| format!("{ms:.2} ms"))
            .unwrap_or_else(|| hop.error.clone().unwrap_or_else(|| "--".into()));
        let color = match hop.rtt_ms {
            Some(ms) if ms < 25.0 => theme.success,
            Some(ms) if ms < 80.0 => theme.warning,
            Some(_) => theme.error,
            None => theme.muted,
        };
        Row::new(vec![
            Cell::from(fit_display_width(name, 14)),
            Cell::from(fit_display_width(&hop.target, 26)),
            Cell::from(fit_display_width(&rtt_str, 24)),
        ])
        .style(Style::default().fg(color))
    };

    let hops_table = Table::new(
        vec![
            hop_row(&tr("diag.gateway"), &d.gateway),
            hop_row(&tr("diag.wan"), &d.wan),
            hop_row(&tr("diag.dns"), &d.dns),
        ],
        [
            Constraint::Length(14),
            Constraint::Length(26),
            Constraint::Min(24),
        ],
    )
    .block(
        rounded_block(app)
            .border_style(Style::default().fg(theme.border))
            .title(Span::styled(
                format!(" {} ", tr("diag.hops_title")),
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            )),
    );
    frame.render_widget(hops_table, chunks[0]);
    hit.push(chunks[0], MouseTarget::DiagnosticsHops);

    let bloat_body = if app.bufferbloat_running {
        vec![Line::from(Span::styled(
            tr("diag.running"),
            Style::default()
                .fg(theme.warning)
                .add_modifier(Modifier::BOLD),
        ))]
    } else if let Some(b) = &app.bufferbloat_result {
        let grade_color = match b.grade.as_str() {
            "A+" | "A" => theme.success,
            "B" | "C" => theme.warning,
            _ => theme.error,
        };
        let samples_lbl = tr("diag.samples");
        vec![
            Line::from(format!(
                "{}: {:.1} ms ({} {samples_lbl})  |  {}: {:.1} ms ({} {samples_lbl})",
                tr("diag.idle"),
                b.idle_avg_ms,
                b.samples_idle,
                tr("diag.loaded"),
                b.loaded_avg_ms,
                b.samples_loaded
            )),
            Line::from(format!(
                "{}: {:.1} ms  |  {}: +{:.1} ms",
                tr("diag.p95"),
                b.loaded_p95_ms,
                tr("diag.delta"),
                b.bloat_delta_ms
            )),
            Line::from(Span::styled(
                format!("{}: {}", tr("diag.grade"), b.grade),
                Style::default()
                    .fg(grade_color)
                    .add_modifier(Modifier::BOLD),
            )),
        ]
    } else {
        vec![Line::from(Span::styled(
            tr("diag.bloat_title"),
            Style::default().fg(theme.muted),
        ))]
    };

    let bloat_p = Paragraph::new(bloat_body)
        .block(
            rounded_block(app)
                .border_style(Style::default().fg(theme.border))
                .title(Span::styled(
                    format!(" {} ", tr("diag.bloat_title")),
                    Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
                )),
        )
        .alignment(Alignment::Center)
        .wrap(Wrap { trim: true });
    frame.render_widget(bloat_p, chunks[1]);
    hit.push(chunks[1], MouseTarget::DiagnosticsBufferbloat);
}

fn draw_history(frame: &mut Frame<'_>, app: &App, area: Rect, hit: &mut HitMap) {
    let theme = app.current_theme();
    let tab_lbl = tr("app.tab_history");
    let hints_lbl = tr("history.hints");
    let title = format!(" {tab_lbl} ({hints_lbl}) ");
    let prefix_w = (1 + UnicodeWidthStr::width(tab_lbl.as_str()) + 2) as u16;
    push_hint_tokens(
        hit,
        area.x.saturating_add(1).saturating_add(prefix_w),
        area.y,
        area.right().saturating_sub(1),
        &hints_lbl,
        |seg| {
            if seg.starts_with("u:") {
                Some(MouseTarget::HistoryUndo)
            } else if seg.starts_with("r:") {
                Some(MouseTarget::HistoryRedo)
            } else {
                None
            }
        },
    );

    let block = rounded_block(app)
        .border_style(Style::default().fg(theme.border))
        .title(Span::styled(
            title,
            Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
        ));

    if app.cached_snapshots.is_empty() {
        let p = Paragraph::new(tr("history.empty"))
            .block(block)
            .style(Style::default().fg(theme.muted))
            .alignment(Alignment::Center)
            .wrap(Wrap { trim: true });
        frame.render_widget(p, area);
        return;
    }

    let action_col_width = area.width.saturating_sub(56).max(16) as usize;
    let header = Row::new(vec![
        Cell::from(" "),
        Cell::from(fit_display_width(&tr("history.id"), 6)),
        Cell::from(fit_display_width(&tr("history.time"), 12)),
        Cell::from(fit_display_width(&tr("history.action"), action_col_width)),
        Cell::from(fit_display_width(&tr("history.risk"), 10)),
        Cell::from(fit_display_width(&tr("history.changes"), 20)),
    ])
    .style(
        Style::default()
            .fg(theme.accent)
            .add_modifier(Modifier::BOLD),
    );

    let rows: Vec<Row<'_>> = app
        .cached_snapshots
        .iter()
        .enumerate()
        .map(|(idx, entry)| {
            let selected = idx == app.history_selected;
            let active = idx < app.snapshot_cursor;
            let marker = if active { app.icons.connected } else { " " };
            let risk_label = match entry.risk {
                RiskLevel::Low => tr("history.risk_low"),
                RiskLevel::High => tr("history.risk_high"),
            };
            let (nm_c, sys_c, file_c) = entry.diff.summary_counts();
            let changes = format!("nm:{nm_c} sys:{sys_c} file:{file_c}");
            let ts_str = format_unix_hms(entry.timestamp_unix);

            let style = if selected {
                Style::default()
                    .bg(theme.surface)
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD)
            } else if !active {
                Style::default().fg(theme.muted)
            } else if entry.risk == RiskLevel::High {
                Style::default().fg(theme.warning)
            } else {
                Style::default().fg(theme.fg)
            };

            Row::new(vec![
                Cell::from(marker),
                Cell::from(fit_display_width(&format!("#{}", entry.id), 6)),
                Cell::from(fit_display_width(&ts_str, 12)),
                Cell::from(fit_display_width(&entry.description, action_col_width)),
                Cell::from(fit_display_width(&risk_label, 10)),
                Cell::from(fit_display_width(&changes, 20)),
            ])
            .style(style)
        })
        .collect();

    let total_rows = rows.len();
    let table = Table::new(
        rows,
        [
            Constraint::Length(2),
            Constraint::Length(6),
            Constraint::Length(12),
            Constraint::Length(action_col_width as u16),
            Constraint::Length(10),
            Constraint::Min(20),
        ],
    )
    .header(header)
    .block(block);

    let mut hist_state = TableState::default().with_selected(Some(app.history_selected));
    frame.render_stateful_widget(table, area, &mut hist_state);
    push_table_rows(
        hit,
        area,
        true,
        hist_state.offset(),
        total_rows,
        MouseTarget::HistoryRow,
    );
}

fn format_unix_hms(secs: u64) -> String {
    let day_secs = secs % 86_400;
    let h = day_secs / 3_600;
    let m = (day_secs % 3_600) / 60;
    let s = day_secs % 60;
    format!("{h:02}:{m:02}:{s:02}Z")
}

fn draw_footer(frame: &mut Frame<'_>, app: &App, area: Rect, hit: &mut HitMap) {
    let theme = app.current_theme();
    let hints = tr("footer.hints");
    let (content, fg, hints_offset_x) = match app.input_mode {
        InputMode::Filter => {
            hit.push(area, MouseTarget::FooterFilterInput);
            (
                format!("{}{}_", tr("footer.filter_prompt"), app.filter_query),
                theme.accent,
                None,
            )
        }
        InputMode::Normal => {
            if let Some(status) = &app.status_message {
                let prefix = format!("{status} | ");
                let off = UnicodeWidthStr::width(prefix.as_str()) as u16;
                (format!("{prefix}{hints}"), theme.warning, Some(off))
            } else {
                (hints.clone(), theme.muted, Some(0))
            }
        }
        InputMode::Password => (hints.clone(), theme.muted, None),
    };

    if let Some(off) = hints_offset_x {
        push_hint_tokens(
            hit,
            area.x.saturating_add(1).saturating_add(off),
            area.y.saturating_add(1),
            area.right().saturating_sub(1),
            &hints,
            |seg| {
                let act = if seg.starts_with("Enter:") {
                    Action::Activate
                } else if seg.starts_with("H:") {
                    Action::StartHotspot
                } else if seg.starts_with("X:") {
                    Action::StopHotspot
                } else if seg.starts_with("b:") {
                    Action::RunBufferbloat
                } else if seg.starts_with("e:") {
                    Action::EditOptimizer
                } else if seg.starts_with("P:") {
                    Action::ApplyPersistent
                } else if seg.starts_with("S:") {
                    Action::SaveOptimizerProfile
                } else if seg.starts_with("t:") {
                    Action::CycleTheme
                } else if seg.starts_with("L:") {
                    Action::CycleLanguage
                } else if seg.starts_with("?:") {
                    Action::ToggleHelp
                } else if seg.starts_with("Q:") {
                    Action::Quit
                } else {
                    return None;
                };
                Some(MouseTarget::FooterAction(act))
            },
        );
    }

    let p = Paragraph::new(content)
        .block(rounded_block(app).border_style(Style::default().fg(theme.border)))
        .style(Style::default().fg(fg));
    frame.render_widget(p, area);
}

fn begin_modal_hit(hit: &mut HitMap, area: Rect, outside_closes: bool) {
    hit.regions.clear();
    hit.modal_rect = Some(area);
    hit.modal_outside_closes = outside_closes;
}

fn push_modal_hint_tokens(hit: &mut HitMap, x_start: u16, y: u16, max_x: u16, hint: &str) {
    push_hint_tokens(hit, x_start, y, max_x, hint, |seg| {
        if seg.starts_with("Enter:") || seg.starts_with("[Enter/y]") {
            Some(MouseTarget::ModalSubmit)
        } else if seg.starts_with("Esc:") || seg.starts_with("[Esc/n]") {
            Some(MouseTarget::ModalClose)
        } else if seg.starts_with("Tab:") {
            Some(MouseTarget::ModalKey('\t'))
        } else if seg.starts_with("Space:") {
            Some(MouseTarget::ModalKey(' '))
        } else {
            None
        }
    });
}

fn draw_qr_modal(
    frame: &mut Frame<'_>,
    app: &App,
    title: &str,
    lines: &[String],
    subtitle: &str,
    hit: &mut HitMap,
) {
    let theme = app.current_theme();
    let qr_width = lines
        .first()
        .map(|l| UnicodeWidthStr::width(l.as_str()))
        .unwrap_or(24)
        .max(UnicodeWidthStr::width(subtitle))
        .max(UnicodeWidthStr::width(title) + 4) as u16
        + 6;
    let qr_height = (lines.len() as u16).saturating_add(6);

    let area = centered_rect(qr_width, qr_height, frame.area());
    frame.render_widget(Clear, area);
    begin_modal_hit(hit, area, true);
    hit.push(area, MouseTarget::ModalClose);

    let mut body: Vec<Line<'_>> = Vec::with_capacity(lines.len() + 3);
    for l in lines {
        body.push(Line::from(Span::styled(
            l.as_str(),
            Style::default().fg(theme.fg),
        )));
    }
    body.push(Line::from(""));
    body.push(Line::from(Span::styled(
        subtitle,
        Style::default().fg(theme.accent),
    )));
    body.push(Line::from(Span::styled(
        tr("qr.close_hint"),
        Style::default().fg(theme.muted),
    )));

    let block = rounded_block(app)
        .border_style(Style::default().fg(theme.accent))
        .style(Style::default().bg(theme.surface).fg(theme.fg))
        .title(format!(" {} {} ", app.icons.qr, title));

    let p = Paragraph::new(body)
        .block(block)
        .alignment(Alignment::Center);
    frame.render_widget(p, area);
}

fn draw_password_modal(
    frame: &mut Frame<'_>,
    app: &App,
    ssid: &str,
    buffer: &Zeroizing<String>,
    hit: &mut HitMap,
) {
    let theme = app.current_theme();
    let area = centered_rect(58, 5, frame.area());
    frame.render_widget(Clear, area);
    begin_modal_hit(hit, area, true);

    let masked = "*".repeat(buffer.chars().count());
    let prompt = tr("footer.password_prompt").replace("%{ssid}", ssid);
    let lock_prefix = format!(" {} ", app.icons.lock);
    let lock_w = UnicodeWidthStr::width(lock_prefix.as_str()) as u16;
    if let Some(enter_off) = prompt.find("Enter=") {
        let x = area.x.saturating_add(1).saturating_add(lock_w)
            + UnicodeWidthStr::width(&prompt[..enter_off]) as u16;
        if let Some(comma_rel) = prompt[enter_off..].find(',') {
            hit.push(
                Rect::new(
                    x,
                    area.y,
                    UnicodeWidthStr::width(&prompt[enter_off..enter_off + comma_rel]) as u16,
                    1,
                ),
                MouseTarget::ModalSubmit,
            );
        }
    }
    if let Some(esc_off) = prompt.find("Esc=") {
        let x = area.x.saturating_add(1).saturating_add(lock_w)
            + UnicodeWidthStr::width(&prompt[..esc_off]) as u16;
        let end = prompt[esc_off..]
            .find(')')
            .unwrap_or(prompt.len() - esc_off);
        hit.push(
            Rect::new(
                x,
                area.y,
                UnicodeWidthStr::width(&prompt[esc_off..esc_off + end]) as u16,
                1,
            ),
            MouseTarget::ModalClose,
        );
    }

    let p = Paragraph::new(format!("{masked}_"))
        .block(
            rounded_block(app)
                .border_style(Style::default().fg(theme.accent))
                .style(Style::default().bg(theme.surface).fg(theme.fg))
                .title(format!(" {} {prompt} ", app.icons.lock)),
        )
        .style(Style::default().fg(theme.warning));
    frame.render_widget(p, area);
}

#[allow(clippy::too_many_arguments)]
fn draw_enterprise_modal(
    frame: &mut Frame<'_>,
    app: &App,
    ssid: &str,
    eap: EapMethod,
    identity: &str,
    password: &Zeroizing<String>,
    focus_field: usize,
    hit: &mut HitMap,
) {
    let theme = app.current_theme();
    let area = centered_rect(68, 8, frame.area());
    frame.render_widget(Clear, area);
    begin_modal_hit(hit, area, true);

    let masked = "*".repeat(password.chars().count());
    let field_style = |idx: usize| {
        if focus_field == idx {
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.fg)
        }
    };

    let hint = tr("enterprise.hint");
    let lines = vec![
        Line::from(Span::styled(
            format!("SSID: {ssid}"),
            Style::default().fg(theme.muted),
        )),
        Line::from(Span::styled(
            format!("{}: [{}]", tr("enterprise.field_eap"), eap.label()),
            field_style(0),
        )),
        Line::from(Span::styled(
            format!(
                "{}: {}{}",
                tr("enterprise.field_identity"),
                identity,
                if focus_field == 1 { "_" } else { "" }
            ),
            field_style(1),
        )),
        Line::from(Span::styled(
            format!(
                "{}: {}{}",
                tr("enterprise.field_password"),
                masked,
                if focus_field == 2 { "_" } else { "" }
            ),
            field_style(2),
        )),
        Line::from(Span::styled(hint.clone(), Style::default().fg(theme.muted))),
    ];

    let inner_w = area.width.saturating_sub(2);
    let inner_x = area.x.saturating_add(1);
    hit.push(
        Rect::new(inner_x, area.y + 2, inner_w, 1),
        MouseTarget::ModalToggleAndFocus(0),
    );
    hit.push(
        Rect::new(inner_x, area.y + 3, inner_w, 1),
        MouseTarget::ModalFocusField(1),
    );
    hit.push(
        Rect::new(inner_x, area.y + 4, inner_w, 1),
        MouseTarget::ModalFocusField(2),
    );
    push_modal_hint_tokens(
        hit,
        inner_x,
        area.y + 5,
        area.right().saturating_sub(1),
        &hint,
    );

    let p = Paragraph::new(lines)
        .block(
            rounded_block(app)
                .border_style(Style::default().fg(theme.accent))
                .style(Style::default().bg(theme.surface).fg(theme.fg))
                .title(format!(" {} {} ", app.icons.lock, tr("enterprise.title"))),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(p, area);
}

fn draw_hotspot_modal(
    frame: &mut Frame<'_>,
    app: &App,
    ssid: &str,
    password: &Zeroizing<String>,
    share_wifi: bool,
    focus_field: usize,
    hit: &mut HitMap,
) {
    let theme = app.current_theme();
    let area = centered_rect(72, 8, frame.area());
    frame.render_widget(Clear, area);
    begin_modal_hit(hit, area, true);

    let masked = "*".repeat(password.chars().count());
    let field_style = |idx: usize| {
        if focus_field == idx {
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.fg)
        }
    };

    let share_label = format!(
        "{}: [{}]",
        tr("hotspot.share_wifi_label"),
        if share_wifi {
            tr("common.on")
        } else {
            tr("common.off")
        }
    );
    let hint = tr("hotspot.hint");

    let lines = vec![
        Line::from(Span::styled(
            format!(
                "{}: {}{}",
                tr("hotspot.field_ssid"),
                ssid,
                if focus_field == 0 { "_" } else { "" }
            ),
            field_style(0),
        )),
        Line::from(Span::styled(
            format!(
                "{}: {}{}",
                tr("hotspot.field_password"),
                masked,
                if focus_field == 1 { "_" } else { "" }
            ),
            field_style(1),
        )),
        Line::from(Span::styled(share_label, field_style(2))),
        Line::from(Span::styled(hint.clone(), Style::default().fg(theme.muted))),
    ];

    let inner_w = area.width.saturating_sub(2);
    let inner_x = area.x.saturating_add(1);
    hit.push(
        Rect::new(inner_x, area.y + 1, inner_w, 1),
        MouseTarget::ModalFocusField(0),
    );
    hit.push(
        Rect::new(inner_x, area.y + 2, inner_w, 1),
        MouseTarget::ModalFocusField(1),
    );
    hit.push(
        Rect::new(inner_x, area.y + 3, inner_w, 1),
        MouseTarget::ModalToggleAndFocus(2),
    );
    push_modal_hint_tokens(
        hit,
        inner_x,
        area.y + 4,
        area.right().saturating_sub(1),
        &hint,
    );

    let p = Paragraph::new(lines)
        .block(
            rounded_block(app)
                .border_style(Style::default().fg(theme.accent))
                .style(Style::default().bg(theme.surface).fg(theme.fg))
                .title(format!(" {} {} ", app.icons.wifi, tr("hotspot.title"))),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(p, area);
}

fn draw_hotspot_info_modal(frame: &mut Frame<'_>, app: &App, hit: &mut HitMap) {
    let Some(hs) = &app.active_hotspot else {
        return;
    };
    let theme = app.current_theme();
    let area = centered_rect(72, 11, frame.area());
    frame.render_widget(Clear, area);
    begin_modal_hit(hit, area, true);

    let pw = match &hs.password {
        Some(p) if app.show_hotspot_password => p.clone(),
        Some(_) => tr("hotspot.pass_hidden_hint"),
        None => tr("hotspot.open_no_pass"),
    };
    let band_ch = match (&hs.band, hs.channel, hs.frequency) {
        (Some(b), Some(ch), Some(f)) => format!("{b} / ch {ch} ({f} MHz)"),
        (Some(b), Some(ch), None) => format!("{b} / ch {ch}"),
        (_, Some(ch), _) => format!("ch {ch}"),
        _ => "--".into(),
    };
    let uplink = match (&hs.uplink_interface, &hs.uplink_ssid) {
        (Some(i), Some(s)) => format!("{i} (Wi-Fi: {s})"),
        (Some(i), None) => i.clone(),
        _ => "--".into(),
    };
    let info_hint = tr("hotspot.info_hint");

    let lines = vec![
        Line::from(format!(
            "SSID: {}   {}: {}",
            hs.ssid,
            tr("hotspot.label_sec"),
            hs.security.label()
        )),
        Line::from(format!("{}: {pw}", tr("hotspot.label_pass"))),
        Line::from(format!(
            "{}: {}   IP: {}",
            tr("hotspot.label_iface"),
            hs.interface,
            hs.ip_address.as_deref().unwrap_or("--")
        )),
        Line::from(format!(
            "{}: {band_ch}   {}: {}",
            tr("hotspot.label_band_ch"),
            tr("hotspot.label_clients"),
            hs.connected_clients
        )),
        Line::from(format!("{}: {uplink}", tr("hotspot.label_forwarding"))),
        Line::from(Span::styled(
            tr("hotspot.persists_note"),
            Style::default().fg(theme.success),
        )),
        Line::from(""),
        Line::from(Span::styled(
            info_hint.clone(),
            Style::default().fg(theme.muted),
        )),
    ];

    let inner_x = area.x.saturating_add(1);
    let inner_w = area.width.saturating_sub(2);
    hit.push(
        Rect::new(inner_x, area.y + 2, inner_w, 1),
        MouseTarget::ModalKey('v'),
    );
    push_hint_tokens(
        hit,
        inner_x,
        area.y + 8,
        area.right().saturating_sub(1),
        &info_hint,
        |seg| {
            if seg.starts_with("v:") {
                Some(MouseTarget::ModalKey('v'))
            } else if seg.starts_with("q:") {
                Some(MouseTarget::ModalKey('q'))
            } else if seg.starts_with("x/") {
                Some(MouseTarget::ModalKey('x'))
            } else if seg.starts_with("n:") {
                Some(MouseTarget::ModalKey('n'))
            } else if seg.starts_with("Esc:") {
                Some(MouseTarget::ModalClose)
            } else {
                None
            }
        },
    );

    let p = Paragraph::new(lines)
        .block(
            rounded_block(app)
                .border_style(Style::default().fg(theme.success))
                .style(Style::default().bg(theme.surface).fg(theme.fg))
                .title(format!(" {} {} ", app.icons.wifi, tr("hotspot.info_title"))),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(p, area);
}

fn draw_install_deps_modal(
    frame: &mut Frame<'_>,
    app: &App,
    packages: &[String],
    command: &str,
    hit: &mut HitMap,
) {
    let theme = app.current_theme();
    let area = centered_rect(76, 10, frame.area());
    frame.render_widget(Clear, area);
    begin_modal_hit(hit, area, true);

    let block = rounded_block(app)
        .border_style(Style::default().fg(theme.warning))
        .style(Style::default().bg(theme.surface).fg(theme.fg))
        .title(format!(" {} {} ", app.icons.wifi, tr("deps.title")));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let prompt = tr("deps.prompt").replace("%{pkgs}", &packages.join(", "));
    let body_lines = vec![
        Line::from(Span::styled(prompt, Style::default().fg(theme.fg))),
        Line::from(""),
        Line::from(Span::styled(
            format!("{}: {command}", tr("deps.cmd_label")),
            Style::default()
                .fg(theme.warning)
                .add_modifier(Modifier::BOLD),
        )),
    ];
    let body_area = Rect::new(
        inner.x,
        inner.y,
        inner.width,
        inner.height.saturating_sub(1),
    );
    frame.render_widget(
        Paragraph::new(body_lines).wrap(Wrap { trim: true }),
        body_area,
    );

    if inner.height >= 1 {
        let hint = tr("deps.hint");
        let hint_y = inner.bottom().saturating_sub(1);
        let hint_area = Rect::new(inner.x, hint_y, inner.width, 1);
        frame.render_widget(
            Paragraph::new(Span::styled(
                hint.clone(),
                Style::default().fg(theme.accent),
            )),
            hint_area,
        );
        push_modal_hint_tokens(hit, inner.x, hint_y, inner.right(), &hint);
    }
}

fn draw_edit_sysctl_modal(
    frame: &mut Frame<'_>,
    app: &App,
    key: &str,
    value: &str,
    error: Option<&str>,
    hit: &mut HitMap,
) {
    let theme = app.current_theme();
    let area = centered_rect(76, 10, frame.area());
    frame.render_widget(Clear, area);
    begin_modal_hit(hit, area, true);

    let block = rounded_block(app)
        .border_style(Style::default().fg(theme.accent))
        .style(Style::default().bg(theme.surface).fg(theme.fg))
        .title(format!(" {} ", tr("opt.edit_title")));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let meta = localized_param_meta(key);
    let live = read_sysctl_key(key).unwrap_or_else(|| "--".into());

    let lines = vec![
        Line::from(Span::styled(
            format!("{} ({})", meta.name, meta.key),
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            meta.description,
            Style::default().fg(theme.fg),
        )),
        Line::from(Span::styled(
            format!(
                "{}: {live}  |  {}: {}",
                tr("opt.label_live"),
                tr("opt.label_recommended"),
                meta.recommended
            ),
            Style::default().fg(theme.muted),
        )),
        Line::from(""),
        Line::from(Span::styled(
            format!("{}: {value}_", tr("opt.field_value")),
            Style::default()
                .fg(theme.warning)
                .add_modifier(Modifier::BOLD),
        )),
    ];
    let body_area = Rect::new(
        inner.x,
        inner.y,
        inner.width,
        inner.height.saturating_sub(1),
    );
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), body_area);

    if inner.height >= 1 {
        let bottom_y = inner.bottom().saturating_sub(1);
        let bottom_area = Rect::new(inner.x, bottom_y, inner.width, 1);
        if let Some(err) = error {
            frame.render_widget(
                Paragraph::new(Span::styled(err, Style::default().fg(theme.error))),
                bottom_area,
            );
        } else {
            let hint = tr("opt.edit_hint");
            frame.render_widget(
                Paragraph::new(Span::styled(hint.clone(), Style::default().fg(theme.muted))),
                bottom_area,
            );
            push_modal_hint_tokens(hit, inner.x, bottom_y, inner.right(), &hint);
        }
    }
}

fn draw_add_sysctl_modal(
    frame: &mut Frame<'_>,
    app: &App,
    key: &str,
    value: &str,
    focus_field: usize,
    error: Option<&str>,
    hit: &mut HitMap,
) {
    let theme = app.current_theme();
    let area = centered_rect(70, 7, frame.area());
    frame.render_widget(Clear, area);
    begin_modal_hit(hit, area, true);

    let field_style = |idx: usize| {
        if focus_field == idx {
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.fg)
        }
    };

    let mut lines = vec![
        Line::from(Span::styled(
            format!(
                "{}: {}{}",
                tr("opt.field_key"),
                key,
                if focus_field == 0 { "_" } else { "" }
            ),
            field_style(0),
        )),
        Line::from(Span::styled(
            format!(
                "{}: {}{}",
                tr("opt.field_value"),
                value,
                if focus_field == 1 { "_" } else { "" }
            ),
            field_style(1),
        )),
    ];
    let inner_x = area.x.saturating_add(1);
    let inner_w = area.width.saturating_sub(2);
    hit.push(
        Rect::new(inner_x, area.y + 1, inner_w, 1),
        MouseTarget::ModalFocusField(0),
    );
    hit.push(
        Rect::new(inner_x, area.y + 2, inner_w, 1),
        MouseTarget::ModalFocusField(1),
    );
    if let Some(err) = error {
        lines.push(Line::from(Span::styled(
            err,
            Style::default().fg(theme.error),
        )));
    } else {
        let hint = tr("opt.add_hint");
        push_modal_hint_tokens(
            hit,
            inner_x,
            area.y + 3,
            area.right().saturating_sub(1),
            &hint,
        );
        lines.push(Line::from(Span::styled(
            hint,
            Style::default().fg(theme.muted),
        )));
    }

    let p = Paragraph::new(lines)
        .block(
            rounded_block(app)
                .border_style(Style::default().fg(theme.accent))
                .style(Style::default().bg(theme.surface).fg(theme.fg))
                .title(format!(" {} ", tr("opt.add_title"))),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(p, area);
}

fn draw_save_profile_modal(
    frame: &mut Frame<'_>,
    app: &App,
    name: &str,
    mode: ApplyMode,
    focus_field: usize,
    error: Option<&str>,
    hit: &mut HitMap,
) {
    let theme = app.current_theme();
    let area = centered_rect(72, 7, frame.area());
    frame.render_widget(Clear, area);
    begin_modal_hit(hit, area, true);

    let field_style = |idx: usize| {
        if focus_field == idx {
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.fg)
        }
    };
    let mode_label = match mode {
        ApplyMode::Runtime => tr("opt.mode_runtime"),
        ApplyMode::Persistent => tr("opt.mode_persistent"),
    };

    let mut lines = vec![
        Line::from(Span::styled(
            format!(
                "{}: {}{}",
                tr("opt.field_profile_name"),
                name,
                if focus_field == 0 { "_" } else { "" }
            ),
            field_style(0),
        )),
        Line::from(Span::styled(
            format!("{}: [{mode_label}]", tr("opt.field_apply_mode")),
            field_style(1),
        )),
    ];
    let inner_x = area.x.saturating_add(1);
    let inner_w = area.width.saturating_sub(2);
    hit.push(
        Rect::new(inner_x, area.y + 1, inner_w, 1),
        MouseTarget::ModalFocusField(0),
    );
    hit.push(
        Rect::new(inner_x, area.y + 2, inner_w, 1),
        MouseTarget::ModalToggleAndFocus(1),
    );
    if let Some(err) = error {
        lines.push(Line::from(Span::styled(
            err,
            Style::default().fg(theme.error),
        )));
    } else {
        let hint = tr("opt.save_hint");
        push_modal_hint_tokens(
            hit,
            inner_x,
            area.y + 3,
            area.right().saturating_sub(1),
            &hint,
        );
        lines.push(Line::from(Span::styled(
            hint,
            Style::default().fg(theme.muted),
        )));
    }

    let p = Paragraph::new(lines)
        .block(
            rounded_block(app)
                .border_style(Style::default().fg(theme.accent))
                .style(Style::default().bg(theme.surface).fg(theme.fg))
                .title(format!(" {} ", tr("opt.save_title"))),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(p, area);
}

fn draw_hidden_wifi_modal(
    frame: &mut Frame<'_>,
    app: &App,
    ssid: &str,
    password: &Zeroizing<String>,
    focus_field: usize,
    hit: &mut HitMap,
) {
    let theme = app.current_theme();
    let area = centered_rect(68, 7, frame.area());
    frame.render_widget(Clear, area);
    begin_modal_hit(hit, area, true);

    let masked = "*".repeat(password.chars().count());
    let field_style = |idx: usize| {
        if focus_field == idx {
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.fg)
        }
    };

    let hint = tr("hidden.hint");
    let lines = vec![
        Line::from(Span::styled(
            format!(
                "{}: {}{}",
                tr("hidden.field_ssid"),
                ssid,
                if focus_field == 0 { "_" } else { "" }
            ),
            field_style(0),
        )),
        Line::from(Span::styled(
            format!(
                "{}: {}{}",
                tr("hidden.field_password"),
                masked,
                if focus_field == 1 { "_" } else { "" }
            ),
            field_style(1),
        )),
        Line::from(Span::styled(hint.clone(), Style::default().fg(theme.muted))),
    ];

    let inner_x = area.x.saturating_add(1);
    let inner_w = area.width.saturating_sub(2);
    hit.push(
        Rect::new(inner_x, area.y + 1, inner_w, 1),
        MouseTarget::ModalFocusField(0),
    );
    hit.push(
        Rect::new(inner_x, area.y + 2, inner_w, 1),
        MouseTarget::ModalFocusField(1),
    );
    push_modal_hint_tokens(
        hit,
        inner_x,
        area.y + 3,
        area.right().saturating_sub(1),
        &hint,
    );

    let p = Paragraph::new(lines)
        .block(
            rounded_block(app)
                .border_style(Style::default().fg(theme.accent))
                .style(Style::default().bg(theme.surface).fg(theme.fg))
                .title(format!(" {} {} ", app.icons.wifi, tr("hidden.title"))),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(p, area);
}

fn draw_sudo_modal(
    frame: &mut Frame<'_>,
    app: &App,
    buffer: &Zeroizing<String>,
    error: Option<&str>,
    hit: &mut HitMap,
) {
    let theme = app.current_theme();
    let area = centered_rect(68, 7, frame.area());
    frame.render_widget(Clear, area);
    begin_modal_hit(hit, area, true);

    let masked = "*".repeat(buffer.chars().count());
    let prompt = tr("sudo.prompt");
    let mut lines = vec![
        Line::from(Span::styled(prompt.clone(), Style::default().fg(theme.fg))),
        Line::from(Span::styled(
            format!("{masked}_"),
            Style::default().fg(theme.warning),
        )),
    ];
    if let Some(err) = error {
        lines.push(Line::from(Span::styled(
            err,
            Style::default().fg(theme.error),
        )));
    }

    let p = Paragraph::new(lines)
        .block(
            rounded_block(app)
                .border_style(Style::default().fg(theme.accent))
                .style(Style::default().bg(theme.surface).fg(theme.fg))
                .title(format!(" {} {} ", app.icons.lock, tr("sudo.title"))),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(p, area);
}

fn draw_safe_revert_modal(
    frame: &mut Frame<'_>,
    app: &App,
    description: &str,
    remaining_secs: u64,
    hit: &mut HitMap,
) {
    let theme = app.current_theme();
    let area = centered_rect(84, 7, frame.area());
    frame.render_widget(Clear, area);
    begin_modal_hit(hit, area, false);

    let block = rounded_block(app)
        .border_style(Style::default().fg(theme.warning))
        .style(Style::default().bg(theme.surface).fg(theme.fg))
        .title(format!(" ! {} ", tr("revert.title")));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let prompt = tr("revert.prompt").replace("%{desc}", description);
    let countdown = tr("revert.countdown").replace("%{secs}", &remaining_secs.to_string());
    let (timer_part, buttons_part) = countdown
        .split_once(" — ")
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .unwrap_or_else(|| (countdown.clone(), String::new()));

    let mut lines = vec![
        Line::from(Span::styled(prompt, Style::default().fg(theme.fg))),
        Line::from(""),
        Line::from(Span::styled(
            timer_part,
            Style::default()
                .fg(theme.warning)
                .add_modifier(Modifier::BOLD),
        )),
    ];
    if !buttons_part.is_empty() {
        lines.push(Line::from(Span::styled(
            buttons_part.clone(),
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        )));
        let btn_w = UnicodeWidthStr::width(buttons_part.as_str()) as u16;
        let btn_x = inner.x + inner.width.saturating_sub(btn_w) / 2;
        let btn_y = inner.y.saturating_add(3);
        if btn_y < inner.bottom() {
            push_hint_tokens(hit, btn_x, btn_y, inner.right(), &buttons_part, |seg| {
                if seg.starts_with("[y/") {
                    Some(MouseTarget::ModalKey('y'))
                } else if seg.starts_with("[n/") {
                    Some(MouseTarget::ModalKey('n'))
                } else {
                    None
                }
            });
        }
    }

    let p = Paragraph::new(lines)
        .alignment(Alignment::Center)
        .wrap(Wrap { trim: true });
    frame.render_widget(p, inner);
}

fn draw_help_modal(frame: &mut Frame<'_>, app: &App, hit: &mut HitMap) {
    let theme = app.current_theme();
    let area = centered_rect(72, 10, frame.area());
    frame.render_widget(Clear, area);
    begin_modal_hit(hit, area, true);
    hit.push(area, MouseTarget::ModalClose);

    let p = Paragraph::new(tr("help.body"))
        .block(
            rounded_block(app)
                .border_style(Style::default().fg(theme.accent))
                .style(Style::default().bg(theme.surface).fg(theme.fg))
                .title(format!(" {} ", tr("help.title"))),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(p, area);
}

fn centered_rect(width: u16, height: u16, r: Rect) -> Rect {
    let w = width.min(r.width);
    let h = height.min(r.height);
    let x = r.x + (r.width.saturating_sub(w)) / 2;
    let y = r.y + (r.height.saturating_sub(h)) / 2;
    Rect::new(x, y, w, h)
}
