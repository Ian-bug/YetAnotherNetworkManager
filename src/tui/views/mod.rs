use crate::core::diagnostics::HopLatency;
use crate::core::nm_dbus::{EapMethod, dbm_to_bars};
use crate::core::optimizer::{
    ApplyMode, OptimizerPreset, SysctlMeta, WIFI_POWER_SAVE_KEY, param_metadata, read_sysctl_key,
};
use crate::core::snapshot::{RiskLevel, SAFE_REVERT_SECS};
use crate::tui::app::{App, InputMode, Modal, OptimizerSource};
use crate::tui::{fit_display_width, tr};
use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Clear, Paragraph, Row, Table, TableState, Tabs, Wrap,
};
use unicode_width::UnicodeWidthStr;
use zeroize::Zeroizing;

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

    draw_header(frame, app, chunks[0]);
    match app.active_tab {
        0 => draw_connections(frame, app, chunks[1]),
        1 => draw_optimizer(frame, app, chunks[1]),
        2 => draw_diagnostics(frame, app, chunks[1]),
        _ => draw_history(frame, app, chunks[1]),
    }
    draw_footer(frame, app, chunks[2]);

    match &app.modal {
        Modal::None => {}
        Modal::Qr {
            title,
            lines,
            subtitle,
        } => draw_qr_modal(frame, app, title, lines, subtitle),
        Modal::Password { ssid, buffer } => draw_password_modal(frame, app, ssid, buffer),
        Modal::Enterprise {
            ssid,
            eap,
            identity,
            password,
            focus_field,
        } => draw_enterprise_modal(frame, app, ssid, *eap, identity, password, *focus_field),
        Modal::Hotspot {
            ssid,
            password,
            share_wifi,
            focus_field,
        } => draw_hotspot_modal(frame, app, ssid, password, *share_wifi, *focus_field),
        Modal::HotspotInfo => draw_hotspot_info_modal(frame, app),
        Modal::InstallDeps {
            packages, command, ..
        } => draw_install_deps_modal(frame, app, packages, command),
        Modal::EditSysctlParam {
            key, value, error, ..
        } => draw_edit_sysctl_modal(frame, app, key, value, error.as_deref()),
        Modal::AddSysctlParam {
            key,
            value,
            focus_field,
            error,
        } => draw_add_sysctl_modal(frame, app, key, value, *focus_field, error.as_deref()),
        Modal::SaveProfile {
            name,
            mode,
            focus_field,
            error,
        } => draw_save_profile_modal(frame, app, name, *mode, *focus_field, error.as_deref()),
        Modal::HiddenWifi {
            ssid,
            password,
            focus_field,
            ..
        } => draw_hidden_wifi_modal(frame, app, ssid, password, *focus_field),
        Modal::SudoPassword { buffer, error } => {
            draw_sudo_modal(frame, app, buffer, error.as_deref())
        }
        Modal::SafeRevert { description } => {
            let secs = app
                .safe_revert
                .as_ref()
                .map(|g| g.remaining_secs())
                .unwrap_or(SAFE_REVERT_SECS);
            draw_safe_revert_modal(frame, app, description, secs);
        }
        Modal::Help => draw_help_modal(frame, app),
    }
}

fn fmt_hop_compact(label: &str, hop: &HopLatency) -> String {
    match hop.rtt_ms {
        Some(ms) => format!("{label}:{ms:.0}ms"),
        None => format!("{label}:--"),
    }
}

fn draw_header(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let theme = app.current_theme();
    let titles: Vec<Line<'_>> = [
        tr("app.tab_connections"),
        tr("app.tab_optimizer"),
        tr("app.tab_diagnostics"),
        tr("app.tab_history"),
    ]
    .into_iter()
    .map(Line::from)
    .collect();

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

    let header_title = format!(
        " {} {} | {} | {}{}{} ",
        app.icons.wifi,
        tr("app.title"),
        theme.name,
        &*rust_i18n::locale(),
        sudo_badge,
        hop_bar
    );

    let tabs = Tabs::new(titles)
        .select(app.active_tab)
        .block(
            Block::default()
                .borders(Borders::ALL)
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

fn draw_connections(frame: &mut Frame<'_>, app: &App, area: Rect) {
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
                format!(
                    "{}  |  {}",
                    tr("hotspot.persists_note"),
                    tr("hotspot.banner_actions")
                ),
                Style::default().fg(theme.muted),
            )),
        ];
        let hs_p = Paragraph::new(lines)
            .block(
                Block::default()
                    .borders(Borders::ALL)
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
    }

    let filtered = app.filtered_networks();

    let mut block_title = format!(" {} ", tr("app.tab_connections"));
    if !app.filter_query.is_empty() {
        block_title.push_str(&format!("[/{}] ", app.filter_query));
    }
    if let Some(portal_url) = &app.portal_url {
        let msg = tr("conn.portal_detected").replace("%{url}", portal_url);
        block_title.push_str(&format!("! {msg} "));
    }

    let block = Block::default()
        .borders(Borders::ALL)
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

    frame.render_widget(table, list_area);
}

fn draw_optimizer(frame: &mut Frame<'_>, app: &App, area: Rect) {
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
            Block::default()
                .borders(Borders::ALL)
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

    let mid_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(30), Constraint::Percentage(70)])
        .split(chunks[1]);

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
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(left_border))
            .title(Span::styled(
                format!(" {} ", tr("opt.presets_short")),
                Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
            )),
    );
    let mut left_state = TableState::default().with_selected(Some(app.optimizer_selected));
    frame.render_stateful_widget(left_table, left_chunks[0], &mut left_state);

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
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme.border))
                .title(Span::styled(
                    format!(" {} ", tr("opt.preset_desc_title")),
                    Style::default().fg(theme.muted),
                )),
        )
        .style(Style::default().fg(theme.fg))
        .wrap(Wrap { trim: true });
    frame.render_widget(desc_p, left_chunks[1]);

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
        Block::default()
            .borders(Borders::ALL)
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
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme.border))
                .title(Span::styled(
                    format!(" {} ", tr("opt.detail_title")),
                    Style::default().fg(theme.accent),
                )),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(detail_p, right_chunks[1]);

    let hint_p = Paragraph::new(format!(
        "{} | {}: {}",
        tr("opt.controls_hint"),
        tr("opt.label_profiles"),
        app.profiles.len()
    ))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(theme.border)),
    )
    .style(Style::default().fg(theme.muted));
    frame.render_widget(hint_p, chunks[2]);
}

fn draw_diagnostics(frame: &mut Frame<'_>, app: &App, area: Rect) {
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
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(theme.border))
            .title(Span::styled(
                format!(" {} ", tr("diag.hops_title")),
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            )),
    );
    frame.render_widget(hops_table, chunks[0]);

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
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme.border))
                .title(Span::styled(
                    format!(" {} ", tr("diag.bloat_title")),
                    Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
                )),
        )
        .alignment(Alignment::Center)
        .wrap(Wrap { trim: true });
    frame.render_widget(bloat_p, chunks[1]);
}

fn draw_history(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let theme = app.current_theme();
    let title = format!(" {} ({}) ", tr("app.tab_history"), tr("history.hints"));
    let block = Block::default()
        .borders(Borders::ALL)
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

    frame.render_widget(table, area);
}

fn format_unix_hms(secs: u64) -> String {
    let day_secs = secs % 86_400;
    let h = day_secs / 3_600;
    let m = (day_secs % 3_600) / 60;
    let s = day_secs % 60;
    format!("{h:02}:{m:02}:{s:02}Z")
}

fn draw_footer(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let theme = app.current_theme();
    let (content, fg) = match app.input_mode {
        InputMode::Filter => (
            format!("{}{}_", tr("footer.filter_prompt"), app.filter_query),
            theme.accent,
        ),
        InputMode::Normal => {
            if let Some(status) = &app.status_message {
                (
                    format!("{} | {}", status, tr("footer.hints")),
                    theme.warning,
                )
            } else {
                (tr("footer.hints"), theme.muted)
            }
        }
        InputMode::Password => (tr("footer.hints"), theme.muted),
    };

    let p = Paragraph::new(content)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme.border)),
        )
        .style(Style::default().fg(fg));
    frame.render_widget(p, area);
}

fn draw_qr_modal(frame: &mut Frame<'_>, app: &App, title: &str, lines: &[String], subtitle: &str) {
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

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.accent))
        .style(Style::default().bg(theme.surface).fg(theme.fg))
        .title(format!(" {} {} ", app.icons.qr, title));

    let p = Paragraph::new(body)
        .block(block)
        .alignment(Alignment::Center);
    frame.render_widget(p, area);
}

fn draw_password_modal(frame: &mut Frame<'_>, app: &App, ssid: &str, buffer: &Zeroizing<String>) {
    let theme = app.current_theme();
    let area = centered_rect(58, 5, frame.area());
    frame.render_widget(Clear, area);

    let masked = "*".repeat(buffer.chars().count());
    let prompt = tr("footer.password_prompt").replace("%{ssid}", ssid);
    let p = Paragraph::new(format!("{masked}_"))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme.accent))
                .style(Style::default().bg(theme.surface).fg(theme.fg))
                .title(format!(" {} {prompt} ", app.icons.lock)),
        )
        .style(Style::default().fg(theme.warning));
    frame.render_widget(p, area);
}

fn draw_enterprise_modal(
    frame: &mut Frame<'_>,
    app: &App,
    ssid: &str,
    eap: EapMethod,
    identity: &str,
    password: &Zeroizing<String>,
    focus_field: usize,
) {
    let theme = app.current_theme();
    let area = centered_rect(68, 8, frame.area());
    frame.render_widget(Clear, area);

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
        Line::from(Span::styled(
            tr("enterprise.hint"),
            Style::default().fg(theme.muted),
        )),
    ];

    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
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
) {
    let theme = app.current_theme();
    let area = centered_rect(72, 8, frame.area());
    frame.render_widget(Clear, area);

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
        Line::from(Span::styled(
            tr("hotspot.hint"),
            Style::default().fg(theme.muted),
        )),
    ];

    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme.accent))
                .style(Style::default().bg(theme.surface).fg(theme.fg))
                .title(format!(" {} {} ", app.icons.wifi, tr("hotspot.title"))),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(p, area);
}

fn draw_hotspot_info_modal(frame: &mut Frame<'_>, app: &App) {
    let Some(hs) = &app.active_hotspot else {
        return;
    };
    let theme = app.current_theme();
    let area = centered_rect(72, 11, frame.area());
    frame.render_widget(Clear, area);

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
            tr("hotspot.info_hint"),
            Style::default().fg(theme.muted),
        )),
    ];

    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme.success))
                .style(Style::default().bg(theme.surface).fg(theme.fg))
                .title(format!(" {} {} ", app.icons.wifi, tr("hotspot.info_title"))),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(p, area);
}

fn draw_install_deps_modal(frame: &mut Frame<'_>, app: &App, packages: &[String], command: &str) {
    let theme = app.current_theme();
    let area = centered_rect(76, 10, frame.area());
    frame.render_widget(Clear, area);

    let prompt = tr("deps.prompt").replace("%{pkgs}", &packages.join(", "));
    let lines = vec![
        Line::from(Span::styled(prompt, Style::default().fg(theme.fg))),
        Line::from(""),
        Line::from(Span::styled(
            format!("{}: {command}", tr("deps.cmd_label")),
            Style::default()
                .fg(theme.warning)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(Span::styled(
            tr("deps.hint"),
            Style::default().fg(theme.accent),
        )),
    ];

    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme.warning))
                .style(Style::default().bg(theme.surface).fg(theme.fg))
                .title(format!(" {} {} ", app.icons.wifi, tr("deps.title"))),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(p, area);
}

fn draw_edit_sysctl_modal(
    frame: &mut Frame<'_>,
    app: &App,
    key: &str,
    value: &str,
    error: Option<&str>,
) {
    let theme = app.current_theme();
    let area = centered_rect(76, 10, frame.area());
    frame.render_widget(Clear, area);

    let meta = localized_param_meta(key);
    let live = read_sysctl_key(key).unwrap_or_else(|| "--".into());

    let mut lines = vec![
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
    if let Some(err) = error {
        lines.push(Line::from(Span::styled(
            err,
            Style::default().fg(theme.error),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            tr("opt.edit_hint"),
            Style::default().fg(theme.muted),
        )));
    }

    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme.accent))
                .style(Style::default().bg(theme.surface).fg(theme.fg))
                .title(format!(" {} ", tr("opt.edit_title"))),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(p, area);
}

fn draw_add_sysctl_modal(
    frame: &mut Frame<'_>,
    app: &App,
    key: &str,
    value: &str,
    focus_field: usize,
    error: Option<&str>,
) {
    let theme = app.current_theme();
    let area = centered_rect(70, 7, frame.area());
    frame.render_widget(Clear, area);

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
    if let Some(err) = error {
        lines.push(Line::from(Span::styled(
            err,
            Style::default().fg(theme.error),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            tr("opt.add_hint"),
            Style::default().fg(theme.muted),
        )));
    }

    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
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
) {
    let theme = app.current_theme();
    let area = centered_rect(72, 7, frame.area());
    frame.render_widget(Clear, area);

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
    if let Some(err) = error {
        lines.push(Line::from(Span::styled(
            err,
            Style::default().fg(theme.error),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            tr("opt.save_hint"),
            Style::default().fg(theme.muted),
        )));
    }

    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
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
) {
    let theme = app.current_theme();
    let area = centered_rect(68, 7, frame.area());
    frame.render_widget(Clear, area);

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
        Line::from(Span::styled(
            tr("hidden.hint"),
            Style::default().fg(theme.muted),
        )),
    ];

    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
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
) {
    let theme = app.current_theme();
    let area = centered_rect(68, 7, frame.area());
    frame.render_widget(Clear, area);

    let masked = "*".repeat(buffer.chars().count());
    let mut lines = vec![
        Line::from(Span::styled(
            tr("sudo.prompt"),
            Style::default().fg(theme.fg),
        )),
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
            Block::default()
                .borders(Borders::ALL)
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
) {
    let theme = app.current_theme();
    let area = centered_rect(72, 7, frame.area());
    frame.render_widget(Clear, area);

    let prompt = tr("revert.prompt").replace("%{desc}", description);
    let countdown = tr("revert.countdown").replace("%{secs}", &remaining_secs.to_string());
    let lines = vec![
        Line::from(Span::styled(prompt, Style::default().fg(theme.fg))),
        Line::from(""),
        Line::from(Span::styled(
            countdown,
            Style::default()
                .fg(theme.warning)
                .add_modifier(Modifier::BOLD),
        )),
    ];

    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme.warning))
                .style(Style::default().bg(theme.surface).fg(theme.fg))
                .title(format!(" ! {} ", tr("revert.title"))),
        )
        .alignment(Alignment::Center)
        .wrap(Wrap { trim: true });
    frame.render_widget(p, area);
}

fn draw_help_modal(frame: &mut Frame<'_>, app: &App) {
    let theme = app.current_theme();
    let area = centered_rect(68, 9, frame.area());
    frame.render_widget(Clear, area);

    let p = Paragraph::new(tr("help.body"))
        .block(
            Block::default()
                .borders(Borders::ALL)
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
