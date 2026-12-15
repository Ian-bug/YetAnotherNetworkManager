use crate::core::diagnostics::HopLatency;
use crate::core::nm_dbus::{EapMethod, dbm_to_bars};
use crate::core::optimizer::OptimizerPreset;
use crate::core::snapshot::{RiskLevel, SAFE_REVERT_SECS};
use crate::tui::app::{App, InputMode, Modal};
use crate::tui::{fit_display_width, tr};
use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table, Tabs, Wrap};
use unicode_width::UnicodeWidthStr;
use zeroize::Zeroizing;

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
            focus_field,
        } => draw_hotspot_modal(frame, app, ssid, password, *focus_field),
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
        frame.render_widget(p, area);
        return;
    }

    let ssid_col_width = area.width.saturating_sub(62).max(16) as usize;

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

    frame.render_widget(table, area);
}

fn draw_optimizer(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let theme = app.current_theme();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Min(7),
            Constraint::Length(5),
        ])
        .split(area);

    let t = &app.tuning_status;
    let live_text = format!(
        "CC: {}  |  qdisc: {}  |  TFO: {}  |  rmem_max: {}  |  99-yanm.conf: {}",
        t.congestion_control,
        t.default_qdisc,
        t.tcp_fastopen,
        t.rmem_max,
        if t.persistent_conf_exists {
            "yes"
        } else {
            "no"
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

    let presets = OptimizerPreset::all();
    let desc_width = area.width.saturating_sub(36).max(20) as usize;
    let rows: Vec<Row<'_>> = presets
        .iter()
        .enumerate()
        .map(|(idx, preset)| {
            let selected = idx == app.optimizer_selected;
            let marker = if selected { app.icons.connected } else { " " };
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
                Cell::from(fit_display_width(preset.display_name(), 24)),
                Cell::from(fit_display_width(preset.description(), desc_width)),
            ])
            .style(style)
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(2),
            Constraint::Length(24),
            Constraint::Min(20),
        ],
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(theme.border))
            .title(Span::styled(
                format!(" {} ", tr("opt.presets_title")),
                Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
            )),
    );
    frame.render_widget(table, chunks[1]);

    let profile_names = if app.profiles.is_empty() {
        "none".to_string()
    } else {
        app.profiles
            .iter()
            .take(6)
            .map(|p| p.name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let prof_p = Paragraph::new(format!(
        "{} profile(s): {profile_names}",
        app.profiles.len()
    ))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(theme.border))
            .title(Span::styled(
                format!(" {} ", tr("opt.profiles_title")),
                Style::default().fg(theme.muted),
            )),
    )
    .style(Style::default().fg(theme.muted))
    .wrap(Wrap { trim: true });
    frame.render_widget(prof_p, chunks[2]);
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
            hop_row("Gateway", &d.gateway),
            hop_row("WAN", &d.wan),
            hop_row("DNS", &d.dns),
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
        vec![
            Line::from(format!(
                "{}: {:.1} ms ({} samples)  |  {}: {:.1} ms ({} samples)",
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
                RiskLevel::Low => "LOW",
                RiskLevel::High => "HIGH",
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
                Cell::from(fit_display_width(risk_label, 10)),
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
            format!("EAP Method: [{}]", eap.label()),
            field_style(0),
        )),
        Line::from(Span::styled(
            format!(
                "Identity: {}{}",
                identity,
                if focus_field == 1 { "_" } else { "" }
            ),
            field_style(1),
        )),
        Line::from(Span::styled(
            format!(
                "Password: {}{}",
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
                "Hotspot SSID: {}{}",
                ssid,
                if focus_field == 0 { "_" } else { "" }
            ),
            field_style(0),
        )),
        Line::from(Span::styled(
            format!(
                "WPA2 Password (>=8 chars): {}{}",
                masked,
                if focus_field == 1 { "_" } else { "" }
            ),
            field_style(1),
        )),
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
            format!("SSID: {}{}", ssid, if focus_field == 0 { "_" } else { "" }),
            field_style(0),
        )),
        Line::from(Span::styled(
            format!(
                "Password: {}{}",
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
