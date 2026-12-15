use crate::core::nm_dbus::dbm_to_bars;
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
        1 => draw_placeholder(frame, app, chunks[1], &tr("placeholder.phase3_opt")),
        2 => draw_placeholder(frame, app, chunks[1], &tr("placeholder.phase3_diag")),
        _ => draw_placeholder(frame, app, chunks[1], &tr("placeholder.phase2")),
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
        Modal::Help => draw_help_modal(frame, app),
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

    let header_title = format!(
        " {} {} | Theme: {} | Lang: {} ",
        app.icons.wifi,
        tr("app.title"),
        theme.name,
        &*rust_i18n::locale()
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

    let ssid_col_width = area.width.saturating_sub(48).max(16) as usize;

    let header = Row::new(vec![
        Cell::from(" "),
        Cell::from(fit_display_width(&tr("conn.ssid"), ssid_col_width)),
        Cell::from(fit_display_width(&tr("conn.security"), 12)),
        Cell::from(fit_display_width(&tr("conn.signal"), 16)),
        Cell::from(fit_display_width(&tr("conn.status"), 14)),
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
                Cell::from(fit_display_width(&sec_text, 12)),
                Cell::from(fit_display_width(&sig_text, 16)),
                Cell::from(fit_display_width(&status_text, 14)),
            ])
            .style(base_style)
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(2),
            Constraint::Length(ssid_col_width as u16),
            Constraint::Length(12),
            Constraint::Length(16),
            Constraint::Min(14),
        ],
    )
    .header(header)
    .block(block);

    frame.render_widget(table, area);
}

fn draw_placeholder(frame: &mut Frame<'_>, app: &App, area: Rect, message: &str) {
    let theme = app.current_theme();
    let p = Paragraph::new(message)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme.border)),
        )
        .style(Style::default().fg(theme.muted))
        .alignment(Alignment::Center)
        .wrap(Wrap { trim: true });
    frame.render_widget(p, area);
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
                (format!("{} | {}", status, tr("footer.hints")), theme.warning)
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

fn draw_qr_modal(
    frame: &mut Frame<'_>,
    app: &App,
    title: &str,
    lines: &[String],
    subtitle: &str,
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

fn draw_password_modal(
    frame: &mut Frame<'_>,
    app: &App,
    ssid: &str,
    buffer: &Zeroizing<String>,
) {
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
