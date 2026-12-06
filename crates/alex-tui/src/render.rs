//! Pure Ratatui rendering for the Codex-grade inline viewport.
//!
//! Renders strictly inside a compact inline viewport (no alt-screen takeover):
//! 1. Live activity strip (shimmer phase + collapsible reasoning drawer + live markdown tail + active tools)
//! 2. Inline `@file` / `/slash` popup OR `/model` / `/thinking` modal picker
//! 3. Multi-line composer with cursor positioning
//! 4. Live Alex telemetry footer bar (model, effort, TTFT, decode tok/s, KV cache %, context %)

use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Position, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use unicode_width::UnicodeWidthStr;

use crate::color::{accent_cyan, accent_violet, muted_gray};
use crate::shimmer::shimmer_spans;
use crate::state::{ActivePopup, TuiApp, fmt_count};

/// Compute desired height (rows) for the live inline viewport given terminal height.
pub fn desired_viewport_height(app: &TuiApp, term_height: u16) -> u16 {
    let max_h = term_height.saturating_sub(2).max(6);
    let activity = activity_height(app);
    let overlay = overlay_height(app);
    let composer = composer_height(app);
    let footer = 1u16;
    (activity + overlay + composer + footer).clamp(4, max_h)
}

fn activity_height(app: &TuiApp) -> u16 {
    if !app.busy {
        return 0;
    }
    let mut rows = 1u16; // shimmer status line
    if !app.active_reasoning.is_empty() {
        rows += if app.reasoning_expanded { 6 } else { 1 };
    }
    rows += (app.active_tools.len().min(3)) as u16;
    rows += (app.active_subagents.len().min(2)) as u16;
    let tail_lines = app.md_stream.preview_tail(app.viewport_width.saturating_sub(2).max(20)).len();
    rows += (tail_lines.min(6)) as u16;
    rows.min(14)
}

fn overlay_height(app: &TuiApp) -> u16 {
    if let Some(modal) = &app.modal {
        let count = modal.filtered_items().len().clamp(1, 10) as u16;
        return count + 3; // border + filter line
    }
    match &app.popup {
        Some(ActivePopup::Slash { items, .. }) => (items.len().min(8) as u16) + 2,
        Some(ActivePopup::File { items, .. }) => (items.len().min(8) as u16) + 2,
        None => 0,
    }
}

fn composer_height(app: &TuiApp) -> u16 {
    let lines = app.composer.line_count().clamp(1, 6) as u16;
    lines + 2 // top & bottom borders
}

/// Render the entire live inline viewport into `frame`.
pub fn render_viewport(frame: &mut Frame<'_>, app: &TuiApp) {
    let area = frame.area();
    if area.height == 0 || area.width == 0 {
        return;
    }

    let act_h = activity_height(app);
    let ov_h = overlay_height(app);
    let comp_h = composer_height(app);
    let footer_h = 1u16;

    // Fit proportionally if terminal is tiny.
    let available = area.height;
    let comp_clamped = comp_h.min(available.saturating_sub(footer_h).max(1));
    let rem_after_comp = available.saturating_sub(comp_clamped + footer_h);
    let ov_clamped = ov_h.min(rem_after_comp);
    let act_clamped = act_h.min(rem_after_comp.saturating_sub(ov_clamped));

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(act_clamped),
            Constraint::Length(ov_clamped),
            Constraint::Length(comp_clamped),
            Constraint::Length(footer_h),
        ])
        .split(area);

    if act_clamped > 0 {
        render_activity(frame, chunks[0], app);
    }
    if ov_clamped > 0 {
        render_overlay(frame, chunks[1], app);
    }
    render_composer(frame, chunks[2], app);
    render_footer(frame, chunks[3], app);
}

fn render_activity(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let mut lines: Vec<Line<'static>> = Vec::new();
    let elapsed_s = app.turn_started_at.map(|t| t.elapsed().as_secs_f64()).unwrap_or(0.0);

    // Line 1: Codex cosine shimmer indicator + elapsed timer + Esc/Ctrl+C cancel hint.
    let mut status_spans = vec![Span::styled("● ", Style::default().fg(accent_cyan()))];
    status_spans.extend(shimmer_spans(&app.active_phase));
    status_spans.push(Span::styled(
        format!("  ({elapsed_s:.1}s · Ctrl+C cancel · Ctrl+T thought)"),
        Style::default().fg(muted_gray()),
    ));
    lines.push(Line::from(status_spans));

    // Collapsible live reasoning_content drawer.
    if !app.active_reasoning.is_empty() {
        let chars = app.active_reasoning.chars().count();
        if app.reasoning_expanded {
            lines.push(Line::from(Span::styled(
                format!("  ▼ 💭 reasoning ({} chars, live):", fmt_count(chars as u64)),
                Style::default().fg(accent_violet()).add_modifier(Modifier::ITALIC),
            )));
            let rlines: Vec<&str> = app.active_reasoning.lines().collect();
            let start = rlines.len().saturating_sub(5);
            for rl in &rlines[start..] {
                lines.push(Line::from(Span::styled(
                    format!("    │ {rl}"),
                    Style::default().fg(muted_gray()),
                )));
            }
        } else {
            let preview: String = app
                .active_reasoning
                .lines()
                .rev()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("")
                .trim()
                .chars()
                .take(72)
                .collect();
            lines.push(Line::from(vec![
                Span::styled(
                    format!("  ▸ 💭 thinking ({} chars) ", fmt_count(chars as u64)),
                    Style::default().fg(accent_violet()),
                ),
                Span::styled(preview, Style::default().fg(muted_gray()).add_modifier(Modifier::ITALIC)),
            ]));
        }
    }

    // Active tools & subagents.
    for tool in app.active_tools.iter().take(3) {
        let secs = tool.started_at.elapsed().as_secs_f64();
        lines.push(Line::from(vec![
            Span::styled("  ⚙ ", Style::default().fg(Color::Yellow)),
            Span::styled(tool.summary.clone(), Style::default().fg(Color::Reset)),
            Span::styled(format!(" ({secs:.1}s)"), Style::default().fg(muted_gray())),
        ]));
    }
    for sub in app.active_subagents.iter().take(2) {
        let secs = sub.started_at.elapsed().as_secs_f64();
        lines.push(Line::from(vec![
            Span::styled("  ▸ subagent ", Style::default().fg(accent_violet())),
            Span::styled(format!("[{}] {}", sub.id, sub.role), Style::default().fg(accent_cyan())),
            Span::styled(format!(" ({secs:.1}s)"), Style::default().fg(muted_gray())),
        ]));
    }

    // Live streaming uncommitted markdown preview tail.
    let preview_w = usize::from(area.width).saturating_sub(2).max(20);
    let tail = app.md_stream.preview_tail(preview_w);
    if !tail.is_empty() {
        let take_from = tail.len().saturating_sub(6);
        lines.extend(tail.into_iter().skip(take_from));
    }

    let p = Paragraph::new(lines).wrap(Wrap { trim: false });
    frame.render_widget(p, area);
}

fn render_overlay(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    frame.render_widget(Clear, area);
    if let Some(modal) = &app.modal {
        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(accent_violet()))
            .title(Span::styled(
                format!(" {} ", modal.title),
                Style::default().fg(accent_cyan()).add_modifier(Modifier::BOLD),
            ));
        let inner = block.inner(area);
        frame.render_widget(block, area);

        let items = modal.filtered_items();
        let mut lines = Vec::new();
        if !modal.filter.is_empty() {
            lines.push(Line::from(vec![
                Span::styled("filter: ", Style::default().fg(muted_gray())),
                Span::styled(modal.filter.clone(), Style::default().fg(accent_cyan())),
            ]));
        }
        let visible_cap = usize::from(inner.height).saturating_sub(lines.len()).max(1);
        let scroll = if modal.selected >= visible_cap {
            modal.selected + 1 - visible_cap
        } else {
            0
        };
        for (idx, it) in items.iter().enumerate().skip(scroll).take(visible_cap) {
            let is_sel = idx == modal.selected;
            let marker = if is_sel { "❯ " } else if it.active { "● " } else { "  " };
            let title_style = if is_sel {
                Style::default().fg(accent_cyan()).add_modifier(Modifier::BOLD)
            } else if it.active {
                Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            lines.push(Line::from(vec![
                Span::styled(marker, title_style),
                Span::styled(format!("{:<26}", it.title), title_style),
                Span::styled(it.subtitle.clone(), Style::default().fg(muted_gray())),
            ]));
        }
        if items.is_empty() {
            lines.push(Line::from(Span::styled("  (no matches)", Style::default().fg(muted_gray()))));
        }
        frame.render_widget(Paragraph::new(lines), inner);
        return;
    }

    match &app.popup {
        Some(ActivePopup::Slash { items, .. }) => {
            let block = Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(accent_cyan()))
                .title(Span::styled(" Slash Commands (↑/↓ · Tab/Enter) ", Style::default().fg(muted_gray())));
            let inner = block.inner(area);
            frame.render_widget(block, area);

            let lines: Vec<Line<'static>> = items
                .iter()
                .enumerate()
                .take(usize::from(inner.height))
                .map(|(idx, cmd)| {
                    let is_sel = idx == app.popup_selected;
                    let prefix = if is_sel { "❯ " } else { "  " };
                    let name_style = if is_sel {
                        Style::default().fg(accent_cyan()).add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(accent_violet())
                    };
                    let label = if cmd.args_hint.is_empty() {
                        format!("/{}", cmd.name)
                    } else {
                        format!("/{} {}", cmd.name, cmd.args_hint)
                    };
                    Line::from(vec![
                        Span::styled(prefix, name_style),
                        Span::styled(format!("{label:<22}"), name_style),
                        Span::styled(cmd.description, Style::default().fg(muted_gray())),
                    ])
                })
                .collect();
            frame.render_widget(Paragraph::new(lines), inner);
        }
        Some(ActivePopup::File { items, .. }) => {
            let total = app.file_index.file_count();
            let title = format!(" Workspace Files ({total} indexed · ↑/↓ · Tab/Enter) ");
            let block = Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(accent_cyan()))
                .title(Span::styled(title, Style::default().fg(muted_gray())));
            let inner = block.inner(area);
            frame.render_widget(block, area);

            let lines: Vec<Line<'static>> = items
                .iter()
                .enumerate()
                .take(usize::from(inner.height))
                .map(|(idx, hit)| {
                    let is_sel = idx == app.popup_selected;
                    let mut spans = vec![Span::styled(
                        if is_sel { "❯ @" } else { "  @" },
                        if is_sel {
                            Style::default().fg(accent_cyan()).add_modifier(Modifier::BOLD)
                        } else {
                            Style::default().fg(muted_gray())
                        },
                    )];
                    let base = if is_sel {
                        Style::default().fg(Color::Reset).add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(muted_gray())
                    };
                    let hi = Style::default().fg(accent_cyan()).add_modifier(Modifier::BOLD | Modifier::UNDERLINED);
                    for (ci, ch) in hit.path.chars().enumerate() {
                        let matched = hit.indices.binary_search(&(ci as u32)).is_ok();
                        spans.push(Span::styled(ch.to_string(), if matched { hi } else { base }));
                    }
                    Line::from(spans)
                })
                .collect();
            frame.render_widget(Paragraph::new(lines), inner);
        }
        None => {}
    }
}

fn render_composer(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let border_color = if app.busy { Color::Yellow } else { accent_cyan() };
    let title = if app.busy {
        " Alex (streaming — Ctrl+C / Esc to cancel) "
    } else {
        " Alex "
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(border_color))
        .title(Span::styled(title, Style::default().fg(border_color).add_modifier(Modifier::BOLD)));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height == 0 || inner.width == 0 {
        return;
    }

    let lines: Vec<Line<'static>> = if app.composer.is_empty() {
        vec![Line::from(vec![
            Span::styled("❯ ", Style::default().fg(accent_cyan()).add_modifier(Modifier::BOLD)),
            Span::styled(
                "Ask Alex anything… (@file, /model, /thinking, /help)",
                Style::default().fg(muted_gray()),
            ),
        ])]
    } else {
        app.composer
            .text()
            .split('\n')
            .enumerate()
            .map(|(idx, line)| {
                let prefix = if idx == 0 { "❯ " } else { "· " };
                Line::from(vec![
                    Span::styled(prefix, Style::default().fg(accent_cyan()).add_modifier(Modifier::BOLD)),
                    Span::raw(line.to_string()),
                ])
            })
            .collect()
    };

    let (cur_row, cur_col) = app.composer.cursor_row_col();
    let visible_rows = usize::from(inner.height);
    let scroll_y = if cur_row >= visible_rows {
        (cur_row + 1 - visible_rows) as u16
    } else {
        0
    };

    let paragraph = Paragraph::new(lines).scroll((scroll_y, 0));
    frame.render_widget(paragraph, inner);

    if app.modal.is_none() {
        let cur_line = app.composer.text().split('\n').nth(cur_row).unwrap_or("");
        let prefix_chars: String = cur_line.chars().take(cur_col).collect();
        let col_x = 2 + UnicodeWidthStr::width(prefix_chars.as_str());
        let cursor_x = inner.x.saturating_add(col_x as u16).min(inner.x + inner.width.saturating_sub(1));
        let cursor_y = inner.y.saturating_add((cur_row as u16).saturating_sub(scroll_y)).min(inner.y + inner.height.saturating_sub(1));
        frame.set_cursor_position(Position::new(cursor_x, cursor_y));
    }
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let muted = Style::default().fg(muted_gray());
    if let Some(flash) = app.active_flash() {
        let line = Line::from(vec![
            Span::styled(" ✦ ", Style::default().fg(accent_cyan())),
            Span::styled(flash.to_string(), Style::default().fg(Color::Yellow)),
        ]);
        frame.render_widget(Paragraph::new(line), area);
        return;
    }

    let mut spans = vec![
        Span::styled(format!(" {}", app.config.model), Style::default().fg(accent_violet()).add_modifier(Modifier::BOLD)),
        Span::styled(" · ", muted),
        Span::styled(app.config.thinking.as_str().to_string(), Style::default().fg(accent_cyan())),
    ];

    if let Some(ttft) = app.telemetry.last_ttft_ms {
        spans.push(Span::styled(format!(" · ttft {ttft}ms"), muted));
    }
    if app.telemetry.last_decode_tok_s > 0.0 {
        spans.push(Span::styled(format!(" · {:.1} t/s", app.telemetry.last_decode_tok_s), muted));
    }
    if let Some(kv) = app.telemetry.kv_cache_pct() {
        let kv_color = if kv >= 70.0 { Color::Green } else { Color::Yellow };
        spans.push(Span::styled(" · kv ", muted));
        spans.push(Span::styled(format!("{kv:.0}%"), Style::default().fg(kv_color)));
    }
    if app.telemetry.last_prompt_tokens > 0 {
        let pct = app.telemetry.context_pct();
        let ctx_color = if pct >= 75.0 { Color::Yellow } else { muted_gray() };
        spans.push(Span::styled(
            format!(
                " · ctx {}/{} ({pct:.0}%)",
                fmt_count(app.telemetry.last_prompt_tokens),
                fmt_count(app.telemetry.context_window as u64),
            ),
            Style::default().fg(ctx_color),
        ));
    }
    spans.push(Span::styled(
        format!(
            " · thought:{} · /model · @file",
            if app.reasoning_expanded { "open" } else { "fold" }
        ),
        muted,
    ));

    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}
