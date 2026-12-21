//! Codex-style borderless inline viewport renderer.
//!
//! Renders cleanly inside our vendored `CustomTerminal` inline viewport (zero alt-screen):
//! 1. Live activity strip: partial-line stream tail + Codex cosine shimmer + collapsible
//!    Qwen4 reasoning drawer (`Ctrl+T`) + active tools
//! 2. Minimal overlay when open: `@file` fuzzy picker, `/slash` menu, or `/model` / `/thinking` picker
//! 3. Borderless subtle-shaded multi-line composer (`› `)
//! 4. Width-aware single-line telemetry footer (never truncates mid-word!)

use ratatui::layout::{Constraint, Direction, Layout, Position, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

use crate::color::{accent_cyan, accent_violet, hairline_gray, muted_gray, surface_bg};
use crate::custom_terminal::Frame;
use crate::shimmer::shimmer_spans;
use crate::state::{ActivePopup, TuiApp, fmt_count};

/// Compute desired height (rows) for the bottom inline viewport.
pub fn desired_viewport_height(app: &TuiApp, term_height: u16) -> u16 {
    let max_h = term_height.saturating_sub(2).max(4);
    let activity = activity_height(app);
    let overlay = overlay_height(app);
    let composer = composer_height(app);
    let footer = 1u16;
    (activity + overlay + composer + footer).clamp(3, max_h)
}

fn activity_height(app: &TuiApp) -> u16 {
    let focused_lane = app.focused_worker_lane();
    if !app.busy && !app.compacting && focused_lane.is_none() {
        return 0;
    }
    let mut rows = 0u16;
    if let Some(lane) = focused_lane {
        if app.busy || app.compacting {
            rows += 1;
        }
        let tail_n = lane.visible_tail_lines(6).len().max(1) as u16;
        rows += 1 + tail_n; // header + live worker lines prioritized so short viewports never clip
        rows += 1; // breathing gap
        return rows.min(18);
    }
    if app.busy {
        let stream_w = app
            .viewport_width
            .max(24)
            .min(app.reflow.observed_terminal_width().max(24));
        let tail_lines = app.stream.live_tail_lines(stream_w).len();
        if tail_lines > 0 {
            rows += (tail_lines.min(3)) as u16;
            rows += 1; // clean separation between live transcript line and spinner
        }
    }
    if app.busy || app.compacting {
        rows += 1; // shimmer status line ("● Working / Compacting…")
    }
    if app.busy {
        let show_reasoning =
            !app.active_reasoning.is_empty() && (app.reasoning_expanded || app.stream.is_empty());
        if show_reasoning {
            rows += if app.reasoning_expanded { 5 } else { 1 };
        }
        rows += (app.active_tools.len().min(3)) as u16;
        if !app.active_subagents.is_empty() {
            if app.lanes_expanded {
                let visible = app.active_subagents.len().min(4) as u16;
                let overflow = u16::from(app.active_subagents.len() > 4);
                rows += visible + overflow;
            } else {
                rows += 1;
            }
        }
    }
    rows += 1; // clean 1-line breathing gap between activity and composer
    rows.min(18)
}

fn overlay_height(app: &TuiApp) -> u16 {
    if let Some(modal) = &app.modal {
        let count = modal.filtered_items().len().clamp(1, 10) as u16;
        return count + 3;
    }
    match &app.popup {
        Some(ActivePopup::Slash { items, .. }) => (items.len().min(7) as u16) + 2,
        Some(ActivePopup::File { items, .. }) => (items.len().min(7) as u16) + 2,
        None => 0,
    }
}

fn composer_height(app: &TuiApp) -> u16 {
    // 1 subtle top hairline + content lines (1..=6) + 1 subtle bottom hairline = lines + 2.
    let lines = app.composer.line_count().clamp(1, 6) as u16;
    lines + 2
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

    let available = area.height;
    let min_focus_act = if app.focused_worker_lane().is_some() && available >= 6 {
        // Guarantee room for status (if busy) + focused header + newest worker output line even with a 6-line draft.
        let status_row = u16::from(app.busy || app.compacting);
        (status_row + 2).min(available.saturating_sub(footer_h + 3))
    } else {
        0
    };
    let max_comp = available.saturating_sub(footer_h + min_focus_act).max(1);
    let comp_clamped = comp_h.min(max_comp);
    let rem_after_comp = available.saturating_sub(comp_clamped + footer_h);
    let ov_clamped = ov_h.min(rem_after_comp.saturating_sub(min_focus_act));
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
    let w = usize::from(area.width).max(24);
    let stream_w = app.viewport_width.max(24).min(w);

    let focused_lane = app.focused_worker_lane();

    // 1. Live partial-line stream preview (suppressed while inspecting a focused worker lane so
    //    short viewports never clip the focused worker's live transcript).
    if app.busy && focused_lane.is_none() {
        let tail = app.stream.live_tail_lines(stream_w);
        if !tail.is_empty() {
            let take_from = tail.len().saturating_sub(3);
            lines.extend(tail.into_iter().skip(take_from));
            lines.push(Line::default());
        }
    }

    // 2. Organ-1 Orchestrator shimmer status line:
    //    "● Working · 2 workers active (1.2s · esc to interrupt · Ctrl+O lanes)".
    if app.busy || app.compacting {
        let elapsed_s = app.turn_started_at.map(|t| t.elapsed().as_secs_f64()).unwrap_or(0.0);
        let mut status_spans = vec![Span::styled(
            "● ",
            Style::default().fg(accent_cyan()).add_modifier(Modifier::BOLD),
        )];
        status_spans.extend(shimmer_spans(&app.active_phase));
        if !app.active_subagents.is_empty() {
            let n = app.active_subagents.len();
            status_spans.push(Span::styled(
                format!(" · {n} worker{} active", if n == 1 { "" } else { "s" }),
                Style::default().fg(accent_violet()),
            ));
        }
        if !app.queued_steering.is_empty() {
            status_spans.push(Span::styled(
                format!(" · {} queued", app.queued_steering.len()),
                Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
            ));
        }
        let hint = if app.compacting {
            format!(" ({elapsed_s:.1}s · type to queue steering)")
        } else if !app.active_subagents.is_empty() {
            format!(" ({elapsed_s:.1}s · esc to interrupt · Ctrl+O lanes · Ctrl+] focus)")
        } else {
            format!(" ({elapsed_s:.1}s · esc to interrupt)")
        };
        status_spans.push(Span::styled(hint, Style::default().fg(muted_gray())));
        lines.push(Line::from(status_spans));
    }

    // When focused on a worker lane (`Ctrl+]` / `/lanes <id>`), render the worker inspector
    // immediately after the status line so short viewports never clip the focused transcript.
    if let Some(lane) = focused_lane {
        let state_tag = if lane.active {
            "active"
        } else if lane.ok == Some(true) {
            "done"
        } else {
            "failed"
        };
        let hdr = format!(
            "  ▸ focused [{}] {} · {state_tag} · t{}/{} · ctx {}% (Ctrl+] next)",
            lane.id, lane.role, lane.turn, lane.max_turns, lane.ctx_pct
        );
        lines.push(Line::from(Span::styled(
            truncate_display_width(&hdr, w),
            Style::default().fg(accent_violet()).add_modifier(Modifier::BOLD),
        )));
        let max_tail = usize::from(area.height).saturating_sub(lines.len()).clamp(1, 6);
        let tail = lane.visible_tail_lines(max_tail);
        if tail.is_empty() {
            lines.push(Line::from(Span::styled(
                "    (no output yet)",
                Style::default().fg(muted_gray()),
            )));
        } else {
            let line_budget = w.saturating_sub(4).max(16);
            for l in tail {
                lines.push(Line::from(Span::styled(
                    format!("    {}", truncate_display_width(l, line_budget)),
                    Style::default().fg(muted_gray()),
                )));
            }
        }
        // Render without soft-wrapping: every row is width-fitted so a narrow 60×10 busy
        // status line can never wrap onto a second row and clip the newest worker line.
        frame.render_widget(Paragraph::new(lines), area);
        return;
    }

    // 3. Collapsible Qwen4 reasoning_content drawer (Ctrl+T).
    // Auto-hides the collapsed preview once answer tokens are streaming so the stream stays calm.
    if !app.active_reasoning.is_empty() && (app.reasoning_expanded || app.stream.is_empty()) {
        let chars = app.active_reasoning.chars().count();
        if app.reasoning_expanded {
            lines.push(Line::from(Span::styled(
                format!("  └ reasoning ({} chars · Ctrl+T to fold)", fmt_count(chars as u64)),
                Style::default().fg(accent_violet()).add_modifier(Modifier::ITALIC),
            )));
            let rlines: Vec<&str> = app.active_reasoning.lines().collect();
            let start = rlines.len().saturating_sub(4);
            for rl in &rlines[start..] {
                let clipped: String = rl.chars().take(w.saturating_sub(6)).collect();
                lines.push(Line::from(Span::styled(
                    format!("    {clipped}"),
                    Style::default().fg(muted_gray()),
                )));
            }
        } else {
            let preview_budget = w.saturating_sub(36).max(12);
            let preview: String = app
                .active_reasoning
                .lines()
                .rev()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("")
                .trim()
                .chars()
                .take(preview_budget)
                .collect();
            lines.push(Line::from(vec![
                Span::styled(
                    format!("  └ thinking ({} chars) ", fmt_count(chars as u64)),
                    Style::default().fg(accent_violet()),
                ),
                Span::styled(preview, Style::default().fg(muted_gray()).add_modifier(Modifier::ITALIC)),
            ]));
        }
    }

    // 4. Active tools & subagents.
    let tool_budget = w.saturating_sub(16).max(16);
    for tool in app.active_tools.iter().take(3) {
        let secs = tool.started_at.elapsed().as_secs_f64();
        let summary = if tool.summary.chars().count() > tool_budget {
            let clipped: String = tool.summary.chars().take(tool_budget.saturating_sub(1)).collect();
            format!("{clipped}…")
        } else {
            tool.summary.clone()
        };
        lines.push(Line::from(vec![
            Span::styled("  └ ", Style::default().fg(muted_gray())),
            Span::styled(summary, Style::default().fg(Color::Yellow)),
            Span::styled(format!(" ({secs:.1}s)"), Style::default().fg(muted_gray())),
        ]));
    }
    // 4b. Organ-2 Parallel Task Workers live lane strip (up to 4 visible + "+N more" overflow).
    if !app.active_subagents.is_empty() {
        if app.lanes_expanded {
            for sub in app.active_subagents.iter().take(4) {
                lines.push(render_worker_lane(sub, w));
            }
            if app.active_subagents.len() > 4 {
                let extra = app.active_subagents.len() - 4;
                lines.push(Line::from(Span::styled(
                    format!("    └ +{extra} more worker{} (Ctrl+O to compact)", if extra == 1 { "" } else { "s" }),
                    Style::default().fg(muted_gray()),
                )));
            }
        } else {
            let max_ctx = app.active_subagents.iter().map(|s| s.ctx_pct).max().unwrap_or(0);
            let ctx_color = worker_ctx_color(max_ctx);
            lines.push(Line::from(vec![
                Span::styled("  ▸ ", Style::default().fg(accent_violet()).add_modifier(Modifier::BOLD)),
                Span::styled(
                    format!("{} workers active", app.active_subagents.len()),
                    Style::default().fg(accent_violet()),
                ),
                Span::styled(" · max ctx ", Style::default().fg(muted_gray())),
                Span::styled(format!("{max_ctx}%"), Style::default().fg(ctx_color).add_modifier(Modifier::BOLD)),
                Span::styled(" · Ctrl+O expand", Style::default().fg(muted_gray())),
            ]));
        }
    }

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
}

fn worker_ctx_color(ctx_pct: u8) -> Color {
    if ctx_pct >= 85 {
        Color::Red
    } else if ctx_pct >= 75 {
        Color::Yellow
    } else {
        accent_cyan()
    }
}

fn render_ctx_bar(ctx_pct: u8) -> String {
    let filled = ((u16::from(ctx_pct.min(100)) * 6 + 50) / 100).min(6) as usize;
    let mut bar = String::with_capacity(8);
    bar.push('[');
    for idx in 0..6 {
        bar.push(if idx < filled { '█' } else { '░' });
    }
    bar.push(']');
    bar
}

fn truncate_display_width(s: &str, max_cols: usize) -> String {
    if max_cols == 0 {
        return String::new();
    }
    if UnicodeWidthStr::width(s) <= max_cols {
        return s.to_string();
    }
    let mut out = String::new();
    let mut cols = 0usize;
    let limit = max_cols.saturating_sub(1);
    for g in UnicodeSegmentation::graphemes(s, true) {
        let gw = UnicodeWidthStr::width(g);
        if cols + gw > limit {
            break;
        }
        out.push_str(g);
        cols += gw;
    }
    out.push('…');
    out
}

fn push_span_fit(spans: &mut Vec<Span<'static>>, used: &mut usize, width: usize, text: String, style: Style) {
    if *used >= width || text.is_empty() {
        return;
    }
    let remaining = width - *used;
    let w = UnicodeWidthStr::width(text.as_str());
    if w <= remaining {
        *used += w;
        spans.push(Span::styled(text, style));
    } else if remaining >= 4 {
        let clipped = truncate_display_width(&text, remaining);
        *used += UnicodeWidthStr::width(clipped.as_str());
        spans.push(Span::styled(clipped, style));
    }
}

fn render_worker_lane(sub: &crate::state::ActiveSubagent, width: usize) -> Line<'static> {
    let secs = sub.started_at.elapsed().as_secs_f64();
    let ctx_color = worker_ctx_color(sub.ctx_pct);
    let mut spans = Vec::new();
    let mut used = 0usize;

    push_span_fit(
        &mut spans,
        &mut used,
        width,
        "  ▸ ".into(),
        Style::default().fg(accent_violet()).add_modifier(Modifier::BOLD),
    );
    let id_budget = (width / 3).clamp(8, 22);
    let id_text = format!("[{}]", truncate_display_width(&sub.id, id_budget));
    push_span_fit(
        &mut spans,
        &mut used,
        width,
        id_text,
        Style::default().fg(accent_violet()).add_modifier(Modifier::BOLD),
    );
    let role_budget = (width / 5).clamp(6, 16);
    push_span_fit(
        &mut spans,
        &mut used,
        width,
        format!(" {}", truncate_display_width(&sub.role, role_budget)),
        Style::default().fg(Color::Reset),
    );

    // Show model@effort when width permits (>= 90 cols).
    if width >= 90
        && let Some(m) = sub.model.as_deref()
    {
        let short_m = m.rsplit('/').next().unwrap_or(m);
        let badge = match sub.effort.as_deref() {
            Some(eff) => format!(" · {short_m}@{eff}"),
            None => format!(" · {short_m}"),
        };
        push_span_fit(&mut spans, &mut used, width, badge, Style::default().fg(muted_gray()));
    }

    if sub.turn > 0 || sub.max_turns > 0 {
        let turn_str = if sub.max_turns > 0 {
            format!(" t{}/{}", sub.turn, sub.max_turns)
        } else {
            format!(" t{}", sub.turn)
        };
        push_span_fit(&mut spans, &mut used, width, turn_str, Style::default().fg(muted_gray()));
    }

    // Live context bar + percentage (Amber >=75%, Red + handoff badge >=85%).
    let bar = render_ctx_bar(sub.ctx_pct);
    push_span_fit(
        &mut spans,
        &mut used,
        width,
        format!(" {bar} {}%", sub.ctx_pct),
        Style::default().fg(ctx_color).add_modifier(if sub.ctx_pct >= 75 {
            Modifier::BOLD
        } else {
            Modifier::empty()
        }),
    );
    if sub.handoff_pending || sub.ctx_pct >= 85 {
        push_span_fit(
            &mut spans,
            &mut used,
            width,
            " handoff!".into(),
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        );
    }

    let time_s = format!(" ({secs:.1}s)");
    let time_w = UnicodeWidthStr::width(time_s.as_str());
    if let Some(tool) = sub.active_tool.as_deref().filter(|s| !s.is_empty()) {
        let avail = width.saturating_sub(used + time_w + 1);
        if avail >= 6 {
            let clipped = truncate_display_width(tool, avail);
            push_span_fit(
                &mut spans,
                &mut used,
                width,
                format!(" {clipped}"),
                Style::default().fg(Color::Yellow),
            );
        }
    }

    if used + time_w <= width {
        spans.push(Span::styled(time_s, Style::default().fg(muted_gray())));
    }
    Line::from(spans)
}

fn render_overlay(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    frame.render_widget(Clear, area);
    let border_style = Style::default().fg(hairline_gray());
    if let Some(modal) = &app.modal {
        let block = Block::default()
            .borders(Borders::TOP | Borders::BOTTOM)
            .border_style(border_style)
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
                Span::styled("  filter: ", Style::default().fg(muted_gray())),
                Span::styled(modal.filter.clone(), Style::default().fg(accent_cyan())),
            ]));
        }
        let visible_cap = usize::from(inner.height).saturating_sub(lines.len()).max(1);
        let scroll = if modal.selected >= visible_cap {
            modal.selected + 1 - visible_cap
        } else {
            0
        };
        let desc_budget = usize::from(inner.width).saturating_sub(30);
        for (idx, it) in items.iter().enumerate().skip(scroll).take(visible_cap) {
            let is_sel = idx == modal.selected;
            let marker = if is_sel { "› " } else if it.active { "• " } else { "  " };
            let title_style = if is_sel {
                Style::default().fg(accent_cyan()).add_modifier(Modifier::BOLD)
            } else if it.active {
                Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            let desc: String = it.subtitle.chars().take(desc_budget).collect();
            lines.push(Line::from(vec![
                Span::styled(marker, title_style),
                Span::styled(format!("{:<26}", it.title), title_style),
                Span::styled(desc, Style::default().fg(muted_gray())),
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
                .borders(Borders::TOP)
                .border_style(border_style)
                .title(Span::styled(" Commands  (↑/↓ · Tab/Enter) ", Style::default().fg(muted_gray())));
            let inner = block.inner(area);
            frame.render_widget(block, area);

            let desc_budget = usize::from(inner.width).saturating_sub(26);
            let lines: Vec<Line<'static>> = items
                .iter()
                .enumerate()
                .take(usize::from(inner.height))
                .map(|(idx, cmd)| {
                    let is_sel = idx == app.popup_selected;
                    let prefix = if is_sel { "› " } else { "  " };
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
                    let desc: String = cmd.description.chars().take(desc_budget).collect();
                    Line::from(vec![
                        Span::styled(prefix, name_style),
                        Span::styled(format!("{label:<22}"), name_style),
                        Span::styled(desc, Style::default().fg(muted_gray())),
                    ])
                })
                .collect();
            frame.render_widget(Paragraph::new(lines), inner);
        }
        Some(ActivePopup::File { items, .. }) => {
            let total = app.file_index.file_count();
            let block = Block::default()
                .borders(Borders::TOP)
                .border_style(border_style)
                .title(Span::styled(
                    format!(" Files ({total} indexed · ↑/↓ · Tab/Enter) "),
                    Style::default().fg(muted_gray()),
                ));
            let inner = block.inner(area);
            frame.render_widget(block, area);

            let lines: Vec<Line<'static>> = items
                .iter()
                .enumerate()
                .take(usize::from(inner.height))
                .map(|(idx, hit)| {
                    let is_sel = idx == app.popup_selected;
                    let mut spans = vec![Span::styled(
                        if is_sel { "› @" } else { "  @" },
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
    if area.height == 0 || area.width == 0 {
        return;
    }
    let bg = surface_bg();
    let rule_color = if app.busy { Color::Yellow } else { hairline_gray() };
    let block = Block::default()
        .borders(Borders::TOP | Borders::BOTTOM)
        .border_style(Style::default().fg(rule_color))
        .style(Style::default().bg(bg));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height == 0 || inner.width == 0 {
        return;
    }

    let prompt_fg = if app.busy { Color::Yellow } else { accent_cyan() };
    let lines: Vec<Line<'static>> = if app.composer.is_empty() {
        vec![Line::from(vec![
            Span::styled(" › ", Style::default().fg(prompt_fg).bg(bg).add_modifier(Modifier::BOLD)),
            Span::styled(
                if app.compacting {
                    "Compacting… type steering to queue for next turn"
                } else if app.busy {
                    "Streaming… (Esc / Ctrl+C to interrupt · Ctrl+] focus lane)"
                } else {
                    "Ask Alex anything…"
                },
                Style::default().fg(muted_gray()).bg(bg),
            ),
        ])
        .style(Style::default().bg(bg))]
    } else {
        app.composer
            .text()
            .split('\n')
            .enumerate()
            .map(|(idx, line)| {
                let prefix = if idx == 0 { " › " } else { "   " };
                Line::from(vec![
                    Span::styled(prefix, Style::default().fg(prompt_fg).bg(bg).add_modifier(Modifier::BOLD)),
                    Span::styled(line.to_string(), Style::default().bg(bg)),
                ])
                .style(Style::default().bg(bg))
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

    let paragraph = Paragraph::new(lines).style(Style::default().bg(bg)).scroll((scroll_y, 0));
    frame.render_widget(paragraph, inner);

    if app.modal.is_none() {
        let cur_line = app.composer.text().split('\n').nth(cur_row).unwrap_or("");
        let prefix_chars: String = cur_line.chars().take(cur_col).collect();
        let col_x = 3 + UnicodeWidthStr::width(prefix_chars.as_str());
        let cursor_x = inner.x.saturating_add(col_x as u16).min(inner.x + inner.width.saturating_sub(1));
        let cursor_y = inner.y.saturating_add((cur_row as u16).saturating_sub(scroll_y)).min(inner.y + inner.height.saturating_sub(1));
        frame.set_cursor_position(Position::new(cursor_x, cursor_y));
    }
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let max_w = usize::from(area.width);
    if max_w == 0 {
        return;
    }
    let muted = Style::default().fg(muted_gray());
    if let Some(flash) = app.active_flash() {
        let msg: String = flash.chars().take(max_w.saturating_sub(4)).collect();
        let line = Line::from(vec![
            Span::styled(" ✦ ", Style::default().fg(accent_cyan())),
            Span::styled(msg, Style::default().fg(Color::Yellow)),
        ]);
        frame.render_widget(Paragraph::new(line), area);
        return;
    }

    // Build priority-ordered Organ-4 Router / MoM telemetry segments that cleanly drop trailing
    // segments right-to-left if narrow so the footer NEVER clips mid-word!
    let mut segments: Vec<Vec<Span<'static>>> = Vec::new();
    if app.config.personal {
        segments.push(vec![Span::styled(" Arca", Style::default().fg(accent_cyan()))]);
        segments.push(vec![Span::styled(" · Personal", Style::default().fg(accent_violet()))]);
        segments.push(vec![Span::styled(" · No host tools", muted)]);
        segments.push(vec![Span::styled(if app.busy { " · Esc stop" } else { " · Ctrl+R refresh · / shortcuts" }, muted)]);
    } else {
        let display_model = app
            .telemetry
            .active_router_model
            .as_deref()
            .unwrap_or(&app.config.model);
        let display_effort = app
            .telemetry
            .active_router_effort
            .as_deref()
            .unwrap_or_else(|| app.config.thinking.as_str());
        let mut model_seg = vec![Span::styled(
            format!(" {display_model}"),
            Style::default().fg(accent_violet()).add_modifier(Modifier::BOLD),
        )];
        if app.config.fast {
            model_seg.push(Span::styled(" ⚡fast", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)));
        }
        model_seg.push(Span::styled(" · ", muted));
        model_seg.push(Span::styled(display_effort.to_string(), Style::default().fg(accent_cyan())));
        segments.push(model_seg);

        if app.telemetry.router_escalated || app.telemetry.router_spin_cut {
            let mut flags = Vec::new();
            if app.telemetry.router_spin_cut {
                flags.push("spin-cut");
            }
            if app.telemetry.router_escalated {
                flags.push("escalated");
            }
            segments.push(vec![
                Span::styled(" · ", muted),
                Span::styled(
                    format!("[{}]", flags.join("/")),
                    Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
                ),
            ]);
        }
        if let Some(lane) = app.focused_worker_lane() {
            segments.push(vec![
                Span::styled(" · ", muted),
                Span::styled(
                    format!("[focus:{}]", truncate_display_width(&lane.id, 16)),
                    Style::default().fg(accent_cyan()).add_modifier(Modifier::BOLD),
                ),
            ]);
        }
        if app.compacting || !app.queued_steering.is_empty() {
            let label = if !app.queued_steering.is_empty() {
                format!("[queued:{}]", app.queued_steering.len())
            } else {
                "[compacting]".into()
            };
            segments.push(vec![
                Span::styled(" · ", muted),
                Span::styled(label, Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            ]);
        }
        if !app.active_subagents.is_empty() {
            segments.push(vec![
                Span::styled(" · ", muted),
                Span::styled(
                    format!("workers {}", app.active_subagents.len()),
                    Style::default().fg(accent_violet()).add_modifier(Modifier::BOLD),
                ),
            ]);
        }
        // Decode/cache stats stay behind the reasoning drawer (Ctrl+T); context fill is always shown.
        if app.reasoning_expanded {
            if let Some(ttft) = app.telemetry.last_ttft_ms {
                segments.push(vec![Span::styled(format!(" · ttft {ttft}ms"), muted)]);
            }
            if app.telemetry.last_decode_tok_s > 0.0 {
                segments.push(vec![Span::styled(format!(" · {:.1} t/s", app.telemetry.last_decode_tok_s), muted)]);
            }
            if let Some(kv) = app.telemetry.kv_cache_pct() {
                let kv_color = if kv >= 70.0 { Color::Green } else { Color::Yellow };
                segments.push(vec![
                    Span::styled(" · kv ", muted),
                    Span::styled(format!("{kv:.0}%"), Style::default().fg(kv_color)),
                ]);
            }
        }
        if app.telemetry.last_prompt_tokens > 0 {
            let pct = app.telemetry.context_pct();
            let ctx_color = if pct >= 85.0 {
                Color::Red
            } else if pct >= 75.0 {
                Color::Yellow
            } else {
                muted_gray()
            };
            segments.push(vec![Span::styled(
                format!(" · ctx {pct:.0}%"),
                Style::default().fg(ctx_color),
            )]);
        }
        segments.push(vec![Span::styled(" · / shortcuts · @ files", muted)]);
    }

    let mut final_spans: Vec<Span<'static>> = Vec::new();
    let mut used = 0usize;
    for seg in segments {
        let seg_w: usize = seg.iter().map(|s| UnicodeWidthStr::width(s.content.as_ref())).sum();
        if used + seg_w <= max_w {
            final_spans.extend(seg);
            used += seg_w;
        }
    }

    frame.render_widget(Paragraph::new(Line::from(final_spans)), area);
}
