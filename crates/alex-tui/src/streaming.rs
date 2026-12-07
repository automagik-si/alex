//! Codex two-region adaptive streaming controller vendored and adapted from
//! `openai/codex` (`codex-rs/tui/src/streaming/{mod.rs, chunking.rs, controller.rs}`
//! @ `57a86aa4a619b4df16421777106c529f88d16776`, Apache-2.0).
//!
//! Why Codex's stream feels buttery smooth:
//! 1. **Newline-gated line-by-line commit**: every completed `\n` line (including lines inside
//!    fenced code blocks!) is immediately formatted & pushed into the FIFO commit queue, while
//!    ONLY the current unfinished partial line (or open pipe table) sits in the live tail preview.
//! 2. **Two-gear `AdaptiveChunkingPolicy`**:
//!    - `Smooth`: drains 1 line per commit tick (~33 ms / 30 fps) so text glides calmly into scrollback.
//!    - `CatchUp`: switches to draining the backlog cleanly once queue depth >= 8 lines or age >= 120 ms,
//!      with 250 ms exit & re-entry hysteresis so bursts never lag behind or flap gears.
//! 3. **Exact Codex message prefix**: line 1 of an assistant reply gets `• ` (cyan bullet) and
//!    every subsequent line gets clean `  ` 2-space hanging indent.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};

use crate::color::{accent_cyan, muted_gray};
use crate::markdown::{render_markdown, wrap_spans};

// Exact Codex `chunking.rs` adaptive pacing thresholds.
const ENTER_QUEUE_DEPTH_LINES: usize = 8;
const ENTER_OLDEST_AGE: Duration = Duration::from_millis(120);
const EXIT_QUEUE_DEPTH_LINES: usize = 2;
const EXIT_OLDEST_AGE: Duration = Duration::from_millis(40);
const EXIT_HOLD: Duration = Duration::from_millis(250);
const REENTER_CATCH_UP_HOLD: Duration = Duration::from_millis(250);
const SEVERE_QUEUE_DEPTH_LINES: usize = 64;
const SEVERE_OLDEST_AGE: Duration = Duration::from_millis(300);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ChunkingMode {
    #[default]
    Smooth,
    CatchUp,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QueueSnapshot {
    pub queued_lines: usize,
    pub oldest_age: Option<Duration>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrainPlan {
    Single,
    Batch(usize),
}

#[derive(Debug, Default, Clone)]
pub struct AdaptiveChunkingPolicy {
    mode: ChunkingMode,
    below_exit_threshold_since: Option<Instant>,
    last_catch_up_exit_at: Option<Instant>,
}

impl AdaptiveChunkingPolicy {
    pub fn reset(&mut self) {
        self.mode = ChunkingMode::Smooth;
        self.below_exit_threshold_since = None;
        self.last_catch_up_exit_at = None;
    }

    pub fn decide(&mut self, snapshot: QueueSnapshot, now: Instant) -> DrainPlan {
        if snapshot.queued_lines == 0 {
            if self.mode == ChunkingMode::CatchUp {
                self.last_catch_up_exit_at = Some(now);
            }
            self.mode = ChunkingMode::Smooth;
            self.below_exit_threshold_since = None;
            return DrainPlan::Single;
        }

        match self.mode {
            ChunkingMode::Smooth => {
                let should_enter = snapshot.queued_lines >= ENTER_QUEUE_DEPTH_LINES
                    || snapshot.oldest_age.is_some_and(|a| a >= ENTER_OLDEST_AGE);
                let severe = snapshot.queued_lines >= SEVERE_QUEUE_DEPTH_LINES
                    || snapshot.oldest_age.is_some_and(|a| a >= SEVERE_OLDEST_AGE);
                let hold = self
                    .last_catch_up_exit_at
                    .is_some_and(|ex| now.saturating_duration_since(ex) < REENTER_CATCH_UP_HOLD);
                if should_enter && (!hold || severe) {
                    self.mode = ChunkingMode::CatchUp;
                    self.below_exit_threshold_since = None;
                    self.last_catch_up_exit_at = None;
                }
            }
            ChunkingMode::CatchUp => {
                let low = snapshot.queued_lines <= EXIT_QUEUE_DEPTH_LINES
                    && snapshot.oldest_age.is_some_and(|a| a <= EXIT_OLDEST_AGE);
                if !low {
                    self.below_exit_threshold_since = None;
                } else {
                    match self.below_exit_threshold_since {
                        Some(since) if now.saturating_duration_since(since) >= EXIT_HOLD => {
                            self.mode = ChunkingMode::Smooth;
                            self.below_exit_threshold_since = None;
                            self.last_catch_up_exit_at = Some(now);
                        }
                        None => self.below_exit_threshold_since = Some(now),
                        _ => {}
                    }
                }
            }
        }

        match self.mode {
            ChunkingMode::Smooth => DrainPlan::Single,
            ChunkingMode::CatchUp => DrainPlan::Batch(snapshot.queued_lines.max(1)),
        }
    }
}

struct QueuedLine {
    line: Line<'static>,
    enqueued_at: Instant,
}

/// Codex-style two-region streaming controller: smooth line-by-line scrollback commits
/// plus a live partial-line preview tail with zero duplication.
#[derive(Default)]
pub struct StreamController {
    raw_buffer: String,
    committed_len: usize,
    in_code_fence: bool,
    fence_lang: Option<String>,
    /// True once the `• ` bullet header line has been queued for this turn.
    header_emitted: bool,
    queue: VecDeque<QueuedLine>,
    policy: AdaptiveChunkingPolicy,
}

impl StreamController {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clear(&mut self) {
        self.raw_buffer.clear();
        self.committed_len = 0;
        self.in_code_fence = false;
        self.fence_lang = None;
        self.header_emitted = false;
        self.queue.clear();
        self.policy.reset();
    }

    pub fn is_empty(&self) -> bool {
        self.raw_buffer.is_empty() && self.queue.is_empty()
    }

    pub fn has_queued(&self) -> bool {
        !self.queue.is_empty()
    }

    /// Push a streaming content delta and enqueue every newly completed `\n` line smoothly.
    pub fn push_delta(&mut self, delta: &str, width: usize) {
        self.raw_buffer.push_str(delta);
        if !self.header_emitted && self.raw_buffer.trim().is_empty() {
            return;
        }
        let content_width = width.saturating_sub(2).max(20);
        let now = Instant::now();

        while let Some(rel_nl) = self.raw_buffer[self.committed_len..].find('\n') {
            let line_end = self.committed_len + rel_nl;
            let raw_line = self.raw_buffer[self.committed_len..line_end]
                .trim_end_matches('\r')
                .to_string();
            self.committed_len = line_end + 1;

            let rendered = self.render_committed_line(&raw_line, content_width);
            for line in rendered {
                let prefixed = self.apply_codex_prefix(line);
                self.queue.push_back(QueuedLine { line: prefixed, enqueued_at: now });
            }
        }
    }

    /// Drain queued lines according to Codex's `AdaptiveChunkingPolicy` on a commit tick.
    pub fn on_commit_tick(&mut self, now: Instant) -> Vec<Line<'static>> {
        let snapshot = QueueSnapshot {
            queued_lines: self.queue.len(),
            oldest_age: self.queue.front().map(|q| now.saturating_duration_since(q.enqueued_at)),
        };
        let plan = self.policy.decide(snapshot, now);
        let take = match plan {
            DrainPlan::Single => 1,
            DrainPlan::Batch(n) => n,
        };
        let count = take.min(self.queue.len());
        self.queue.drain(..count).map(|q| q.line).collect()
    }

    /// Render the live partial line currently still being typed (not yet `\n`-terminated).
    /// Returns at most 2–3 wrapped visual lines so the active viewport stays rock-steady!
    pub fn live_tail_lines(&self, width: usize) -> Vec<Line<'static>> {
        let tail = &self.raw_buffer[self.committed_len..];
        if tail.is_empty() {
            return Vec::new();
        }
        let trimmed = tail.trim_start();
        if !self.header_emitted && trimmed.is_empty() {
            return Vec::new();
        }
        // Hold back incomplete fence markers (` ``` ` / `~~~`) until `\n` commits them cleanly.
        if trimmed.starts_with('`') || trimmed.starts_with('~') {
            let marker_ch = trimmed.chars().next().unwrap_or('`');
            if trimmed.chars().take_while(|&c| c == marker_ch).count() >= 2 {
                return Vec::new();
            }
        }
        let content_width = width.saturating_sub(2).max(20);
        let raw_lines = if self.in_code_fence {
            wrap_spans(
                vec![Span::styled(
                    format!("  {tail}"),
                    Style::default().fg(Color::Yellow),
                )],
                content_width,
            )
        } else {
            let balanced = close_incomplete_inline_markdown(tail);
            if balanced.trim().is_empty() {
                return Vec::new();
            }
            render_markdown(&balanced, content_width)
        };

        let mut out = Vec::with_capacity(raw_lines.len());
        for (i, line) in raw_lines.into_iter().enumerate() {
            let mut spans = Vec::with_capacity(line.spans.len() + 1);
            if !self.header_emitted && i == 0 {
                spans.push(Span::styled("• ", Style::default().fg(accent_cyan()).add_modifier(Modifier::BOLD)));
            } else {
                spans.push(Span::raw("  "));
            }
            spans.extend(line.spans);
            out.push(Line::from(spans));
        }
        out
    }

    /// Drain ALL remaining queued lines AND the final unterminated tail at end-of-turn / cancel.
    pub fn finalize(&mut self, width: usize) -> Vec<Line<'static>> {
        let mut out: Vec<Line<'static>> = self.queue.drain(..).map(|q| q.line).collect();
        let content_width = width.saturating_sub(2).max(20);
        let tail = self.raw_buffer[self.committed_len..].trim_end_matches('\r').to_string();
        if !tail.trim().is_empty() {
            let rendered = self.render_committed_line(&tail, content_width);
            for line in rendered {
                out.push(self.apply_codex_prefix(line));
            }
        }
        self.clear();
        out
    }

    fn apply_codex_prefix(&mut self, line: Line<'static>) -> Line<'static> {
        if !self.header_emitted {
            // Skip leading blank lines before emitting the bullet.
            if line.spans.is_empty() || line.spans.iter().all(|s| s.content.trim().is_empty()) {
                return Line::default();
            }
            self.header_emitted = true;
            let mut spans = Vec::with_capacity(line.spans.len() + 1);
            spans.push(Span::styled("• ", Style::default().fg(accent_cyan()).add_modifier(Modifier::BOLD)));
            spans.extend(line.spans);
            Line::from(spans).style(line.style)
        } else if line.spans.is_empty() {
            Line::default()
        } else {
            let mut spans = Vec::with_capacity(line.spans.len() + 1);
            spans.push(Span::raw("  "));
            spans.extend(line.spans);
            Line::from(spans).style(line.style)
        }
    }

    fn render_committed_line(&mut self, raw_line: &str, width: usize) -> Vec<Line<'static>> {
        let trimmed = raw_line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            let marker = if trimmed.starts_with("```") { "```" } else { "~~~" };
            let rest = trimmed.strip_prefix(marker).unwrap_or("").trim();
            if !self.in_code_fence {
                self.in_code_fence = true;
                self.fence_lang = (!rest.is_empty()).then(|| rest.to_string());
                let label = self.fence_lang.as_deref().unwrap_or("code");
                return vec![Line::from(Span::styled(
                    label.to_string(),
                    Style::default().fg(muted_gray()).add_modifier(Modifier::DIM | Modifier::ITALIC),
                ))];
            } else {
                self.in_code_fence = false;
                self.fence_lang = None;
                return vec![Line::default()];
            }
        }

        if self.in_code_fence {
            return wrap_spans(
                vec![Span::styled(
                    format!("  {raw_line}"),
                    Style::default().fg(Color::Yellow),
                )],
                width,
            );
        }

        if raw_line.trim().is_empty() {
            return vec![Line::default()];
        }

        render_markdown(raw_line, width)
    }
}

/// Temporarily balance unclosed inline `**` or `` ` `` spans in a live partial line
/// so streaming tokens render styled immediately instead of flashing raw `**` syntax.
fn close_incomplete_inline_markdown(s: &str) -> String {
    let mut out = s.trim_end_matches('*').to_string();
    // If the line was ONLY asterisks (e.g. first tokens "**"), wait for actual text.
    if out.trim().is_empty() {
        return String::new();
    }
    // Count unescaped inline backticks first; if inside code span, close with '`'.
    let ticks = out.bytes().filter(|&b| b == b'`').count();
    if ticks % 2 == 1 {
        out.push('`');
        return out;
    }
    // Count `**` bold delimiters outside inline code.
    let mut bold_count = 0usize;
    let mut in_code = false;
    let bytes = out.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            in_code = !in_code;
            i += 1;
        } else if !in_code && i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'*' {
            bold_count += 1;
            i += 2;
        } else {
            i += 1;
        }
    }
    if bold_count % 2 == 1 {
        let trimmed = out.trim_end();
        if trimmed.len() == out.len() {
            out.push_str("**");
        } else {
            let ws = out[trimmed.len()..].to_string();
            out.truncate(trimmed.len());
            out.push_str("**");
            out.push_str(&ws);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive_chunking_glides_smoothly_and_catches_up_on_burst() {
        let mut policy = AdaptiveChunkingPolicy::default();
        let t0 = Instant::now();
        assert_eq!(
            policy.decide(QueueSnapshot { queued_lines: 3, oldest_age: Some(Duration::from_millis(20)) }, t0),
            DrainPlan::Single
        );
        // Burst >= 8 lines switches immediately to CatchUp batch drain.
        assert_eq!(
            policy.decide(QueueSnapshot { queued_lines: 10, oldest_age: Some(Duration::from_millis(50)) }, t0 + Duration::from_millis(33)),
            DrainPlan::Batch(10)
        );
    }

    #[test]
    fn stream_controller_commits_every_newline_including_code_fences_with_codex_bullet() {
        let mut sc = StreamController::new();
        sc.push_delta("**Rust Ownership — ", 80);
        assert!(!sc.has_queued());
        let tail = sc.live_tail_lines(80);
        assert_eq!(tail.len(), 1);
        let tail_text: String = tail[0].spans.iter().map(|s| s.content.as_ref()).collect();
        assert!(!tail_text.contains("**"), "live preview must not flash raw ** markers: {tail_text}");
        assert!(tail_text.contains("Rust Ownership"), "live preview must preserve text: {tail_text}");

        sc.push_delta("3 Rules**\n```rust\nlet x = 1;\n```\n", 80);
        assert!(sc.has_queued());
        let first = sc.on_commit_tick(Instant::now());
        assert_eq!(first.len(), 1);
        let text: String = first[0].spans.iter().map(|s| s.content.as_ref()).collect();
        assert!(text.starts_with("• Rust Ownership"), "first line must carry Codex bullet: {text}");

        let rest = sc.finalize(80);
        assert!(rest.iter().any(|l| l.spans.iter().map(|s| s.content.as_ref()).collect::<String>().contains("let x = 1;")));
    }
}
