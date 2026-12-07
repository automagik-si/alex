//! Streaming Markdown -> Ratatui `Line` renderer and newline-gated incremental
//! stream collector adapted from `openai/codex` (`codex-rs/tui/src/markdown_stream.rs`
//! @ `57a86aa4a619b4df16421777106c529f88d16776`, Apache-2.0).
//!
//! Uses lightweight `pulldown-cmark` directly (zero `syntect`/`two-face` binary bloat)
//! so the release `alex` binary stays lean while rendering headings, lists, code fences,
//! inline code, links, blockquotes, and emphasis cleanly.

use pulldown_cmark::{CodeBlockKind, Event, HeadingLevel, Options, Parser, Tag, TagEnd};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use unicode_width::UnicodeWidthStr;

use crate::color::{accent_cyan, accent_violet, muted_gray};

/// Render a complete Markdown string into styled Ratatui lines wrapped to `width` columns.
pub fn render_markdown(source: &str, width: usize) -> Vec<Line<'static>> {
    let mut opts = Options::empty();
    opts.insert(Options::ENABLE_STRIKETHROUGH);
    opts.insert(Options::ENABLE_TABLES);
    opts.insert(Options::ENABLE_TASKLISTS);

    let parser = Parser::new_ext(source, opts);
    let mut r = MdRenderer::new(width.max(20));
    for ev in parser {
        r.handle(ev);
    }
    r.finish()
}

/// Codex-inspired newline-gated streaming markdown accumulator.
///
/// Buffers incoming token deltas and commits completed lines (outside open fenced
/// code blocks) so finalized lines can be pushed into native terminal scrollback
/// without flickering or re-rendering partial markdown constructs.
#[derive(Debug, Default, Clone)]
pub struct MarkdownStreamCollector {
    buffer: String,
    committed_len: usize,
    in_code_fence: bool,
}

impl MarkdownStreamCollector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_delta(&mut self, delta: &str) {
        self.buffer.push_str(delta);
    }

    pub fn full_source(&self) -> &str {
        &self.buffer
    }

    pub fn uncommitted_source(&self) -> &str {
        &self.buffer[self.committed_len..]
    }

    pub fn clear(&mut self) {
        self.buffer.clear();
        self.committed_len = 0;
        self.in_code_fence = false;
    }

    /// Commit completed top-level markdown lines up to the latest safe newline boundary.
    /// Returns the newly committed Ratatui lines (empty if still mid-line or inside an unclosed code fence).
    pub fn commit_complete_lines(&mut self, width: usize) -> Vec<Line<'static>> {
        let rest = &self.buffer[self.committed_len..];
        let Some(last_nl) = rest.rfind('\n') else {
            return Vec::new();
        };

        // Walk complete lines and track triple-backtick fence parity so we never split a code block mid-fence.
        let candidate = &rest[..=last_nl];
        let mut safe_end = 0usize;
        let mut fence_open = self.in_code_fence;
        let mut offset = 0usize;

        for raw_line in candidate.split_inclusive('\n') {
            offset += raw_line.len();
            let trimmed = raw_line.trim_start();
            if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
                fence_open = !fence_open;
            }
            // Commit on blank line or immediately after closing a fence, or on completed non-fence lines.
            if !fence_open && (raw_line.trim().is_empty() || trimmed.starts_with("```") || trimmed.starts_with("~~~")) {
                safe_end = offset;
            }
        }

        if safe_end == 0 {
            return Vec::new();
        }

        let chunk = &self.buffer[self.committed_len..self.committed_len + safe_end];
        let lines = render_markdown(chunk, width);
        self.committed_len += safe_end;
        self.in_code_fence = false;
        lines
    }

    /// Render any remaining uncommitted tail as a live preview (does not advance commit cursor).
    pub fn preview_tail(&self, width: usize) -> Vec<Line<'static>> {
        let tail = self.uncommitted_source();
        if tail.is_empty() {
            return Vec::new();
        }
        render_markdown(tail, width)
    }

    /// Flush everything remaining at end of turn and reset the collector.
    pub fn finalize(&mut self, width: usize) -> Vec<Line<'static>> {
        let tail = self.uncommitted_source();
        let lines = if tail.trim().is_empty() {
            Vec::new()
        } else {
            render_markdown(tail, width)
        };
        self.clear();
        lines
    }
}

struct MdRenderer {
    width: usize,
    lines: Vec<Line<'static>>,
    cur_spans: Vec<Span<'static>>,
    style_stack: Vec<Style>,
    in_code_block: bool,
    code_lang: Option<String>,
    blockquote_depth: usize,
    list_stack: Vec<Option<u64>>,
    pending_list_prefix: Option<String>,
    needs_blank_before_block: bool,
}

impl MdRenderer {
    fn new(width: usize) -> Self {
        Self {
            width,
            lines: Vec::new(),
            cur_spans: Vec::new(),
            style_stack: vec![Style::default()],
            in_code_block: false,
            code_lang: None,
            blockquote_depth: 0,
            list_stack: Vec::new(),
            pending_list_prefix: None,
            needs_blank_before_block: false,
        }
    }

    fn current_style(&self) -> Style {
        self.style_stack.last().copied().unwrap_or_default()
    }

    fn push_style(&mut self, patch: Style) {
        let next = self.current_style().patch(patch);
        self.style_stack.push(next);
    }

    fn pop_style(&mut self) {
        if self.style_stack.len() > 1 {
            self.style_stack.pop();
        }
    }

    fn prefix_spans(&mut self) -> Vec<Span<'static>> {
        let mut p = Vec::new();
        if self.blockquote_depth > 0 {
            let bar = "│ ".repeat(self.blockquote_depth);
            p.push(Span::styled(bar, Style::default().fg(muted_gray())));
        }
        if let Some(marker) = self.pending_list_prefix.take() {
            p.push(Span::styled(marker, Style::default().fg(accent_cyan())));
        } else if !self.list_stack.is_empty() {
            let indent = "  ".repeat(self.list_stack.len());
            p.push(Span::raw(indent));
        }
        p
    }

    fn flush_line(&mut self) {
        if self.cur_spans.is_empty() {
            return;
        }
        let spans = std::mem::take(&mut self.cur_spans);
        let wrapped = wrap_spans(spans, self.width);
        self.lines.extend(wrapped);
    }

    fn ensure_blank_line(&mut self) {
        if self.needs_blank_before_block && !self.lines.is_empty() {
            if !self.lines.last().is_some_and(|l| l.spans.is_empty()) {
                self.lines.push(Line::default());
            }
            self.needs_blank_before_block = false;
        }
    }

    fn handle(&mut self, ev: Event<'_>) {
        match ev {
            Event::Start(tag) => match tag {
                Tag::Paragraph => {
                    self.ensure_blank_line();
                    let p = self.prefix_spans();
                    self.cur_spans.extend(p);
                }
                Tag::Heading { level, .. } => {
                    self.ensure_blank_line();
                    let style = match level {
                        HeadingLevel::H1 => Style::default().fg(accent_cyan()).add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
                        HeadingLevel::H2 => Style::default().fg(accent_cyan()).add_modifier(Modifier::BOLD),
                        _ => Style::default().fg(accent_violet()).add_modifier(Modifier::BOLD),
                    };
                    self.push_style(style);
                }
                Tag::BlockQuote(_) => {
                    self.ensure_blank_line();
                    self.blockquote_depth += 1;
                    self.push_style(Style::default().fg(muted_gray()).add_modifier(Modifier::ITALIC));
                }
                Tag::CodeBlock(kind) => {
                    self.flush_line();
                    self.ensure_blank_line();
                    self.in_code_block = true;
                    let lang = match kind {
                        CodeBlockKind::Fenced(l) => {
                            let s = l.trim().to_string();
                            (!s.is_empty()).then_some(s)
                        }
                        CodeBlockKind::Indented => None,
                    };
                    self.code_lang = lang.clone();
                    if let Some(l) = lang {
                        self.lines.push(Line::from(Span::styled(
                            format!("  {l}"),
                            Style::default().fg(muted_gray()).add_modifier(Modifier::DIM | Modifier::ITALIC),
                        )));
                    }
                }
                Tag::List(first) => {
                    if self.list_stack.is_empty() {
                        self.ensure_blank_line();
                    }
                    self.list_stack.push(first);
                }
                Tag::Item => {
                    self.flush_line();
                    let depth = self.list_stack.len().saturating_sub(1);
                    let indent = "  ".repeat(depth);
                    let marker = match self.list_stack.last_mut() {
                        Some(Some(num)) => {
                            let m = format!("{indent}{num}. ");
                            *num += 1;
                            m
                        }
                        _ => format!("{indent}• "),
                    };
                    self.pending_list_prefix = Some(marker);
                }
                Tag::Emphasis => self.push_style(Style::default().add_modifier(Modifier::ITALIC)),
                Tag::Strong => self.push_style(Style::default().add_modifier(Modifier::BOLD)),
                Tag::Strikethrough => self.push_style(Style::default().add_modifier(Modifier::CROSSED_OUT)),
                Tag::Link { .. } => self.push_style(Style::default().fg(accent_cyan()).add_modifier(Modifier::UNDERLINED)),
                _ => {}
            },
            Event::End(tag) => match tag {
                TagEnd::Paragraph => {
                    self.flush_line();
                    self.needs_blank_before_block = self.list_stack.is_empty();
                }
                TagEnd::Heading(_) => {
                    self.flush_line();
                    self.pop_style();
                    self.needs_blank_before_block = true;
                }
                TagEnd::BlockQuote(_) => {
                    self.flush_line();
                    self.blockquote_depth = self.blockquote_depth.saturating_sub(1);
                    self.pop_style();
                    self.needs_blank_before_block = true;
                }
                TagEnd::CodeBlock => {
                    self.in_code_block = false;
                    self.code_lang = None;
                    self.needs_blank_before_block = true;
                }
                TagEnd::List(_) => {
                    self.flush_line();
                    self.list_stack.pop();
                    if self.list_stack.is_empty() {
                        self.needs_blank_before_block = true;
                    }
                }
                TagEnd::Item => {
                    self.flush_line();
                }
                TagEnd::Emphasis | TagEnd::Strong | TagEnd::Strikethrough | TagEnd::Link => {
                    self.pop_style();
                }
                _ => {}
            },
            Event::Text(text) => {
                if self.in_code_block {
                    let code_style = Style::default().fg(Color::Yellow);
                    for raw in text.lines() {
                        self.lines.push(Line::from(Span::styled(
                            format!("  {raw}"),
                            code_style,
                        )));
                    }
                } else {
                    if self.cur_spans.is_empty() && self.pending_list_prefix.is_some() {
                        let p = self.prefix_spans();
                        self.cur_spans.extend(p);
                    }
                    self.cur_spans.push(Span::styled(text.into_string(), self.current_style()));
                }
            }
            Event::Code(code) => {
                if self.cur_spans.is_empty() && self.pending_list_prefix.is_some() {
                    let p = self.prefix_spans();
                    self.cur_spans.extend(p);
                }
                self.cur_spans.push(Span::styled(
                    format!("`{code}`"),
                    Style::default().fg(Color::Yellow),
                ));
            }
            Event::SoftBreak => {
                self.cur_spans.push(Span::raw(" "));
            }
            Event::HardBreak => {
                self.flush_line();
                if self.blockquote_depth > 0 {
                    let p = self.prefix_spans();
                    self.cur_spans.extend(p);
                }
            }
            Event::Rule => {
                self.flush_line();
                let rule_w = self.width.min(60);
                self.lines.push(Line::from(Span::styled(
                    "─".repeat(rule_w),
                    Style::default().fg(muted_gray()),
                )));
                self.needs_blank_before_block = true;
            }
            Event::TaskListMarker(checked) => {
                let mark = if checked { "[x] " } else { "[ ] " };
                self.cur_spans.push(Span::styled(mark, Style::default().fg(accent_cyan())));
            }
            _ => {}
        }
    }

    fn finish(mut self) -> Vec<Line<'static>> {
        self.flush_line();
        self.lines
    }
}

/// Wrap a slice of styled spans into multiple lines at `max_width` terminal columns
/// without breaking URLs or mid-word when avoidable.
pub fn wrap_spans(spans: Vec<Span<'static>>, max_width: usize) -> Vec<Line<'static>> {
    let max_w = max_width.max(8);
    let total_w: usize = spans.iter().map(|s| UnicodeWidthStr::width(s.content.as_ref())).sum();
    if total_w <= max_w {
        return vec![Line::from(spans)];
    }

    let mut out: Vec<Line<'static>> = Vec::new();
    let mut cur: Vec<Span<'static>> = Vec::new();
    let mut cur_w = 0usize;

    for span in spans {
        let style = span.style;
        // Split into whitespace-preserving tokens so inline styles survive wrapping.
        let mut start = 0usize;
        let bytes = span.content.as_bytes();
        let s = span.content.as_ref();
        while start < s.len() {
            let is_ws = bytes[start].is_ascii_whitespace();
            let mut end = start + 1;
            while end < s.len() && bytes[end].is_ascii_whitespace() == is_ws {
                end += 1;
            }
            // Ensure UTF-8 char boundary safety.
            while end < s.len() && !s.is_char_boundary(end) {
                end += 1;
            }
            let tok = &s[start..end];
            let tok_w = UnicodeWidthStr::width(tok);

            if tok_w > max_w {
                // Hard-wrap oversized tokens (long paths, URLs, hashes) by char display width
                // so no returned line ever overflows `max_w` and triggers unexpected terminal auto-wrap.
                // Keep leading indentation on the first chunk instead of flushing an empty indent row!
                let cur_is_only_ws = cur.iter().all(|sp| sp.content.chars().all(char::is_whitespace));
                if cur_w > 0 && !cur_is_only_ws {
                    out.push(Line::from(std::mem::take(&mut cur)));
                    cur_w = 0;
                }
                let mut chunk = String::new();
                let mut chunk_w = 0usize;
                for ch in tok.chars() {
                    let cw = unicode_width::UnicodeWidthChar::width(ch).unwrap_or(0);
                    let avail = max_w.saturating_sub(cur_w).max(1);
                    if chunk_w > 0 && chunk_w + cw > avail {
                        cur.push(Span::styled(std::mem::take(&mut chunk), style));
                        out.push(Line::from(std::mem::take(&mut cur)));
                        cur_w = 0;
                        chunk_w = 0;
                    }
                    chunk.push(ch);
                    chunk_w += cw;
                }
                if !chunk.is_empty() {
                    cur.push(Span::styled(chunk, style));
                    cur_w += chunk_w;
                }
                start = end;
                continue;
            }

            if cur_w > 0 && cur_w + tok_w > max_w {
                out.push(Line::from(std::mem::take(&mut cur)));
                cur_w = 0;
                if is_ws {
                    start = end;
                    continue;
                }
            }
            cur.push(Span::styled(tok.to_string(), style));
            cur_w += tok_w;
            start = end;
        }
    }
    if !cur.is_empty() {
        out.push(Line::from(cur));
    }
    if out.is_empty() {
        out.push(Line::default());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_headings_lists_and_fenced_code_blocks() {
        let md = "# Title\n\nHello **world** with `inline()`.\n\n- one\n- two\n\n```rust\nlet x = 1;\n```\n";
        let lines = render_markdown(md, 80);
        let plain: Vec<String> = lines
            .iter()
            .map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect::<String>())
            .collect();
        assert!(plain.iter().any(|l| l.contains("Title")));
        assert!(plain.iter().any(|l| l.contains("`inline()`")));
        assert!(plain.iter().any(|l| l.contains("• one")));
        assert!(plain.iter().any(|l| l.contains("rust")));
        assert!(plain.iter().any(|l| l.contains("let x = 1;")));
    }

    #[test]
    fn wrap_spans_hard_wraps_oversized_paths_within_max_width() {
        let long_path = format!(
            "session=/home/user/.alex-harness/sessions/{}/alex-tui-1796608553336-1203867.jsonl",
            "deeply-nested-workspace-path".repeat(3)
        );
        let wrapped = wrap_spans(vec![Span::raw(long_path)], 60);
        assert!(wrapped.len() >= 3);
        for line in &wrapped {
            let w: usize = line
                .spans
                .iter()
                .map(|s| UnicodeWidthStr::width(s.content.as_ref()))
                .sum();
            assert!(w <= 60, "wrapped line overflowed width 60: len={w}");
        }
    }

    #[test]
    fn stream_collector_holds_open_code_fence_until_closed() {
        let mut c = MarkdownStreamCollector::new();
        c.push_delta("Intro paragraph.\n\n");
        let committed1 = c.commit_complete_lines(80);
        assert!(!committed1.is_empty());

        c.push_delta("```rust\nfn foo() {}\n");
        let mid = c.commit_complete_lines(80);
        assert!(mid.is_empty(), "must not commit an unclosed code fence");
        assert!(!c.preview_tail(80).is_empty());

        c.push_delta("```\n");
        let closed = c.commit_complete_lines(80);
        assert!(!closed.is_empty(), "must commit once fence closes");
    }
}
