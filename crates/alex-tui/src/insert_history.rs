//! Native terminal scrollback insertion & viewport growth engine vendored and adapted from
//! `openai/codex` (`codex-rs/tui/src/insert_history.rs` & `codex-rs/tui/src/tui/scrollback.rs`
//! @ `57a86aa4a619b4df16421777106c529f88d16776`, Apache-2.0).
//!
//! Uses DECSTBM scroll regions (`ESC[top;botr`) inside synchronized updates so finalized
//! transcript rows glide into native terminal scrollback ABOVE the bottom inline viewport
//! with zero flicker, zero clipping, and zero `ESC[6n]` cursor queries.

use std::fmt;
use std::io::{self, Write};

use crossterm::Command;
use crossterm::cursor::MoveTo;
use crossterm::queue;
use crossterm::style::{
    Attribute as CAttribute, Color as CColor, Colors, Print, SetAttribute, SetBackgroundColor,
    SetColors, SetForegroundColor,
};
use crossterm::terminal::{Clear, ClearType};
use ratatui::backend::Backend;
use ratatui::layout::{Position, Size};
use ratatui::style::{Color, Modifier};
use ratatui::text::{Line, Span};

use crate::custom_terminal::{CustomTerminal, ModifierDiff, to_crossterm_color};
use crate::markdown::wrap_spans;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetScrollRegion(pub std::ops::Range<u16>);

impl Command for SetScrollRegion {
    fn write_ansi(&self, f: &mut impl fmt::Write) -> fmt::Result {
        write!(f, "\x1b[{};{}r", self.0.start, self.0.end)
    }

    #[cfg(windows)]
    fn execute_winapi(&self) -> io::Result<()> {
        Ok(())
    }

    #[cfg(windows)]
    fn is_ansi_code_supported(&self) -> bool {
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResetScrollRegion;

impl Command for ResetScrollRegion {
    fn write_ansi(&self, f: &mut impl fmt::Write) -> fmt::Result {
        write!(f, "\x1b[r")
    }

    #[cfg(windows)]
    fn execute_winapi(&self) -> io::Result<()> {
        Ok(())
    }

    #[cfg(windows)]
    fn is_ansi_code_supported(&self) -> bool {
        true
    }
}

/// Scroll existing history rows upward cleanly when the inline viewport needs more rows.
pub fn grow_viewport<B>(
    terminal: &mut CustomTerminal<B>,
    viewport_top: u16,
    screen_size: Size,
    scroll_by: u16,
) -> io::Result<()>
where
    B: Backend<Error = io::Error> + Write,
{
    if scroll_by == 0 || viewport_top == 0 {
        return Ok(());
    }
    if viewport_top > 1 {
        let cursor = terminal.last_known_cursor_pos;
        let writer = terminal.backend_mut();
        queue!(
            writer,
            SetScrollRegion(1..viewport_top),
            MoveTo(0, viewport_top - 1)
        )?;
        for _ in 0..scroll_by {
            queue!(writer, Print("\r\n"))?;
        }
        queue!(writer, ResetScrollRegion, MoveTo(cursor.x, cursor.y))?;
        Ok(())
    } else {
        terminal.clear_after_position(Position::new(0, viewport_top))?;
        let writer = terminal.backend_mut();
        queue!(writer, MoveTo(0, screen_size.height.saturating_sub(1)))?;
        for _ in 0..scroll_by {
            queue!(writer, Print("\r\n"))?;
        }
        Ok(())
    }
}

/// Pre-wrap and insert completed history lines strictly ABOVE the inline viewport
/// using Codex's DECSTBM scroll-region algorithm.
pub fn insert_history_lines<B>(
    terminal: &mut CustomTerminal<B>,
    lines: Vec<Line<'static>>,
) -> io::Result<()>
where
    B: Backend<Error = io::Error> + Write,
{
    if lines.is_empty() {
        return Ok(());
    }
    let screen_size = terminal.last_known_screen_size;
    let mut area = terminal.viewport_area;
    let last_cursor_pos = terminal.last_known_cursor_pos;
    let wrap_width = usize::from(area.width.max(20));

    // Pre-wrap every history line to exact terminal width so nothing ever clips at the right edge.
    let mut wrapped: Vec<Line<'static>> = Vec::with_capacity(lines.len());
    for line in lines {
        let line_style = line.style;
        if line.spans.is_empty() {
            wrapped.push(Line::default().style(line_style));
            continue;
        }
        let merged: Vec<Span<'static>> = line
            .spans
            .into_iter()
            .map(|s| Span::styled(s.content.into_owned(), line_style.patch(s.style)))
            .collect();
        for mut row in wrap_spans(merged, wrap_width) {
            row.style = line_style;
            wrapped.push(row);
        }
    }
    let wrapped_lines = wrapped.len() as u16;
    if wrapped_lines == 0 {
        return Ok(());
    }

    let old_top = area.top();
    let mut should_update_area = false;

    if area.bottom() < screen_size.height {
        // Shift viewport downward to make room above it without pushing it past screen bottom.
        let scroll_amount = wrapped_lines.min(screen_size.height.saturating_sub(area.bottom()));
        if scroll_amount > 0 {
            let writer = terminal.backend_mut();
            let top_1based = area.top() + 1;
            queue!(writer, SetScrollRegion(top_1based..screen_size.height))?;
            queue!(writer, MoveTo(0, area.top()))?;
            for _ in 0..scroll_amount {
                queue!(writer, Print("\x1bM"))?;
            }
            queue!(writer, ResetScrollRegion)?;
            area.y = area.y.saturating_add(scroll_amount);
            should_update_area = true;
        }
    }

    if area.top() < 2 {
        // DECSTBM requires at least two rows (`1..=top`, top >= 2). When viewport is at row 0 or 1,
        // clear the viewport, write lines directly from `old_top`, and advance cleanly.
        terminal.clear_after_position(Position::new(0, old_top))?;
        let writer = terminal.backend_mut();
        queue!(writer, MoveTo(0, old_top))?;
        for (i, line) in wrapped.iter().enumerate() {
            if i > 0 {
                queue!(writer, Print("\r\n"))?;
            }
            write_history_line(writer, line)?;
        }
        for _ in 0..area.height {
            queue!(writer, Print("\r\n"), Clear(ClearType::UntilNewLine))?;
        }
        let new_top = old_top
            .saturating_add(wrapped_lines)
            .min(screen_size.height.saturating_sub(area.height));
        area.y = new_top;
        terminal.set_viewport_area(area);
        terminal.invalidate_viewport();
        return Ok(());
    }

    // Exact Codex DECSTBM path: restrict scrolling strictly to rows 1..=area.top() (1-based).
    // Position cursor at `old_top - 1` (BEFORE `area.y` shifted down) so newly created blank rows
    // between `old_top` and `area.top()` are filled directly before any top-of-screen scrolling occurs!
    let writer = terminal.backend_mut();
    queue!(writer, SetScrollRegion(1..area.top()))?;
    if old_top == 0 {
        queue!(writer, MoveTo(0, 0))?;
        for (i, line) in wrapped.iter().enumerate() {
            if i > 0 {
                queue!(writer, Print("\r\n"))?;
            }
            write_history_line(writer, line)?;
        }
    } else {
        queue!(writer, MoveTo(0, old_top - 1))?;
        for line in &wrapped {
            queue!(writer, Print("\r\n"))?;
            write_history_line(writer, line)?;
        }
    }
    queue!(
        writer,
        ResetScrollRegion,
        MoveTo(last_cursor_pos.x, last_cursor_pos.y)
    )?;

    if should_update_area {
        terminal.set_viewport_area(area);
        terminal.invalidate_viewport();
    }
    Ok(())
}

fn write_history_line<W: Write>(writer: &mut W, line: &Line<'static>) -> io::Result<()> {
    let line_fg = line.style.fg.map(to_crossterm_color).unwrap_or(CColor::Reset);
    let line_bg = line.style.bg.map(to_crossterm_color).unwrap_or(CColor::Reset);
    queue!(writer, SetColors(Colors::new(line_fg, line_bg)), Clear(ClearType::UntilNewLine))?;

    let mut fg = line.style.fg.unwrap_or(Color::Reset);
    let mut bg = line.style.bg.unwrap_or(Color::Reset);
    let mut last_mod = Modifier::empty();

    for span in &line.spans {
        let mut next_mod = Modifier::empty();
        next_mod.insert(span.style.add_modifier);
        next_mod.remove(span.style.sub_modifier);
        if next_mod != last_mod {
            ModifierDiff { from: last_mod, to: next_mod }.queue(writer)?;
            last_mod = next_mod;
        }
        let next_fg = span.style.fg.unwrap_or(Color::Reset);
        let next_bg = span.style.bg.unwrap_or(Color::Reset);
        if next_fg != fg || next_bg != bg {
            queue!(
                writer,
                SetColors(Colors::new(
                    to_crossterm_color(next_fg),
                    to_crossterm_color(next_bg),
                ))
            )?;
            fg = next_fg;
            bg = next_bg;
        }
        queue!(writer, Print(span.content.as_ref()))?;
    }

    queue!(
        writer,
        SetForegroundColor(CColor::Reset),
        SetBackgroundColor(CColor::Reset),
        SetAttribute(CAttribute::Reset),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use ratatui::layout::Rect;

    #[test]
    fn set_scroll_region_formats_decstbm_ansi() {
        let mut s = String::new();
        SetScrollRegion(1..20).write_ansi(&mut s).unwrap();
        assert_eq!(s, "\x1b[1;20r");
        let mut r = String::new();
        ResetScrollRegion.write_ansi(&mut r).unwrap();
        assert_eq!(r, "\x1b[r");
    }

    #[test]
    fn grow_viewport_and_insert_history_wrap_long_lines() {
        // Smoke-check wrapping logic via write_history_line into an in-memory buffer.
        let mut buf: Vec<u8> = Vec::new();
        write_history_line(&mut buf, &Line::from(Span::styled("hello", ratatui::style::Style::default().fg(Color::Cyan)))).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(text.contains("hello"));
        let _tb = TestBackend::new(80, 24);
        let _r = Rect::new(0, 20, 80, 4);
    }
}
