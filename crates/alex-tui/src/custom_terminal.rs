//! Inline custom terminal engine vendored and adapted from
//! `openai/codex` (`codex-rs/tui/src/custom_terminal.rs` @ `57a86aa4a619b4df16421777106c529f88d16776`,
//! Apache-2.0; derived from `ratatui::Terminal`, MIT License, Copyright (c) 2016-2022 Florian Dehau,
//! Copyright (c) 2023-2025 The Ratatui Developers).
//!
//! Why this replaces stock `ratatui::Viewport::Inline`:
//! - Reads the initial terminal cursor position ONCE at startup (before the input reader starts)
//!   and NEVER issues `ESC[6n` cursor queries again — eliminating stdin races & dropped keys.
//! - Supports atomic viewport growth/shrinkage inside DEC Mode 2026 Synchronized Updates
//!   (`BeginSynchronizedUpdate` / `EndSynchronizedUpdate`) paired with DECSTBM scrollback
//!   insertion (`insert_history.rs`) for zero-flicker Codex-grade rendering.

use std::io::{self, Write};

use crossterm::cursor::{Hide, MoveTo, Show};
use crossterm::queue;
use crossterm::style::{
    Attribute as CAttribute, Color as CColor, Colors, Print, SetAttribute, SetBackgroundColor,
    SetColors, SetForegroundColor,
};
use crossterm::terminal::{Clear, ClearType as CClearType};
use ratatui::backend::{Backend, ClearType};
use ratatui::buffer::{Buffer, Cell, CellDiffOption};
use ratatui::layout::{Position, Rect, Size};
use ratatui::style::{Color, Modifier};
use ratatui::widgets::Widget;
use unicode_width::UnicodeWidthStr;

/// Active frame handed to render callbacks (mirrors `codex_tui::custom_terminal::Frame`).
pub struct Frame<'a> {
    pub(crate) cursor_position: Option<Position>,
    pub(crate) viewport_area: Rect,
    pub(crate) buffer: &'a mut Buffer,
}

impl Frame<'_> {
    pub const fn area(&self) -> Rect {
        self.viewport_area
    }

    pub fn render_widget<W: Widget>(&mut self, widget: W, area: Rect) {
        widget.render(area, self.buffer);
    }

    pub fn set_cursor_position<P: Into<Position>>(&mut self, position: P) {
        self.cursor_position = Some(position.into());
    }
}

/// Double-buffered inline terminal tracking viewport geometry without runtime `ESC[6n]` queries.
pub struct CustomTerminal<B>
where
    B: Backend<Error = io::Error> + Write,
{
    backend: B,
    buffers: [Buffer; 2],
    current: usize,
    hidden_cursor: bool,
    pub viewport_area: Rect,
    pub last_known_screen_size: Size,
    pub last_known_cursor_pos: Position,
}

impl<B> Drop for CustomTerminal<B>
where
    B: Backend<Error = io::Error> + Write,
{
    fn drop(&mut self) {
        if self.hidden_cursor {
            let _ = self.show_cursor();
        }
    }
}

impl<B> CustomTerminal<B>
where
    B: Backend<Error = io::Error> + Write,
{
    /// Create a terminal, querying initial screen size and cursor position ONCE before input starts.
    pub fn new(mut backend: B) -> io::Result<Self> {
        let screen_size = backend.size()?;
        let cursor_pos = backend
            .get_cursor_position()
            .unwrap_or(Position { x: 0, y: 0 });
        Ok(Self::with_screen_size_and_cursor_position(
            backend,
            screen_size,
            cursor_pos,
        ))
    }

    pub fn with_screen_size_and_cursor_position(
        backend: B,
        screen_size: Size,
        cursor_pos: Position,
    ) -> Self {
        Self {
            backend,
            buffers: [Buffer::empty(Rect::ZERO), Buffer::empty(Rect::ZERO)],
            current: 0,
            hidden_cursor: false,
            viewport_area: Rect::new(0, cursor_pos.y, 0, 0),
            last_known_screen_size: screen_size,
            last_known_cursor_pos: cursor_pos,
        }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    fn current_buffer_mut(&mut self) -> &mut Buffer {
        &mut self.buffers[self.current]
    }

    fn previous_buffer(&self) -> &Buffer {
        &self.buffers[1 - self.current]
    }

    fn previous_buffer_mut(&mut self) -> &mut Buffer {
        &mut self.buffers[1 - self.current]
    }

    pub fn set_viewport_area(&mut self, area: Rect) {
        self.current_buffer_mut().resize(area);
        self.previous_buffer_mut().resize(area);
        self.viewport_area = area;
    }

    /// Force the next draw pass to repaint every cell in the viewport after raw ANSI operations.
    pub fn invalidate_viewport(&mut self) {
        let prev = self.previous_buffer_mut();
        prev.reset();
        for cell in &mut prev.content {
            cell.set_diff_option(CellDiffOption::AlwaysUpdate);
        }
    }

    /// Clear from `position` through the end of the visible screen and invalidate the back buffer.
    pub fn clear_after_position(&mut self, position: Position) -> io::Result<()> {
        self.backend.set_cursor_position(position)?;
        self.backend.clear_region(ClearType::AfterCursor)?;
        self.last_known_cursor_pos = position;
        self.invalidate_viewport();
        Ok(())
    }

    /// Clear the current viewport area.
    pub fn clear_viewport(&mut self) -> io::Result<()> {
        if self.viewport_area.is_empty() {
            return Ok(());
        }
        self.clear_after_position(self.viewport_area.as_position())
    }

    pub fn hide_cursor(&mut self) -> io::Result<()> {
        queue!(self.backend, Hide)?;
        self.hidden_cursor = true;
        Ok(())
    }

    pub fn show_cursor(&mut self) -> io::Result<()> {
        queue!(self.backend, Show)?;
        self.hidden_cursor = false;
        Ok(())
    }

    pub fn set_cursor_position(&mut self, pos: Position) -> io::Result<()> {
        queue!(self.backend, MoveTo(pos.x, pos.y))?;
        self.last_known_cursor_pos = pos;
        Ok(())
    }

    /// Diff-draw one frame into `viewport_area` without querying screen size or cursor position.
    pub fn draw_with_size<F>(&mut self, screen_size: Size, render_callback: F) -> io::Result<()>
    where
        F: FnOnce(&mut Frame<'_>),
    {
        self.last_known_screen_size = screen_size;
        let area = self.viewport_area;
        let cursor_position = {
            let mut frame = Frame {
                cursor_position: None,
                viewport_area: area,
                buffer: self.current_buffer_mut(),
            };
            render_callback(&mut frame);
            frame.cursor_position
        };

        let updates = diff_buffers(self.previous_buffer(), &self.buffers[self.current]);
        if !updates.is_empty() && !self.hidden_cursor {
            self.hide_cursor()?;
        }
        if let Some(DrawCommand::Put { x, y, .. }) = updates.iter().rfind(|u| matches!(u, DrawCommand::Put { .. })) {
            self.last_known_cursor_pos = Position { x: *x, y: *y };
        }
        draw_commands(&mut self.backend, updates.into_iter())?;

        match cursor_position {
            None if !self.hidden_cursor => self.hide_cursor()?,
            None => {}
            Some(pos) => {
                self.set_cursor_position(pos)?;
                self.show_cursor()?;
            }
        }

        self.previous_buffer_mut().reset();
        self.current = 1 - self.current;
        Backend::flush(&mut self.backend)?;
        Ok(())
    }
}

#[derive(Debug)]
enum DrawCommand {
    Put { x: u16, y: u16, cell: Cell },
    ClearToEnd { x: u16, y: u16 },
}

fn cell_display_width(cell: &Cell) -> usize {
    UnicodeWidthStr::width(cell.symbol()).max(1)
}

fn diff_buffers(a: &Buffer, b: &Buffer) -> Vec<DrawCommand> {
    if a.area != b.area || a.area.is_empty() {
        return Vec::new();
    }
    let next_buffer = &b.content;
    let width = usize::from(a.area.width);
    let height = usize::from(a.area.height);
    let mut updates = Vec::new();
    let mut last_nonblank_columns = vec![0usize; height];

    for (y, last_column) in last_nonblank_columns.iter_mut().enumerate() {
        let row_start = y * width;
        let row_end = row_start + width;
        let prev_row = &a.content[row_start..row_end];
        let row = &next_buffer[row_start..row_end];

        let mut last_nonblank = 0usize;
        let mut col = 0usize;
        while col < row.len() {
            let cell = &row[col];
            let cw = cell_display_width(cell);
            let is_plain_space = cell.symbol() == " "
                && cell.bg == Color::Reset
                && cell.modifier.is_empty()
                && !matches!(cell.diff_option, CellDiffOption::AlwaysUpdate);
            if !is_plain_space {
                last_nonblank = (col + cw).min(row.len());
            }
            col += cw;
        }

        if last_nonblank < row.len() {
            let tail_changed = prev_row[last_nonblank..]
                .iter()
                .zip(&row[last_nonblank..])
                .any(|(p, c)| p != c || matches!(p.diff_option, CellDiffOption::AlwaysUpdate));
            if tail_changed {
                let (x, row_y) = a.pos_of(row_start + last_nonblank);
                updates.push(DrawCommand::ClearToEnd { x, y: row_y });
            }
        }
        *last_column = last_nonblank;
    }

    for (x, y, cell) in a.diff_iter(b) {
        let row = usize::from(y.saturating_sub(a.area.y));
        let rel_x = usize::from(x.saturating_sub(a.area.x));
        if row < last_nonblank_columns.len() && rel_x < last_nonblank_columns[row] {
            updates.push(DrawCommand::Put {
                x,
                y,
                cell: cell.clone(),
            });
        }
    }
    updates
}

fn draw_commands<I>(writer: &mut impl Write, commands: I) -> io::Result<()>
where
    I: Iterator<Item = DrawCommand>,
{
    let mut fg = Color::Reset;
    let mut bg = Color::Reset;
    let mut modifier = Modifier::empty();
    let mut last_pos: Option<Position> = None;

    for cmd in commands {
        let (x, y) = match &cmd {
            DrawCommand::Put { x, y, .. } | DrawCommand::ClearToEnd { x, y } => (*x, *y),
        };
        if !matches!(last_pos, Some(p) if x == p.x.saturating_add(1) && y == p.y) {
            queue!(writer, MoveTo(x, y))?;
        }
        last_pos = Some(Position { x, y });
        match cmd {
            DrawCommand::Put { cell, .. } => {
                if cell.modifier != modifier {
                    ModifierDiff { from: modifier, to: cell.modifier }.queue(writer)?;
                    modifier = cell.modifier;
                }
                if cell.fg != fg || cell.bg != bg {
                    queue!(
                        writer,
                        SetColors(Colors::new(
                            to_crossterm_color(cell.fg),
                            to_crossterm_color(cell.bg),
                        ))
                    )?;
                    fg = cell.fg;
                    bg = cell.bg;
                }
                let cw = cell_display_width(&cell);
                queue!(writer, Print(cell.symbol()))?;
                if cw > 1 {
                    last_pos = Some(Position {
                        x: x.saturating_add((cw - 1) as u16),
                        y,
                    });
                }
            }
            DrawCommand::ClearToEnd { .. } => {
                queue!(
                    writer,
                    SetAttribute(CAttribute::Reset),
                    Clear(CClearType::UntilNewLine)
                )?;
                modifier = Modifier::empty();
                fg = Color::Reset;
                bg = Color::Reset;
                last_pos = None;
            }
        }
    }

    queue!(
        writer,
        SetForegroundColor(CColor::Reset),
        SetBackgroundColor(CColor::Reset),
        SetAttribute(CAttribute::Reset),
    )?;
    Ok(())
}

/// Convert a Ratatui `Color` to a `crossterm::style::Color`.
pub(crate) fn to_crossterm_color(c: Color) -> CColor {
    match c {
        Color::Reset => CColor::Reset,
        Color::Black => CColor::Black,
        Color::Red => CColor::DarkRed,
        Color::Green => CColor::DarkGreen,
        Color::Yellow => CColor::DarkYellow,
        Color::Blue => CColor::DarkBlue,
        Color::Magenta => CColor::DarkMagenta,
        Color::Cyan => CColor::DarkCyan,
        Color::Gray => CColor::Grey,
        Color::DarkGray => CColor::DarkGrey,
        Color::LightRed => CColor::Red,
        Color::LightGreen => CColor::Green,
        Color::LightYellow => CColor::Yellow,
        Color::LightBlue => CColor::Blue,
        Color::LightMagenta => CColor::Magenta,
        Color::LightCyan => CColor::Cyan,
        Color::White => CColor::White,
        Color::Rgb(r, g, b) => CColor::Rgb { r, g, b },
        Color::Indexed(i) => CColor::AnsiValue(i),
    }
}

/// Efficient ANSI modifier delta emitter (verbatim from `codex-rs/tui/src/custom_terminal.rs`).
pub(crate) struct ModifierDiff {
    pub from: Modifier,
    pub to: Modifier,
}

impl ModifierDiff {
    pub(crate) fn queue<W: Write>(self, w: &mut W) -> io::Result<()> {
        let removed = self.from - self.to;
        if removed.contains(Modifier::REVERSED) {
            queue!(w, SetAttribute(CAttribute::NoReverse))?;
        }
        let intensity = Modifier::BOLD | Modifier::DIM;
        let mut added = self.to - self.from;
        if removed.intersects(intensity) {
            queue!(w, SetAttribute(CAttribute::NormalIntensity))?;
            added |= self.to & intensity;
        }
        if removed.contains(Modifier::ITALIC) {
            queue!(w, SetAttribute(CAttribute::NoItalic))?;
        }
        if removed.contains(Modifier::UNDERLINED) {
            queue!(w, SetAttribute(CAttribute::NoUnderline))?;
        }
        if removed.contains(Modifier::CROSSED_OUT) {
            queue!(w, SetAttribute(CAttribute::NotCrossedOut))?;
        }
        if removed.contains(Modifier::SLOW_BLINK) || removed.contains(Modifier::RAPID_BLINK) {
            queue!(w, SetAttribute(CAttribute::NoBlink))?;
        }

        if added.contains(Modifier::REVERSED) {
            queue!(w, SetAttribute(CAttribute::Reverse))?;
        }
        if added.contains(Modifier::BOLD) {
            queue!(w, SetAttribute(CAttribute::Bold))?;
        }
        if added.contains(Modifier::ITALIC) {
            queue!(w, SetAttribute(CAttribute::Italic))?;
        }
        if added.contains(Modifier::UNDERLINED) {
            queue!(w, SetAttribute(CAttribute::Underlined))?;
        }
        if added.contains(Modifier::DIM) {
            queue!(w, SetAttribute(CAttribute::Dim))?;
        }
        if added.contains(Modifier::CROSSED_OUT) {
            queue!(w, SetAttribute(CAttribute::CrossedOut))?;
        }
        if added.contains(Modifier::SLOW_BLINK) {
            queue!(w, SetAttribute(CAttribute::SlowBlink))?;
        }
        if added.contains(Modifier::RAPID_BLINK) {
            queue!(w, SetAttribute(CAttribute::RapidBlink))?;
        }
        Ok(())
    }
}
