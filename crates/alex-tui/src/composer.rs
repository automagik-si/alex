//! Codex-grade multi-line composer with cursor/word editing, bracketed paste,
//! prompt history, and active `@file` / `/slash` popup trigger extraction.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use unicode_segmentation::UnicodeSegmentation;

/// Active inline autocomplete popup context detected at the composer cursor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComposerPopupTrigger {
    /// Cursor is inside a leading `/command` token on line 1 (single-token slash prefix).
    Slash { query: String, start_byte: usize, end_byte: usize },
    /// Cursor is inside an `@path` mention token anywhere in the prompt.
    FileMention { query: String, start_byte: usize, end_byte: usize },
}

/// Multi-line UTF-8 text composer with grapheme-safe cursor editing and history.
#[derive(Debug, Default, Clone)]
pub struct Composer {
    text: String,
    /// Byte offset of cursor into `text` (always on a UTF-8 grapheme boundary).
    cursor: usize,
    history: Vec<String>,
    history_idx: Option<usize>,
    draft_before_history: String,
}

impl Composer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    pub fn cursor_byte(&self) -> usize {
        self.cursor
    }

    pub fn set_text(&mut self, value: String) {
        self.cursor = value.len();
        self.text = value;
        self.history_idx = None;
    }

    pub fn clear(&mut self) {
        self.text.clear();
        self.cursor = 0;
        self.history_idx = None;
    }

    /// Take the current prompt text, push non-empty submissions into history, and clear the buffer.
    pub fn take_submission(&mut self) -> String {
        let out = std::mem::take(&mut self.text);
        self.cursor = 0;
        self.history_idx = None;
        self.draft_before_history.clear();
        let trimmed = out.trim();
        if !trimmed.is_empty() && self.history.last().map(String::as_str) != Some(trimmed) {
            self.history.push(out.clone());
            if self.history.len() > 200 {
                self.history.remove(0);
            }
        }
        out
    }

    /// Insert text (supports bracketed paste with normalized CRLF -> LF).
    pub fn insert_str(&mut self, s: &str) {
        let norm = s.replace("\r\n", "\n").replace('\r', "\n");
        self.text.insert_str(self.cursor, &norm);
        self.cursor += norm.len();
        self.history_idx = None;
    }

    pub fn insert_char(&mut self, ch: char) {
        self.text.insert(self.cursor, ch);
        self.cursor += ch.len_utf8();
        self.history_idx = None;
    }

    pub fn insert_newline(&mut self) {
        self.insert_char('\n');
    }

    /// Replace a byte range (used when accepting an `@file` or `/slash` completion).
    pub fn replace_range(&mut self, start: usize, end: usize, replacement: &str) {
        let s = start.min(self.text.len());
        let e = end.min(self.text.len()).max(s);
        self.text.replace_range(s..e, replacement);
        self.cursor = s + replacement.len();
        self.history_idx = None;
    }

    /// Extract active `/slash` or `@file` autocomplete context around the cursor.
    pub fn active_popup_trigger(&self) -> Option<ComposerPopupTrigger> {
        let before = &self.text[..self.cursor];
        // Slash command only activates when the entire input starts with `/` and has no whitespace yet.
        if before.starts_with('/') && !before.contains(char::is_whitespace) && !self.text[self.cursor..].contains('\n') {
            return Some(ComposerPopupTrigger::Slash {
                query: before[1..].to_string(),
                start_byte: 0,
                end_byte: self.cursor,
            });
        }
        // `@file` mention activates when preceded by start-of-string or whitespace.
        let token_start = before
            .rfind(|c: char| c.is_whitespace())
            .map(|idx| idx + before[idx..].chars().next().map_or(1, char::len_utf8))
            .unwrap_or(0);
        let token = &before[token_start..];
        if let Some(query) = token.strip_prefix('@') {
            return Some(ComposerPopupTrigger::FileMention {
                query: query.to_string(),
                start_byte: token_start,
                end_byte: self.cursor,
            });
        }
        None
    }

    /// Return `(row, col_chars)` of the cursor across logical `\n`-delimited lines.
    pub fn cursor_row_col(&self) -> (usize, usize) {
        let before = &self.text[..self.cursor];
        let row = before.matches('\n').count();
        let line_start = before.rfind('\n').map(|i| i + 1).unwrap_or(0);
        let col = before[line_start..].graphemes(true).count();
        (row, col)
    }

    pub fn line_count(&self) -> usize {
        self.text.matches('\n').count() + 1
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        let shift = key.modifiers.contains(KeyModifiers::SHIFT);

        match key.code {
            KeyCode::Enter if shift || alt => {
                self.insert_newline();
                true
            }
            KeyCode::Char('j') if ctrl => {
                self.insert_newline();
                true
            }
            KeyCode::Backspace if alt => {
                self.delete_prev_word();
                true
            }
            KeyCode::Backspace => {
                self.delete_prev_grapheme();
                true
            }
            KeyCode::Delete => {
                self.delete_next_grapheme();
                true
            }
            KeyCode::Left if alt || ctrl => {
                self.move_word_left();
                true
            }
            KeyCode::Right if alt || ctrl => {
                self.move_word_right();
                true
            }
            KeyCode::Left => {
                self.move_left();
                true
            }
            KeyCode::Right => {
                self.move_right();
                true
            }
            KeyCode::Up => {
                if self.cursor_row_col().0 == 0 {
                    self.history_prev();
                } else {
                    self.move_up();
                }
                true
            }
            KeyCode::Down => {
                if self.cursor_row_col().0 + 1 >= self.line_count() {
                    self.history_next();
                } else {
                    self.move_down();
                }
                true
            }
            KeyCode::Home => {
                self.move_line_start();
                true
            }
            KeyCode::End => {
                self.move_line_end();
                true
            }
            KeyCode::Char('a') if ctrl => {
                self.move_line_start();
                true
            }
            KeyCode::Char('e') if ctrl => {
                self.move_line_end();
                true
            }
            KeyCode::Char('w') if ctrl => {
                self.delete_prev_word();
                true
            }
            KeyCode::Char('u') if ctrl => {
                let start = self.line_start_byte();
                self.text.drain(start..self.cursor);
                self.cursor = start;
                self.history_idx = None;
                true
            }
            KeyCode::Char('k') if ctrl => {
                let end = self.line_end_byte();
                self.text.drain(self.cursor..end);
                self.history_idx = None;
                true
            }
            KeyCode::Char(c) if !ctrl && !alt => {
                self.insert_char(c);
                true
            }
            _ => false,
        }
    }

    fn line_start_byte(&self) -> usize {
        self.text[..self.cursor].rfind('\n').map(|i| i + 1).unwrap_or(0)
    }

    fn line_end_byte(&self) -> usize {
        self.text[self.cursor..]
            .find('\n')
            .map(|rel| self.cursor + rel)
            .unwrap_or(self.text.len())
    }

    fn move_line_start(&mut self) {
        self.cursor = self.line_start_byte();
    }

    fn move_line_end(&mut self) {
        self.cursor = self.line_end_byte();
    }

    fn move_left(&mut self) {
        if self.cursor == 0 {
            return;
        }
        if let Some((idx, _)) = self.text[..self.cursor].grapheme_indices(true).next_back() {
            self.cursor = idx;
        }
    }

    fn move_right(&mut self) {
        if self.cursor >= self.text.len() {
            return;
        }
        if let Some(g) = self.text[self.cursor..].graphemes(true).next() {
            self.cursor += g.len();
        }
    }

    fn move_word_left(&mut self) {
        let mut idx = self.cursor;
        let bytes = self.text.as_bytes();
        while idx > 0 && bytes[idx - 1].is_ascii_whitespace() {
            idx -= 1;
        }
        while idx > 0 && !bytes[idx - 1].is_ascii_whitespace() {
            idx -= 1;
        }
        while idx > 0 && !self.text.is_char_boundary(idx) {
            idx -= 1;
        }
        self.cursor = idx;
    }

    fn move_word_right(&mut self) {
        let mut idx = self.cursor;
        let bytes = self.text.as_bytes();
        let len = bytes.len();
        while idx < len && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        while idx < len && !bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        while idx < len && !self.text.is_char_boundary(idx) {
            idx += 1;
        }
        self.cursor = idx;
    }

    fn move_up(&mut self) {
        let (row, col) = self.cursor_row_col();
        if row == 0 {
            return;
        }
        self.set_cursor_row_col(row - 1, col);
    }

    fn move_down(&mut self) {
        let (row, col) = self.cursor_row_col();
        if row + 1 >= self.line_count() {
            return;
        }
        self.set_cursor_row_col(row + 1, col);
    }

    fn set_cursor_row_col(&mut self, target_row: usize, target_col: usize) {
        let mut cur_row = 0usize;
        let mut line_start = 0usize;
        for (i, ch) in self.text.char_indices() {
            if cur_row == target_row {
                break;
            }
            if ch == '\n' {
                cur_row += 1;
                line_start = i + 1;
            }
        }
        let line_end = self.text[line_start..]
            .find('\n')
            .map(|r| line_start + r)
            .unwrap_or(self.text.len());
        let line = &self.text[line_start..line_end];
        let mut byte_off = line_start;
        for (idx, g) in line.grapheme_indices(true).take(target_col) {
            byte_off = line_start + idx + g.len();
        }
        self.cursor = byte_off.min(line_end);
    }

    fn delete_prev_grapheme(&mut self) {
        if self.cursor == 0 {
            return;
        }
        if let Some((idx, _)) = self.text[..self.cursor].grapheme_indices(true).next_back() {
            self.text.drain(idx..self.cursor);
            self.cursor = idx;
            self.history_idx = None;
        }
    }

    fn delete_next_grapheme(&mut self) {
        if self.cursor >= self.text.len() {
            return;
        }
        if let Some(g) = self.text[self.cursor..].graphemes(true).next() {
            let end = self.cursor + g.len();
            self.text.drain(self.cursor..end);
            self.history_idx = None;
        }
    }

    fn delete_prev_word(&mut self) {
        let old = self.cursor;
        self.move_word_left();
        if self.cursor < old {
            self.text.drain(self.cursor..old);
            self.history_idx = None;
        }
    }

    fn history_prev(&mut self) {
        if self.history.is_empty() {
            return;
        }
        let next_idx = match self.history_idx {
            None => {
                self.draft_before_history = self.text.clone();
                self.history.len() - 1
            }
            Some(0) => 0,
            Some(i) => i - 1,
        };
        self.history_idx = Some(next_idx);
        self.text = self.history[next_idx].clone();
        self.cursor = self.text.len();
    }

    fn history_next(&mut self) {
        let Some(idx) = self.history_idx else {
            return;
        };
        if idx + 1 >= self.history.len() {
            self.history_idx = None;
            self.text = std::mem::take(&mut self.draft_before_history);
            self.cursor = self.text.len();
        } else {
            let next_idx = idx + 1;
            self.history_idx = Some(next_idx);
            self.text = self.history[next_idx].clone();
            self.cursor = self.text.len();
        }
    }
}

/// Extract deduplicated `@relative/path` mentions from a submitted prompt.
pub fn extract_file_mentions(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in text.split_whitespace() {
        if let Some(rest) = raw.strip_prefix('@') {
            let clean = rest.trim_matches(|c: char| matches!(c, ',' | '.' | ';' | ':' | ')' | ']' | '"' | '\''));
            if !clean.is_empty() && !out.iter().any(|x| x == clean) {
                out.push(clean.to_string());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn composer_supports_multiline_bracketed_paste_history_and_popups() {
        let mut c = Composer::new();
        c.insert_str("inspect @src/ma");
        assert_eq!(
            c.active_popup_trigger(),
            Some(ComposerPopupTrigger::FileMention {
                query: "src/ma".into(),
                start_byte: 8,
                end_byte: 15,
            })
        );
        c.replace_range(8, 15, "@src/main.rs ");
        assert_eq!(c.text(), "inspect @src/main.rs ");
        assert_eq!(extract_file_mentions(c.text()), vec!["src/main.rs"]);

        let first = c.take_submission();
        assert_eq!(first, "inspect @src/main.rs ");
        assert!(c.is_empty());

        c.insert_str("/mod");
        assert_eq!(
            c.active_popup_trigger(),
            Some(ComposerPopupTrigger::Slash {
                query: "mod".into(),
                start_byte: 0,
                end_byte: 4,
            })
        );
        c.clear();

        // History recall via Up arrow
        c.handle_key(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE));
        assert_eq!(c.text(), "inspect @src/main.rs ");

        // Bracketed paste preserves newlines cleanly
        c.clear();
        c.insert_str("line1\r\nline2\nline3");
        assert_eq!(c.line_count(), 3);
        assert_eq!(c.cursor_row_col(), (2, 5));
    }
}
