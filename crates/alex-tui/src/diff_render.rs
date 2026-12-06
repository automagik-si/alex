//! Colored unified diff renderer for `edit` and `write` tool cells.

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use similar::{ChangeTag, TextDiff};

use crate::color::{accent_cyan, muted_gray};

/// Summary counts for a file diff.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiffStats {
    pub added: usize,
    pub removed: usize,
}

/// Compute a concise unified diff string (capped at `max_lines`) plus +/- stats.
pub fn compute_unified_diff(path: &str, before: &str, after: &str, max_lines: usize) -> (String, DiffStats) {
    let diff = TextDiff::from_lines(before, after);
    let mut stats = DiffStats::default();
    for change in diff.iter_all_changes() {
        match change.tag() {
            ChangeTag::Insert => stats.added += 1,
            ChangeTag::Delete => stats.removed += 1,
            ChangeTag::Equal => {}
        }
    }
    let mut out = Vec::new();
    out.push(format!("--- a/{path}"));
    out.push(format!("+++ b/{path}"));

    let mut emitted = 0usize;
    let mut truncated = false;
    for group in diff.grouped_ops(2) {
        if emitted >= max_lines {
            truncated = true;
            break;
        }
        if let (Some(first), Some(last)) = (group.first(), group.last()) {
            let old_start = first.old_range().start + 1;
            let old_len = last.old_range().end.saturating_sub(first.old_range().start);
            let new_start = first.new_range().start + 1;
            let new_len = last.new_range().end.saturating_sub(first.new_range().start);
            out.push(format!("@@ -{old_start},{old_len} +{new_start},{new_len} @@"));
            emitted += 1;
        }
        for op in group {
            for change in diff.iter_changes(&op) {
                if emitted >= max_lines {
                    truncated = true;
                    break;
                }
                let sign = match change.tag() {
                    ChangeTag::Delete => '-',
                    ChangeTag::Insert => '+',
                    ChangeTag::Equal => ' ',
                };
                let text = change.to_string_lossy();
                let line = text.trim_end_matches('\n').trim_end_matches('\r');
                out.push(format!("{sign}{line}"));
                emitted += 1;
            }
        }
    }
    if truncated {
        out.push(format!("... (diff truncated; +{} -{} total)", stats.added, stats.removed));
    }
    (out.join("\n"), stats)
}

/// Convert a unified diff string into color-styled Ratatui lines.
pub fn render_diff_lines(diff_text: &str, indent: &str) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    for raw in diff_text.lines() {
        let style = if raw.starts_with("+++") || raw.starts_with("---") {
            Style::default().fg(muted_gray()).add_modifier(Modifier::BOLD)
        } else if raw.starts_with("@@") {
            Style::default().fg(accent_cyan())
        } else if raw.starts_with('+') {
            Style::default().fg(Color::Green)
        } else if raw.starts_with('-') {
            Style::default().fg(Color::Red)
        } else {
            Style::default().fg(muted_gray())
        };
        lines.push(Line::from(vec![
            Span::raw(indent.to_string()),
            Span::styled(raw.to_string(), style),
        ]));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unified_diff_counts_and_styles_changes() {
        let before = "fn main() {\n    let x = 1;\n}\n";
        let after = "fn main() {\n    let x = 42;\n    println!(\"{x}\");\n}\n";
        let (diff, stats) = compute_unified_diff("src/main.rs", before, after, 30);
        assert_eq!(stats.added, 2);
        assert_eq!(stats.removed, 1);
        assert!(diff.contains("-    let x = 1;"));
        assert!(diff.contains("+    let x = 42;"));
        let lines = render_diff_lines(&diff, "  ");
        assert!(lines.iter().any(|l| l.spans[1].style.fg == Some(Color::Green)));
        assert!(lines.iter().any(|l| l.spans[1].style.fg == Some(Color::Red)));
    }
}
