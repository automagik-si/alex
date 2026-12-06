//! Time-synchronized cosine shimmer spans adapted from
//! `openai/codex` (`codex-rs/tui/src/shimmer.rs` @ `57a86aa4a619b4df16421777106c529f88d16776`, Apache-2.0).

use std::sync::OnceLock;
use std::time::{Duration, Instant};

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Span;

use crate::color::{blend, supports_truecolor};

static PROCESS_START: OnceLock<Instant> = OnceLock::new();

fn elapsed_since_start() -> Duration {
    PROCESS_START.get_or_init(Instant::now).elapsed()
}

/// Produce Codex-style sweeping shimmer spans for active status text ("Thinking…", "Running…").
pub fn shimmer_spans(text: &str) -> Vec<Span<'static>> {
    shimmer_spans_at(text, elapsed_since_start(), supports_truecolor())
}

/// Deterministic variant of [`shimmer_spans`] for unit and snapshot tests.
pub fn shimmer_spans_at(text: &str, elapsed: Duration, true_color: bool) -> Vec<Span<'static>> {
    let chars: Vec<char> = text.chars().collect();
    if chars.is_empty() {
        return Vec::new();
    }
    let padding = 10usize;
    let period = chars.len() + padding * 2;
    let sweep_seconds = 2.0f32;
    let pos_f = (elapsed.as_secs_f32() % sweep_seconds) / sweep_seconds * (period as f32);
    let pos = pos_f as usize;
    let band_half_width = 5.0f32;

    let base_color = (128, 138, 152);
    let highlight_color = (232, 248, 255);

    let mut spans: Vec<Span<'static>> = Vec::with_capacity(chars.len());
    for (i, ch) in chars.iter().enumerate() {
        let i_pos = i as isize + padding as isize;
        let dist = (i_pos - pos as isize).abs() as f32;
        let t = if dist <= band_half_width {
            let x = std::f32::consts::PI * (dist / band_half_width);
            0.5 * (1.0 + x.cos())
        } else {
            0.0
        };
        let style = if true_color {
            let highlight = t.clamp(0.0, 1.0);
            let (r, g, b) = blend(highlight_color, base_color, highlight * 0.92);
            Style::default().fg(Color::Rgb(r, g, b)).add_modifier(Modifier::BOLD)
        } else if t < 0.2 {
            Style::default().add_modifier(Modifier::DIM)
        } else if t < 0.6 {
            Style::default()
        } else {
            Style::default().add_modifier(Modifier::BOLD)
        };
        spans.push(Span::styled(ch.to_string(), style));
    }
    spans
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shimmer_produces_one_span_per_char_and_animates_across_time() {
        let a = shimmer_spans_at("Thinking...", Duration::from_millis(100), true);
        let b = shimmer_spans_at("Thinking...", Duration::from_millis(900), true);
        assert_eq!(a.len(), "Thinking...".chars().count());
        assert_eq!(b.len(), a.len());
        assert_ne!(a[0].style, b[0].style);
        assert!(shimmer_spans_at("", Duration::ZERO, false).is_empty());
    }
}
