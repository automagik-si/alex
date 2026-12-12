//! Debounced transcript width-reflow state machine (adopted from `codex-rs` 0.177.3).
//!
//! Separates `observed_width` (latest terminal resize event) from `rebuilt_width` (width last
//! committed to streaming/transcript line wrapping) behind a 75ms debounce window so dragging a
//! terminal border coalesces smoothly without corrupting inline scrollback mid-stream.

use std::time::{Duration, Instant};

/// Default resize reflow debounce window (matching `codex-rs` `transcript_reflow.rs`).
pub const DEFAULT_REFLOW_DEBOUNCE: Duration = Duration::from_millis(75);

/// Minimum safe conversation column width to prevent degenerate 0-column wraps.
pub const MIN_CONVERSATION_WIDTH: u16 = 24;

/// Clamp terminal column width against optional `max_conversation_width` for ultrawide readability.
pub fn clamp_conversation_width(raw_width: u16, max_conversation_width: Option<u16>) -> usize {
    let clamped = match max_conversation_width {
        Some(cap) => raw_width.min(cap.max(MIN_CONVERSATION_WIDTH)),
        None => raw_width,
    };
    usize::from(clamped.max(MIN_CONVERSATION_WIDTH))
}

/// Pure deterministic resize-reflow tracker separating observed vs. committed transcript width.
#[derive(Debug, Clone)]
pub struct TranscriptReflowState {
    observed_width: u16,
    rebuilt_width: u16,
    pending_since: Option<Instant>,
    debounce: Duration,
    max_conversation_width: Option<u16>,
}

impl TranscriptReflowState {
    pub fn new(initial_width: u16, max_conversation_width: Option<u16>) -> Self {
        let w = initial_width.max(MIN_CONVERSATION_WIDTH);
        Self {
            observed_width: w,
            rebuilt_width: w,
            pending_since: None,
            debounce: DEFAULT_REFLOW_DEBOUNCE,
            max_conversation_width,
        }
    }

    pub fn with_debounce(mut self, debounce: Duration) -> Self {
        self.debounce = debounce;
        self
    }

    /// Committed transcript wrap width (already clamped to `max_conversation_width`).
    pub fn effective_width(&self) -> usize {
        clamp_conversation_width(self.rebuilt_width, self.max_conversation_width)
    }

    /// Raw terminal width last observed (for full-width footer/composer rendering).
    pub fn observed_terminal_width(&self) -> usize {
        usize::from(self.observed_width)
    }

    pub fn max_conversation_width(&self) -> Option<u16> {
        self.max_conversation_width
    }

    pub fn set_max_conversation_width(&mut self, cap: Option<u16>) {
        self.max_conversation_width = cap;
    }

    pub fn has_pending_reflow(&self) -> bool {
        self.pending_since.is_some()
    }

    /// Record a newly observed terminal width. Starts or resets the 75ms debounce window ONLY
    /// when the observed width changes and its clamped conversation width differs from
    /// `rebuilt_width` (repeated redraws at the same width never starve the debounce timer).
    pub fn observe_width(&mut self, width: u16, now: Instant) -> bool {
        let next = width.max(MIN_CONVERSATION_WIDTH);
        let prev_observed = self.observed_width;
        self.observed_width = next;
        let target_eff = clamp_conversation_width(next, self.max_conversation_width);
        let cur_eff = clamp_conversation_width(self.rebuilt_width, self.max_conversation_width);
        if target_eff == cur_eff {
            self.rebuilt_width = next;
            self.pending_since = None;
            false
        } else {
            if next != prev_observed || self.pending_since.is_none() {
                self.pending_since = Some(now);
            }
            true
        }
    }

    /// Commit pending width once the debounce interval has elapsed, returning the new wrap width.
    pub fn poll_ready(&mut self, now: Instant) -> Option<usize> {
        let started = self.pending_since?;
        if now.saturating_duration_since(started) >= self.debounce {
            self.rebuilt_width = self.observed_width;
            self.pending_since = None;
            Some(self.effective_width())
        } else {
            None
        }
    }

    /// Immediately commit any pending resize (used on explicit snapshot/test renders or turn boundaries).
    pub fn flush_now(&mut self) -> Option<usize> {
        if self.pending_since.take().is_some() {
            self.rebuilt_width = self.observed_width;
            Some(self.effective_width())
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debounce_coalesces_rapid_resizes_and_commits_after_75ms() {
        let t0 = Instant::now();
        let mut st = TranscriptReflowState::new(100, None);
        assert_eq!(st.effective_width(), 100);
        assert!(!st.has_pending_reflow());

        // Dragging terminal width from 100 -> 92 -> 80 within 40ms must stay pending.
        assert!(st.observe_width(92, t0 + Duration::from_millis(10)));
        assert!(st.poll_ready(t0 + Duration::from_millis(40)).is_none());
        assert_eq!(st.effective_width(), 100);

        assert!(st.observe_width(80, t0 + Duration::from_millis(40)));
        assert!(st.poll_ready(t0 + Duration::from_millis(100)).is_none());
        assert_eq!(st.effective_width(), 100);

        // 75ms after last resize (40 + 75 = 115ms) commits width 80 once.
        // Repeated redraw observations of the SAME width (e.g. 33ms render ticks) MUST NOT starve the timer!
        assert!(st.observe_width(80, t0 + Duration::from_millis(73)));
        assert!(st.poll_ready(t0 + Duration::from_millis(73)).is_none());
        assert!(st.observe_width(80, t0 + Duration::from_millis(106)));
        assert!(st.poll_ready(t0 + Duration::from_millis(106)).is_none());
        assert_eq!(st.poll_ready(t0 + Duration::from_millis(115)), Some(80));
        assert_eq!(st.effective_width(), 80);
        assert!(!st.has_pending_reflow());
        assert!(st.poll_ready(t0 + Duration::from_millis(200)).is_none());
    }

    #[test]
    fn max_conversation_width_clamps_ultrawide_without_spurious_reflow() {
        let t0 = Instant::now();
        let mut st = TranscriptReflowState::new(160, Some(110));
        assert_eq!(st.effective_width(), 110);
        assert_eq!(st.observed_terminal_width(), 160);

        // Resizing 160 -> 140 stays above 110 cap: zero spurious transcript reflow!
        assert!(!st.observe_width(140, t0 + Duration::from_millis(5)));
        assert!(!st.has_pending_reflow());
        assert_eq!(st.effective_width(), 110);
        assert_eq!(st.observed_terminal_width(), 140);

        // Resizing below cap (140 -> 80) schedules reflow cleanly.
        assert!(st.observe_width(80, t0 + Duration::from_millis(10)));
        assert_eq!(st.flush_now(), Some(80));
        assert_eq!(st.effective_width(), 80);
    }
}
