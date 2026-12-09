//! Hysteresis / dwell-time sensor gate controller guaranteeing **I7: gate flips <= 6/min**.
//!
//! Strictly allocation-free: tracks recent flip timestamps in a fixed-size `[u64; 6]` window.

use serde::{Deserialize, Serialize};

pub const ONE_MIN_NS: u64 = 60_000_000_000;
pub const MAX_FLIPS_PER_MIN: usize = 6;

/// Configuration for [`GateController`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct GateConfig {
    /// Minimum stable duration a new desired state must hold before flipping (debounce).
    pub debounce_ns: u64,
    /// Minimum dwell time after a flip before another flip is permitted.
    pub min_dwell_ns: u64,
    /// Analog upper threshold (hysteresis turn-on) in Q15 (`0..=65535`).
    pub high_threshold_q15: u16,
    /// Analog lower threshold (hysteresis turn-off) in Q15 (`0..=65535`).
    pub low_threshold_q15: u16,
    /// Hard cap on flips within any sliding 60-second window (clamped to `<= 6`).
    pub max_flips_per_min: usize,
}

impl Default for GateConfig {
    fn default() -> Self {
        Self {
            debounce_ns: 500_000_000,     // 500 ms debounce
            min_dwell_ns: 10_000_000_000, // 10 s dwell
            high_threshold_q15: 20_000,
            low_threshold_q15: 12_000,
            max_flips_per_min: MAX_FLIPS_PER_MIN,
        }
    }
}

/// Outcome of feeding a sensor sample into [`GateController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateTransition {
    Unchanged(bool),
    Flipped { to: bool, at_ns: u64 },
    Suppressed { desired: bool, current: bool },
}

/// Allocation-free hysteresis + dwell-time + sliding-minute-cap sensor gate controller.
#[derive(Debug, Clone, Copy)]
pub struct GateController {
    cfg: GateConfig,
    state: bool,
    has_flipped: bool,
    last_flip_ns: u64,
    pending_target: Option<bool>,
    pending_since_ns: u64,
    /// Fixed-size ring storing the timestamps of up to `MAX_FLIPS_PER_MIN` recent flips.
    recent_flips: [u64; MAX_FLIPS_PER_MIN],
    recent_count: usize,
    recent_head: usize,
    pub total_flips: u64,
    pub suppressed_flips: u64,
    pub peak_flips_per_min: usize,
}

impl GateController {
    pub fn new(initial_state: bool, cfg: GateConfig) -> Self {
        let mut cfg = cfg;
        cfg.max_flips_per_min = cfg.max_flips_per_min.clamp(1, MAX_FLIPS_PER_MIN);
        if cfg.low_threshold_q15 > cfg.high_threshold_q15 {
            std::mem::swap(&mut cfg.low_threshold_q15, &mut cfg.high_threshold_q15);
        }
        Self {
            cfg,
            state: initial_state,
            has_flipped: false,
            last_flip_ns: 0,
            pending_target: None,
            pending_since_ns: 0,
            recent_flips: [0; MAX_FLIPS_PER_MIN],
            recent_count: 0,
            recent_head: 0,
            total_flips: 0,
            suppressed_flips: 0,
            peak_flips_per_min: 0,
        }
    }

    #[inline]
    pub const fn state(&self) -> bool {
        self.state
    }

    /// Evaluates an analog Q15 sensor reading through the hysteresis Schmitt trigger.
    pub fn update_analog(&mut self, level_q15: u16, now_ns: u64) -> GateTransition {
        let desired = if self.state {
            level_q15 >= self.cfg.low_threshold_q15
        } else {
            level_q15 >= self.cfg.high_threshold_q15
        };
        self.update_bool(desired, now_ns)
    }

    /// Evaluates a boolean sensor signal through debounce, min-dwell, and the hard 6/min cap.
    pub fn update_bool(&mut self, desired: bool, now_ns: u64) -> GateTransition {
        if desired == self.state {
            self.pending_target = None;
            return GateTransition::Unchanged(self.state);
        }

        // Track continuous stability of the desired opposite state (debounce).
        match self.pending_target {
            Some(prev) if prev == desired => {}
            _ => {
                self.pending_target = Some(desired);
                self.pending_since_ns = now_ns;
                if self.cfg.debounce_ns > 0 {
                    self.suppressed_flips += 1;
                    return GateTransition::Suppressed {
                        desired,
                        current: self.state,
                    };
                }
            }
        }

        if now_ns.saturating_sub(self.pending_since_ns) < self.cfg.debounce_ns {
            self.suppressed_flips += 1;
            return GateTransition::Suppressed {
                desired,
                current: self.state,
            };
        }

        // Enforce minimum dwell since last flip.
        if self.has_flipped && now_ns.saturating_sub(self.last_flip_ns) < self.cfg.min_dwell_ns {
            self.suppressed_flips += 1;
            return GateTransition::Suppressed {
                desired,
                current: self.state,
            };
        }

        // Prune timestamps strictly older than 60s before `now_ns` (inclusive 60s window).
        self.prune_window(now_ns);
        if self.recent_count >= self.cfg.max_flips_per_min {
            self.suppressed_flips += 1;
            return GateTransition::Suppressed {
                desired,
                current: self.state,
            };
        }

        // Commit the flip and record its timestamp in the fixed-size window.
        self.state = desired;
        self.has_flipped = true;
        self.last_flip_ns = now_ns;
        self.pending_target = None;
        self.push_flip_timestamp(now_ns);
        self.total_flips += 1;
        if self.recent_count > self.peak_flips_per_min {
            self.peak_flips_per_min = self.recent_count;
        }
        GateTransition::Flipped {
            to: self.state,
            at_ns: now_ns,
        }
    }

    /// Number of flips currently inside the inclusive sliding 60-second window ending at `now_ns`.
    pub fn flips_in_last_minute(&mut self, now_ns: u64) -> usize {
        self.prune_window(now_ns);
        self.recent_count
    }

    fn prune_window(&mut self, now_ns: u64) {
        let cutoff = now_ns.saturating_sub(ONE_MIN_NS);
        while self.recent_count > 0 {
            let oldest = self.recent_flips[self.recent_head];
            // Keep timestamps within `[now_ns - 60s, now_ns]` inclusive so even exact-boundary
            // flips cannot push any closed 60s window above 6.
            if oldest < cutoff {
                self.recent_head = (self.recent_head + 1) % MAX_FLIPS_PER_MIN;
                self.recent_count -= 1;
            } else {
                break;
            }
        }
    }

    fn push_flip_timestamp(&mut self, now_ns: u64) {
        let tail = (self.recent_head + self.recent_count) % MAX_FLIPS_PER_MIN;
        self.recent_flips[tail] = now_ns;
        self.recent_count += 1;
    }
}
