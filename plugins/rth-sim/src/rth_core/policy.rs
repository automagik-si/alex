//! Bounded overflow, backpressure, and escalation budget policies (Job 46 §2.3–2.5).
//!
//! All policies are strictly allocation-free and deterministic.

use serde::{Deserialize, Serialize};

use crate::rth_core::event::l0_period_ns;

/// Outcome of recording an L0 tick execution time against the skip-and-halve overrun policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverrunAction {
    pub overran: bool,
    pub ticks_to_skip: u32,
    pub effective_hz: u32,
    pub halved: bool,
}

/// L0 overrun skip-and-halve policy:
/// when a tick exceeds its period, skips overdue ticks and halves effective frequency
/// down to `min_hz`, recovering back toward `base_hz` after sustained clean ticks.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct L0OverrunPolicy {
    pub base_hz: u32,
    pub min_hz: u32,
    pub effective_hz: u32,
    pub recover_streak_target: u32,
    healthy_streak: u32,
    pub overruns: u64,
    pub ticks_skipped: u64,
    pub rate_halvings: u64,
}

impl L0OverrunPolicy {
    pub const fn new(base_hz: u32, min_hz: u32) -> Self {
        let base = if base_hz == 0 { 60 } else { base_hz };
        let floor = if min_hz == 0 || min_hz > base {
            1
        } else {
            min_hz
        };
        Self {
            base_hz: base,
            min_hz: floor,
            effective_hz: base,
            recover_streak_target: 30,
            healthy_streak: 0,
            overruns: 0,
            ticks_skipped: 0,
            rate_halvings: 0,
        }
    }

    #[inline]
    pub const fn current_period_ns(&self) -> u64 {
        l0_period_ns(self.effective_hz)
    }

    pub fn record_tick(&mut self, actual_ns: u64) -> OverrunAction {
        let period = self.current_period_ns();
        if actual_ns > period {
            let skip = (actual_ns / period).max(1) as u32;
            self.overruns += 1;
            self.ticks_skipped += skip as u64;
            self.healthy_streak = 0;

            let prev_hz = self.effective_hz;
            let next_hz = (prev_hz / 2).max(self.min_hz);
            let halved = next_hz < prev_hz;
            if halved {
                self.effective_hz = next_hz;
                self.rate_halvings += 1;
            }
            OverrunAction {
                overran: true,
                ticks_to_skip: skip,
                effective_hz: self.effective_hz,
                halved,
            }
        } else {
            self.healthy_streak += 1;
            if self.healthy_streak >= self.recover_streak_target && self.effective_hz < self.base_hz
            {
                self.effective_hz = (self.effective_hz.saturating_mul(2)).min(self.base_hz);
                self.healthy_streak = 0;
            }
            OverrunAction {
                overran: false,
                ticks_to_skip: 0,
                effective_hz: self.effective_hz,
                halved: false,
            }
        }
    }
}

/// Decision returned by [`EscalationCap`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EscalationGrant {
    Accepted,
    DeniedFallbackReflex,
}

/// Hard cap on concurrent L0 -> L1 escalations (default 16).
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct EscalationCap {
    pub capacity: usize,
    pub active: usize,
    pub high_water: usize,
    pub accepted: u64,
    pub denied: u64,
}

impl EscalationCap {
    pub const DEFAULT_CAP: usize = 16;

    pub const fn new(capacity: usize) -> Self {
        Self {
            capacity,
            active: 0,
            high_water: 0,
            accepted: 0,
            denied: 0,
        }
    }

    pub fn try_acquire(&mut self) -> EscalationGrant {
        if self.active < self.capacity {
            self.active += 1;
            if self.active > self.high_water {
                self.high_water = self.active;
            }
            self.accepted += 1;
            EscalationGrant::Accepted
        } else {
            self.denied += 1;
            EscalationGrant::DeniedFallbackReflex
        }
    }

    pub fn release(&mut self) {
        self.active = self.active.saturating_sub(1);
    }
}

/// Decision returned by [`L2SlotPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L2Acquire {
    Acquired { slot: usize },
    BusyHold,
}

/// Bounded L2 concurrency slot pool (default 8 slots).
/// Overflow returns [`L2Acquire::BusyHold`] so L1 emits `Solve(hold)` instead of queuing unboundedly.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct L2SlotPool {
    pub capacity: usize,
    pub in_flight: usize,
    pub high_water: usize,
    pub acquired: u64,
    pub busy: u64,
}

impl L2SlotPool {
    pub const DEFAULT_SLOTS: usize = 8;

    pub const fn new(capacity: usize) -> Self {
        Self {
            capacity,
            in_flight: 0,
            high_water: 0,
            acquired: 0,
            busy: 0,
        }
    }

    pub fn try_acquire(&mut self) -> L2Acquire {
        if self.in_flight < self.capacity {
            let slot = self.in_flight;
            self.in_flight += 1;
            if self.in_flight > self.high_water {
                self.high_water = self.in_flight;
            }
            self.acquired += 1;
            L2Acquire::Acquired { slot }
        } else {
            self.busy += 1;
            L2Acquire::BusyHold
        }
    }

    pub fn release(&mut self) {
        self.in_flight = self.in_flight.saturating_sub(1);
    }
}

/// Deterministic virtual-time token bucket bounding L2 -> L3 escalation rate (**I6**).
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct L3TokenBucket {
    pub capacity: f64,
    pub refill_per_sec: f64,
    tokens: f64,
    last_refill_ns: u64,
    pub allowed: u64,
    pub throttled: u64,
}

impl L3TokenBucket {
    pub fn new(capacity: f64, refill_per_sec: f64, start_ns: u64) -> Self {
        let cap = capacity.max(1.0);
        let rate = refill_per_sec.max(0.0);
        Self {
            capacity: cap,
            refill_per_sec: rate,
            tokens: cap,
            last_refill_ns: start_ns,
            allowed: 0,
            throttled: 0,
        }
    }

    pub fn try_consume(&mut self, now_ns: u64) -> bool {
        if now_ns > self.last_refill_ns {
            let dt_s = (now_ns - self.last_refill_ns) as f64 / 1_000_000_000.0;
            self.tokens = (self.tokens + dt_s * self.refill_per_sec).min(self.capacity);
            self.last_refill_ns = now_ns;
        }
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            self.allowed += 1;
            true
        } else {
            self.throttled += 1;
            false
        }
    }

    /// Maximum allowed escalations over a window of `duration_ns` starting from a full bucket.
    #[inline]
    pub fn max_allowed_over_ns(&self, duration_ns: u64) -> u64 {
        let dt_s = duration_ns as f64 / 1_000_000_000.0;
        (self.capacity + dt_s * self.refill_per_sec).floor() as u64
    }
}

/// Outcome of validating a steering directive against epoch & TTL rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SteeringVerdict {
    Accepted,
    DroppedStaleEpoch,
    DroppedExpiredTtl,
}

/// Policy enforcing steering directive freshness (exact epoch match and TTL bound).
#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
pub struct SteeringPolicy {
    pub accepted: u64,
    pub stale_epoch_dropped: u64,
    pub expired_ttl_dropped: u64,
}

impl SteeringPolicy {
    pub fn evaluate(
        &mut self,
        current_epoch: u32,
        directive_epoch: u32,
        issued_ns: u64,
        ttl_ns: u64,
        now_ns: u64,
    ) -> SteeringVerdict {
        if directive_epoch != current_epoch {
            self.stale_epoch_dropped += 1;
            return SteeringVerdict::DroppedStaleEpoch;
        }
        if now_ns > issued_ns.saturating_add(ttl_ns) {
            self.expired_ttl_dropped += 1;
            return SteeringVerdict::DroppedExpiredTtl;
        }
        self.accepted += 1;
        SteeringVerdict::Accepted
    }
}

/// Event emitted once at the onset of a contiguous audio ring-full gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioGapNotice {
    pub gap_index: u64,
    pub started_ns: u64,
}

/// Edge-triggered tracker that emits `AudioGap` **exactly once** per contiguous ring-full gap.
#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
pub struct AudioGapTracker {
    in_gap: bool,
    pub current_gap_dropped: u32,
    pub gaps_emitted: u64,
    pub total_dropped_chunks: u64,
    pub total_accepted_chunks: u64,
}

impl AudioGapTracker {
    pub const fn new() -> Self {
        Self {
            in_gap: false,
            current_gap_dropped: 0,
            gaps_emitted: 0,
            total_dropped_chunks: 0,
            total_accepted_chunks: 0,
        }
    }

    /// Records a ring-full chunk drop; emits `Some(AudioGapNotice)` ONLY on the first drop of a gap.
    pub fn record_drop(&mut self, now_ns: u64) -> Option<AudioGapNotice> {
        self.total_dropped_chunks += 1;
        self.current_gap_dropped = self.current_gap_dropped.saturating_add(1);
        if !self.in_gap {
            self.in_gap = true;
            self.gaps_emitted += 1;
            Some(AudioGapNotice {
                gap_index: self.gaps_emitted,
                started_ns: now_ns,
            })
        } else {
            None
        }
    }

    /// Records a successful push into the audio ring, closing any active gap.
    pub fn record_ok(&mut self) {
        self.total_accepted_chunks += 1;
        self.in_gap = false;
        self.current_gap_dropped = 0;
    }

    #[inline]
    pub const fn is_in_gap(&self) -> bool {
        self.in_gap
    }
}
