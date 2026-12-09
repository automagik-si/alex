//! Core RTH event types, lanes, decisions, and CPU-only L0 evaluation contracts.
//!
//! By construction, [`L0Ctx`] carries NO model or GPU engine handle, enforcing at
//! the type level that L0 remains strictly CPU-only and real-time safe.

use serde::{Deserialize, Serialize};

/// Execution lane in the RTH hierarchy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RthLane {
    L0,
    L1,
    L2,
    L3,
    Watchdog,
    Steering,
}

/// Classification of an incoming event entering L0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IngressKind {
    VideoFrame,
    AudioChunk,
    UserGoal,
    UrgentTrigger,
    SensorPulse,
}

/// Decision emitted by the CPU-only L0 loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum L0Decision {
    Silence,
    Reflex { code: u16 },
    Escalate { key: u64, priority: u8 },
    AudioGap { missing_chunks: u32 },
}

/// Reason L1 chose to escalate to L2 at token 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscalateReason {
    Uncertainty,
    ComplexReasoning,
    PolicyHold,
}

/// Token-1 control decision emitted by L1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum L1Decision {
    /// Abort generation at token 1; emit zero user output.
    Silence,
    /// Complete response directly at L1 (`hold = true` indicates L2-busy hold reply).
    Solve { hold: bool, decode_tokens: u16 },
    /// Abort L1 decode at token 1 and hand off to L2.
    Escalate { reason: EscalateReason },
}

/// Unified event envelope for RTH transitions and simulation tracing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RthEvent {
    Ingress {
        goal_id: u64,
        epoch: u32,
        t_ns: u64,
        kind: IngressKind,
    },
    L0Tick {
        t_ns: u64,
    },
    L0Escalate {
        goal_id: u64,
        epoch: u32,
        t_ns: u64,
        key: u64,
    },
    L1DecisionReady {
        goal_id: u64,
        epoch: u32,
        t_ns: u64,
        decision: L1Decision,
    },
    L1SolveComplete {
        goal_id: u64,
        epoch: u32,
        t_ns: u64,
        decode_tokens: u16,
    },
    L2Complete {
        goal_id: u64,
        epoch: u32,
        t_ns: u64,
    },
    L3Complete {
        goal_id: u64,
        epoch: u32,
        t_ns: u64,
    },
    WatchdogFire {
        goal_id: u64,
        epoch: u32,
        t_ns: u64,
    },
    SteeringUpdate {
        goal_id: u64,
        epoch: u32,
        issued_ns: u64,
        ttl_ns: u64,
        directive: u16,
    },
    EpochBump {
        goal_id: u64,
        new_epoch: u32,
        t_ns: u64,
    },
    SensorReading {
        sensor_id: u8,
        active: bool,
        t_ns: u64,
    },
    AudioGap {
        t_ns: u64,
        dropped_chunks: u32,
    },
}

/// Bitmask of currently enabled sensor/feature gates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
pub struct GateMask(pub u32);

impl GateMask {
    pub const NONE: Self = Self(0);
    pub const VIDEO: Self = Self(1 << 0);
    pub const AUDIO: Self = Self(1 << 1);
    pub const TEXT: Self = Self(1 << 2);
    pub const EMERGENCY: Self = Self(1 << 3);
    pub const ALL: Self = Self(Self::VIDEO.0 | Self::AUDIO.0 | Self::TEXT.0 | Self::EMERGENCY.0);

    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[inline]
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline]
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
}

/// Fixed-size, CPU-only summary view of a video frame.
/// `Copy` and allocation-free so it lives directly inside [`crate::rth_core::triple::TripleBuffer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FrameView {
    pub seq: u64,
    pub ts_ns: u64,
    pub width: u16,
    pub height: u16,
    pub luma_hash: u64,
    pub motion_energy: u32,
}

/// Fixed-size, CPU-only audio chunk summary pushed through an `rtrb` SPSC ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AudioChunk {
    pub seq: u64,
    pub ts_ns: u64,
    pub rms_q15: u16,
    pub vad_active: bool,
    pub sample_count: u16,
}

/// CPU-only L0 evaluation context.
///
/// Notice that **no inference engine, GPU stream, or network handle exists here**;
/// L0 cannot invoke an LLM by construction.
#[derive(Debug, Clone, Copy)]
pub struct L0Ctx<'a> {
    pub frame: Option<&'a FrameView>,
    pub audio: &'a [AudioChunk],
    pub gates: GateMask,
}

/// Output produced by evaluating a single [`CpuFeature`] on [`L0Ctx`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FeatureOut {
    pub dirty: bool,
    pub urgent: bool,
    pub score_q15: u16,
    pub key: u64,
}

/// Strictly CPU-only L0 feature extractor with a declared p99 execution cost budget.
pub trait CpuFeature {
    /// Worst-case (p99) CPU execution time in nanoseconds.
    const COST_NS_P99: u64;

    /// Evaluates the feature against the current CPU-only [`L0Ctx`].
    fn eval(&mut self, ctx: &L0Ctx<'_>) -> FeatureOut;
}

/// Error returned when the sum of L0 feature p99 costs exceeds the L0 tick period.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct L0BudgetExceeded {
    pub total_cost_ns: u64,
    pub period_ns: u64,
    pub hz: u32,
}

impl std::fmt::Display for L0BudgetExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "L0 CPU budget exceeded at {} Hz: sum(COST_NS_P99) = {} ns > period {} ns",
            self.hz, self.total_cost_ns, self.period_ns
        )
    }
}

impl std::error::Error for L0BudgetExceeded {}

/// Returns the tick period in nanoseconds for a positive frequency `hz`.
#[inline]
pub const fn l0_period_ns(hz: u32) -> u64 {
    if hz == 0 {
        return u64::MAX;
    }
    1_000_000_000 / (hz as u64)
}

/// Verifies `sum(COST_NS_P99) <= period` (33.3 ms at 30 Hz, 16.7 ms at 60 Hz).
pub fn check_l0_cpu_budget(costs_ns: &[u64], hz: u32) -> Result<u64, L0BudgetExceeded> {
    let period_ns = l0_period_ns(hz);
    let mut total = 0u64;
    for &c in costs_ns {
        total = total.saturating_add(c);
    }
    if total <= period_ns {
        Ok(total)
    } else {
        Err(L0BudgetExceeded {
            total_cost_ns: total,
            period_ns,
            hz,
        })
    }
}

/// CPU-only voice activity detector feature (`COST_NS_P99 = 15 us`).
#[derive(Debug, Default)]
pub struct VadFeature {
    threshold_q15: u16,
    last_active: bool,
}

impl VadFeature {
    pub const fn new(threshold_q15: u16) -> Self {
        Self {
            threshold_q15,
            last_active: false,
        }
    }
}

impl CpuFeature for VadFeature {
    const COST_NS_P99: u64 = 15_000;

    fn eval(&mut self, ctx: &L0Ctx<'_>) -> FeatureOut {
        if !ctx.gates.contains(GateMask::AUDIO) {
            self.last_active = false;
            return FeatureOut::default();
        }
        let mut max_rms = 0u16;
        let mut any_vad = false;
        for chunk in ctx.audio {
            if chunk.rms_q15 > max_rms {
                max_rms = chunk.rms_q15;
            }
            if chunk.vad_active || chunk.rms_q15 >= self.threshold_q15 {
                any_vad = true;
            }
        }
        let edge = any_vad && !self.last_active;
        self.last_active = any_vad;
        FeatureOut {
            dirty: any_vad,
            urgent: edge && max_rms >= self.threshold_q15.saturating_mul(2),
            score_q15: max_rms,
            key: 1,
        }
    }
}

/// CPU-only perceptual frame hash / motion diff feature (`COST_NS_P99 = 35 us`).
#[derive(Debug, Default)]
pub struct FrameDiffFeature {
    last_hash: u64,
    motion_threshold: u32,
}

impl FrameDiffFeature {
    pub const fn new(motion_threshold: u32) -> Self {
        Self {
            last_hash: 0,
            motion_threshold,
        }
    }
}

impl CpuFeature for FrameDiffFeature {
    const COST_NS_P99: u64 = 35_000;

    fn eval(&mut self, ctx: &L0Ctx<'_>) -> FeatureOut {
        if !ctx.gates.contains(GateMask::VIDEO) {
            return FeatureOut::default();
        }
        let Some(frame) = ctx.frame else {
            return FeatureOut::default();
        };
        let hash_diff = (frame.luma_hash ^ self.last_hash).count_ones();
        let dirty =
            frame.luma_hash != self.last_hash || frame.motion_energy >= self.motion_threshold;
        self.last_hash = frame.luma_hash;
        let score = (hash_diff * 512).min(u16::MAX as u32) as u16;
        FeatureOut {
            dirty,
            urgent: frame.motion_energy >= self.motion_threshold.saturating_mul(4),
            score_q15: score,
            key: 2,
        }
    }
}

/// CPU-only deterministic emergency pre-check feature (`COST_NS_P99 = 10 us`).
#[derive(Debug, Default)]
pub struct EmergencyRuleFeature;

impl CpuFeature for EmergencyRuleFeature {
    const COST_NS_P99: u64 = 10_000;

    fn eval(&mut self, ctx: &L0Ctx<'_>) -> FeatureOut {
        let urgent = ctx.gates.contains(GateMask::EMERGENCY);
        FeatureOut {
            dirty: urgent,
            urgent,
            score_q15: if urgent { u16::MAX } else { 0 },
            key: 3,
        }
    }
}

/// Parameterized synthetic CPU feature used to verify L0 budget & overrun policies.
#[derive(Debug, Default)]
pub struct SyntheticLoadFeature<const COST_NS: u64> {
    pub calls: u64,
}

impl<const COST_NS: u64> CpuFeature for SyntheticLoadFeature<COST_NS> {
    const COST_NS_P99: u64 = COST_NS;

    fn eval(&mut self, ctx: &L0Ctx<'_>) -> FeatureOut {
        self.calls = self.calls.saturating_add(1);
        FeatureOut {
            dirty: !ctx.audio.is_empty() || ctx.frame.is_some(),
            urgent: false,
            score_q15: 0,
            key: 4,
        }
    }
}
