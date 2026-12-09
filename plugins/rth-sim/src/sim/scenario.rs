//! JSON scenario definitions including nominal runs, deadline sweeps,
//! flapping-sensor I7 tests, L0 overrun tests, and all 7 backpressure edges (§3.5).

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::rth_core::policy::{EscalationCap, L2SlotPool};
use crate::sim::latency::LatencyModel;
use crate::sim::rng::sha256_hex;

/// How L1 is woken after L0 publishes an escalation event (§3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum L1WakeMode {
    /// Wake L1 immediately upon L0 escalation events (Job 46 design update).
    #[default]
    Event,
    /// Wake L1 only on its periodic tick (`l1_hz`, e.g., 5–10 Hz).
    Tick,
}

impl L1WakeMode {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Event => "event",
            Self::Tick => "tick",
        }
    }
}

/// Decision probability distribution at L1 token 1.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DecisionProbs {
    pub p_silence: f64,
    pub p_escalate: f64,
    pub p_l3_from_l2: f64,
}

impl Default for DecisionProbs {
    fn default() -> Self {
        Self {
            p_silence: 0.25,
            p_escalate: 0.15,
            p_l3_from_l2: 0.20,
        }
    }
}

/// Scenario workload class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ScenarioKind {
    #[default]
    Nominal,
    BackpressureVideo,
    BackpressureAudio,
    BackpressureL0ToL1,
    BackpressureEscalation,
    BackpressureL1ToL2,
    BackpressureL2ToL3,
    BackpressureSteering,
    FlappingGate,
    L0Overrun,
}

/// Complete JSON-serializable simulator scenario.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Scenario {
    pub name: String,
    pub description: String,
    pub kind: ScenarioKind,
    pub num_goals: u64,
    pub deadline_ms: f64,
    pub deadline_slack_ms: f64,
    pub zero_ingress_submit_delay: bool,
    pub goal_interval_ms: f64,
    pub l0_hz: u32,
    pub l1_hz: u32,
    pub l1_wake: L1WakeMode,
    pub latency: LatencyModel,
    pub l1_decode_ms: f64,
    pub l2_latency_ms: f64,
    pub avg_decode_tokens: u64,
    pub decision_probs: DecisionProbs,
    pub mailbox_capacity: usize,
    pub escalation_cap: usize,
    pub l2_slots: usize,
    pub l3_bucket_cap: f64,
    pub l3_refill_per_sec: f64,
    pub video_producer_hz: u32,
    pub audio_ring_capacity: usize,
    pub audio_stall_ms: u64,
    pub flood_multiplier: usize,
    pub escalation_burst_size: usize,
    pub l2_burst_size: usize,
    pub flapping_duration_secs: u64,
    pub flapping_interval_ms: u64,
}

impl Default for Scenario {
    fn default() -> Self {
        Self {
            name: "nominal_default".to_string(),
            description: "Default RTH virtual-clock pipeline scenario".to_string(),
            kind: ScenarioKind::Nominal,
            num_goals: 10_000,
            deadline_ms: 150.0,
            deadline_slack_ms: 0.0,
            zero_ingress_submit_delay: false,
            goal_interval_ms: 400.0,
            l0_hz: 60,
            l1_hz: 10,
            l1_wake: L1WakeMode::Event,
            latency: LatencyModel::decision_token_default(),
            l1_decode_ms: 25.0,
            l2_latency_ms: 180.0,
            avg_decode_tokens: 60,
            decision_probs: DecisionProbs::default(),
            mailbox_capacity: 64,
            escalation_cap: EscalationCap::DEFAULT_CAP,
            l2_slots: L2SlotPool::DEFAULT_SLOTS,
            l3_bucket_cap: 4.0,
            l3_refill_per_sec: 2.0,
            video_producer_hz: 120,
            audio_ring_capacity: 16,
            audio_stall_ms: 300,
            flood_multiplier: 10,
            escalation_burst_size: 50,
            l2_burst_size: 20,
            flapping_duration_secs: 180,
            flapping_interval_ms: 50,
        }
    }
}

impl Scenario {
    pub fn nominal(
        num_goals: u64,
        deadline_ms: f64,
        latency: LatencyModel,
        l1_wake: L1WakeMode,
    ) -> Self {
        Self {
            name: format!(
                "nominal_D{:.0}_{}_{}",
                deadline_ms,
                latency.label(),
                l1_wake.as_str()
            ),
            num_goals,
            deadline_ms,
            latency,
            l1_wake,
            ..Self::default()
        }
    }

    /// Known-answer analytical check scenario (§3.4):
    /// `ingress -> submit = 0`, `uniform:50:300`, exact first-response race vs `D`.
    pub fn known_answer(num_goals: u64, deadline_ms: f64) -> Self {
        Self {
            name: format!("known_answer_D{deadline_ms:.0}_uniform_50_300"),
            description: "Known-answer check: ingress->submit=0, uniform:50:300".to_string(),
            kind: ScenarioKind::Nominal,
            num_goals,
            deadline_ms,
            deadline_slack_ms: 0.0,
            zero_ingress_submit_delay: true,
            goal_interval_ms: 1_000.0,
            latency: LatencyModel::uniform_default(),
            l1_wake: L1WakeMode::Event,
            decision_probs: DecisionProbs {
                p_silence: 0.0,
                p_escalate: 0.0,
                p_l3_from_l2: 0.0,
            },
            ..Self::default()
        }
    }

    /// Edge 1 (§3.5): 120 Hz video burst against 60 Hz L0 triple buffer.
    pub fn bp_video() -> Self {
        Self {
            name: "bp_video".to_string(),
            description: "120 Hz video burst against 60 Hz L0 triple buffer".to_string(),
            kind: ScenarioKind::BackpressureVideo,
            num_goals: 1_200,
            l0_hz: 60,
            video_producer_hz: 120,
            ..Self::default()
        }
    }

    /// Edge 2 (§3.5): audio ring full for 300 ms -> `AudioGap` emitted once per gap.
    pub fn bp_audio() -> Self {
        Self {
            name: "bp_audio".to_string(),
            description: "Audio ring full for 300 ms emits AudioGap once per gap".to_string(),
            kind: ScenarioKind::BackpressureAudio,
            audio_ring_capacity: 8,
            audio_stall_ms: 300,
            ..Self::default()
        }
    }

    /// Edge 3 (§3.5): 10x L0 -> L1 event flood into keyed seqlock mailbox.
    pub fn bp_l0_to_l1() -> Self {
        Self {
            name: "bp_l0_to_l1".to_string(),
            description: "10x event flood coalesces in bounded keyed mailbox".to_string(),
            kind: ScenarioKind::BackpressureL0ToL1,
            mailbox_capacity: 32,
            flood_multiplier: 10,
            ..Self::default()
        }
    }

    /// Edge 4 (§3.5): 50 escalations at once -> 16 accepted, 34 denied + L0 reflexes.
    pub fn bp_escalation() -> Self {
        Self {
            name: "bp_escalation".to_string(),
            description: "50 simultaneous escalations against cap 16".to_string(),
            kind: ScenarioKind::BackpressureEscalation,
            escalation_cap: 16,
            escalation_burst_size: 50,
            ..Self::default()
        }
    }

    /// Edge 5 (§3.5): 20 goals against 8 L2 slots -> `l2_busy` + `Solve(hold)`.
    pub fn bp_l1_to_l2() -> Self {
        Self {
            name: "bp_l1_to_l2".to_string(),
            description: "20 concurrent goals against 8 L2 slots".to_string(),
            kind: ScenarioKind::BackpressureL1ToL2,
            l2_slots: 8,
            l2_burst_size: 20,
            ..Self::default()
        }
    }

    /// Edge 6 (§3.5): sustained L2 -> L3 escalation capped by token bucket.
    pub fn bp_l2_to_l3() -> Self {
        Self {
            name: "bp_l2_to_l3".to_string(),
            description: "Sustained L2 -> L3 escalation throttled by token bucket".to_string(),
            kind: ScenarioKind::BackpressureL2ToL3,
            num_goals: 200,
            l3_bucket_cap: 4.0,
            l3_refill_per_sec: 2.0,
            ..Self::default()
        }
    }

    /// Edge 7 (§3.5): stale-epoch and expired-TTL steering directives ignored and counted.
    pub fn bp_steering() -> Self {
        Self {
            name: "bp_steering".to_string(),
            description: "Steering updates with stale epoch or expired TTL are ignored and counted"
                .to_string(),
            kind: ScenarioKind::BackpressureSteering,
            num_goals: 120,
            ..Self::default()
        }
    }

    /// I7 flapping sensor input scenario: rapid toggling for 3 minutes.
    pub fn flapping_gate() -> Self {
        Self {
            name: "flapping_gate".to_string(),
            description: "Flapping sensor input verifying I7 gate flips <= 6/min".to_string(),
            kind: ScenarioKind::FlappingGate,
            flapping_duration_secs: 180,
            flapping_interval_ms: 50,
            ..Self::default()
        }
    }

    /// L0 overrun skip-and-halve scenario (§3.3).
    pub fn l0_overrun() -> Self {
        Self {
            name: "l0_overrun".to_string(),
            description: "L0 CPU overrun scenario exercising skip-and-halve policy".to_string(),
            kind: ScenarioKind::L0Overrun,
            l0_hz: 60,
            num_goals: 200,
            ..Self::default()
        }
    }

    /// All 7 backpressure edge scenarios from §3.5.
    pub fn all_backpressure() -> Vec<Self> {
        vec![
            Self::bp_video(),
            Self::bp_audio(),
            Self::bp_l0_to_l1(),
            Self::bp_escalation(),
            Self::bp_l1_to_l2(),
            Self::bp_l2_to_l3(),
            Self::bp_steering(),
        ]
    }

    /// Validates scenario fields (including inline `TraceCdf` samples, `l0_hz`, and
    /// `zero_ingress_submit_delay` compatibility with `l1_wake`) before running.
    pub fn validate_and_normalize(&mut self) -> Result<(), String> {
        self.latency.validate_and_normalize()?;
        if self.l0_hz > 10_000 {
            return Err(format!(
                "invalid l0_hz {} (must be 0 for default 60 Hz or in 1..=10_000 Hz)",
                self.l0_hz
            ));
        }
        if self.zero_ingress_submit_delay && self.l1_wake == L1WakeMode::Tick {
            return Err(
                "zero_ingress_submit_delay=true conflicts with l1_wake=tick; use l1_wake=event"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// Loads a scenario from a JSON file path or resolves a built-in scenario name.
    pub fn load_or_builtin(arg: &str) -> Result<Self, String> {
        let p = Path::new(arg);
        if p.exists() {
            let text = std::fs::read_to_string(p)
                .map_err(|e| format!("failed to read scenario {}: {e}", p.display()))?;
            let mut scenario: Self = serde_json::from_str(&text)
                .map_err(|e| format!("failed to parse scenario JSON {}: {e}", p.display()))?;
            scenario.validate_and_normalize()?;
            return Ok(scenario);
        }
        match arg {
            "nominal" | "default" => Ok(Self::default()),
            "known_answer" => Ok(Self::known_answer(100_000, 150.0)),
            "bp_video" | "video" => Ok(Self::bp_video()),
            "bp_audio" | "audio" => Ok(Self::bp_audio()),
            "bp_l0_to_l1" | "l0_to_l1" => Ok(Self::bp_l0_to_l1()),
            "bp_escalation" | "escalation" => Ok(Self::bp_escalation()),
            "bp_l1_to_l2" | "l1_to_l2" => Ok(Self::bp_l1_to_l2()),
            "bp_l2_to_l3" | "l2_to_l3" => Ok(Self::bp_l2_to_l3()),
            "bp_steering" | "steering" => Ok(Self::bp_steering()),
            "flapping_gate" | "flapping" => Ok(Self::flapping_gate()),
            "l0_overrun" | "overrun" => Ok(Self::l0_overrun()),
            _ => Err(format!(
                "scenario '{arg}' not found as a JSON file or built-in name (nominal, bp_video, bp_audio, bp_l0_to_l1, bp_escalation, bp_l1_to_l2, bp_l2_to_l3, bp_steering, flapping_gate, l0_overrun)"
            )),
        }
    }

    /// Deterministic SHA-256 hex digest of the serialized scenario JSON.
    pub fn digest_hex(&self) -> String {
        let bytes = serde_json::to_vec(self).unwrap_or_default();
        sha256_hex(&bytes)
    }
}
