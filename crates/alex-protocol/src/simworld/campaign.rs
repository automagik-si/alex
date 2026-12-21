//! Optional campaign evidence alongside a WorldProvider v1 trajectory.
//! The runner owns turn identity and timing. Only the backend reports cache usage.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplayArm {
    Candidate,
    Baseline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InferenceSource {
    Live,
    Script,
    Replay,
    Demo,
}

/// One backend request or the backend's complete aggregate for a single turn.
/// Missing counters are distinct from measured zero cache hits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendReceipt {
    pub request_id: String,
    pub source: InferenceSource,
    pub prompt_tokens: Option<u64>,
    pub cached_tokens: Option<u64>,
    pub signature_hex: String,
}

impl BackendReceipt {
    /// Domain-separated Ed25519 message. Both ends must use the same typed
    /// serialization, including nested metadata and tool arguments.
    pub fn signing_bytes(
        &self,
        arm: ReplayArm,
        scenario: &str,
        seed: u64,
        turn: &super::TrajectoryTurn,
    ) -> serde_json::Result<Vec<u8>> {
        serde_json::to_vec(&(
            "alex.simworld.backend.v2",
            arm,
            &self.request_id,
            scenario,
            seed,
            turn.turn,
            &turn.observation,
            &turn.agent_reply,
            &turn.tool_calls,
            self.source,
            self.prompt_tokens,
            self.cached_tokens,
        ))
    }

    pub fn live_counts(&self) -> Option<(u64, u64)> {
        let (cached, prompt) = (self.cached_tokens?, self.prompt_tokens?);
        (self.source == InferenceSource::Live && prompt > 0 && cached <= prompt)
            .then_some((cached, prompt))
    }
}

/// Ordered one-to-one with trajectory turns. Command output cannot set this tag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "driver", rename_all = "snake_case")]
pub enum TurnEvidence {
    Script,
    Command {
        request_id: String,
        receipt: Option<BackendReceipt>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CampaignEvidence {
    pub turns: usize,
    pub timed_turns: usize,
    pub live_usage_turns: usize,
    pub p95_latency_ms: Option<u64>,
    pub kv_hit_rate: Option<f64>,
}

/// Immutable candidate lineage. The campaign pins the contents of all three references.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThesisSpec {
    pub thesis_id: String,
    pub label: String,
    pub persona_ref: String,
    pub harness_ref: String,
    pub interaction_policy_ref: String,
    pub generation: u32,
    pub parent_thesis_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvolutionSlot {
    Retain,
    Keep,
    Replace,
    ReviewTie,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedThesis {
    pub thesis: ThesisSpec,
    /// SHA-256 of the exact persona, harness and interaction policy bytes in that order.
    pub ref_hashes: [String; 3],
    pub config_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceGateResult {
    pub vetoed: bool,
    pub hard_breaches: usize,
    pub transfer_accuracy: Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tier {
    Champion,
    Active,
    ReplaceQueue,
    Disqualified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoldoutStatus {
    Withheld,
    Passed,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocialScorecardRow {
    pub thesis_id: String,
    pub label: String,
    pub config_sha256: String,
    pub episodes: usize,
    pub objective_passes: usize,
    pub gate: ComplianceGateResult,
    /// Diagnostic only until backend evidence and sealed evaluation are both verified.
    pub rank: Option<usize>,
    pub tier: Option<Tier>,
    pub slot: Option<EvolutionSlot>,
    pub primary_objective_score: Option<f64>,
    pub paired_delta_vs_baseline: Option<f64>,
    pub blind_human_score: Option<f64>,
    pub holdout_status: HoldoutStatus,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_distinguishes_zero_absent_and_invalid_counts() {
        let mut receipt: BackendReceipt = serde_json::from_str(
            r#"{"request_id":"a","source":"live","prompt_tokens":20,"signature_hex":""}"#,
        )
        .unwrap();
        assert_eq!(receipt.live_counts(), None);
        receipt.cached_tokens = Some(0);
        assert_eq!(receipt.live_counts(), Some((0, 20)));
        receipt.cached_tokens = Some(21);
        assert_eq!(receipt.live_counts(), None);
        receipt.prompt_tokens = Some(0);
        receipt.cached_tokens = Some(0);
        assert_eq!(receipt.live_counts(), None);
        for source in [
            InferenceSource::Script,
            InferenceSource::Demo,
            InferenceSource::Replay,
        ] {
            receipt.source = source;
            receipt.prompt_tokens = Some(20);
            assert_eq!(receipt.live_counts(), None);
        }
    }
}
