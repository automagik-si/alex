//! Shared zero-dependency wire protocol for RFC 0004 (`plugins/simworld` — 5-method
//! JSON-RPC `WorldProvider` interface).
//!
//! Every simulation environment — deterministic fixture + scripted/LLM persona today, or a
//! learned neural World Model tomorrow — speaks the exact same 5-method wire protocol over
//! newline-delimited JSON-RPC on stdin/stdout (`0 B` extra crate deps in `alex` Core):
//!   1. `world.reset`
//!   2. `world.step`
//!   3. `world.checkpoint`
//!   4. `world.restore`
//!   5. `world.score`

pub mod campaign;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Current wire schema version for `alex-simworld serve-rpc`.
pub const SIMWORLD_RPC_VERSION: u16 = 1;

/// Dataset split assigned to a scenario (enforces anti-overfitting holdout isolation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ScenarioSplit {
    #[default]
    Train,
    Promotion,
    AnchorCanary,
    /// Cryptographically pinned holdout split — NEVER exported into training trajectories!
    Holdout,
}

/// A tool invocation emitted by the agent under test during a single `world.step`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentToolCall {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub arguments: Value,
}

/// Deterministic or simulated tool result returned by the `WorldProvider` to the agent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorldToolResult {
    pub call_id: String,
    pub name: String,
    pub ok: bool,
    pub payload: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Observation delivered to the agent (initial prompt or next simulated user/environment turn).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorldObservation {
    /// Speaker/source role (`"user"`, `"environment"`, `"system_event"`).
    pub role: String,
    pub content: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, Value>,
}

/// Metadata describing the initialized world session returned by `world.reset`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorldMeta {
    pub scenario_id: String,
    pub split: ScenarioSplit,
    pub seed: u64,
    pub backend: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persona_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_model: Option<String>,
    pub max_turns: u32,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, Value>,
}

/// Single deterministic hard-oracle signal evaluated during `world.step` or `world.score`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OracleSignal {
    pub oracle_id: String,
    pub kind: String,
    pub passed: bool,
    pub hard: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<u32>,
}

/// Terminal outcome of a rollout when `done == true`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RolloutOutcome {
    Success,
    FailedOracle,
    UserDropped,
    MaxTurnsReached,
    Escalated,
    Error,
}

/// One recorded turn in a trajectory passed to `world.score` or exported after verification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrajectoryTurn {
    pub turn: u32,
    pub observation: WorldObservation,
    pub agent_reply: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<AgentToolCall>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_results: Vec<WorldToolResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kv_hit_rate: Option<f64>,
}

/// Complete rollout trajectory passed to `world.score`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorldTrajectory {
    pub scenario_id: String,
    pub seed: u64,
    #[serde(default)]
    pub split: ScenarioSplit,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_model: Option<String>,
    pub turns: Vec<TrajectoryTurn>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<RolloutOutcome>,
    #[serde(default)]
    pub final_state: Value,
}

/// Newline-delimited JSON-RPC request for the 5-method `WorldProvider` interface.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method")]
pub enum WorldRpcRequest {
    /// 1) `world.reset(scenario_id, seed, config) -> { session_id, initial_obs, world_meta }`
    #[serde(rename = "world.reset")]
    Reset {
        scenario_id: String,
        #[serde(default)]
        seed: u64,
        #[serde(default)]
        config: Value,
    },
    /// 2) `world.step(session_id, agent_reply, tool_calls) -> { tool_results, next_obs, state_snapshot, oracle_signals, done, outcome }`
    #[serde(rename = "world.step")]
    Step {
        session_id: String,
        #[serde(default)]
        agent_reply: String,
        #[serde(default)]
        tool_calls: Vec<AgentToolCall>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        latency_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kv_hit_rate: Option<f64>,
    },
    /// 3) `world.checkpoint(session_id, label?) -> { checkpoint_id }`
    #[serde(rename = "world.checkpoint")]
    Checkpoint {
        session_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
    },
    /// 4) `world.restore(session_id, checkpoint_id) -> { obs, state_snapshot }`
    #[serde(rename = "world.restore")]
    Restore {
        session_id: String,
        checkpoint_id: String,
    },
    /// 5) `world.score(session_id?, trajectory) -> { hard_oracles, rubric_scores, pass_all, hard_pass, failure_reasons }`
    #[serde(rename = "world.score")]
    Score {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
        trajectory: WorldTrajectory,
    },
    /// Lightweight liveness & capabilities probe.
    #[serde(rename = "world.health")]
    Health,
}

/// Newline-delimited JSON-RPC response from a `WorldProvider`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorldRpcResponse {
    ResetResult {
        session_id: String,
        initial_obs: WorldObservation,
        world_meta: WorldMeta,
    },
    StepResult {
        tool_results: Vec<WorldToolResult>,
        next_obs: Option<WorldObservation>,
        state_snapshot: Value,
        oracle_signals: Vec<OracleSignal>,
        done: bool,
        outcome: Option<RolloutOutcome>,
    },
    CheckpointResult {
        checkpoint_id: String,
    },
    RestoreResult {
        obs: WorldObservation,
        state_snapshot: Value,
    },
    ScoreResult {
        hard_oracles: Vec<OracleSignal>,
        rubric_scores: BTreeMap<String, f64>,
        /// True iff ALL hard zero-LLM oracles passed (always overrides soft rubrics).
        hard_pass: bool,
        /// True iff `hard_pass == true` AND soft rubrics meet configured thresholds.
        pass_all: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        failure_reasons: Vec<String>,
    },
    Health {
        version: u16,
        backend: String,
        loaded_scenarios: usize,
        locked_holdout_count: usize,
        active_sessions: usize,
        actor_models: Vec<String>,
    },
    Error {
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn five_method_world_provider_wire_tags_roundtrip() {
        let reqs = vec![
            (
                WorldRpcRequest::Reset {
                    scenario_id: "order-refund-01".into(),
                    seed: 42,
                    config: json!({"actor_index": 0}),
                },
                "\"method\":\"world.reset\"",
            ),
            (
                WorldRpcRequest::Step {
                    session_id: "sw-1".into(),
                    agent_reply: "Checking your order now.".into(),
                    tool_calls: vec![AgentToolCall {
                        id: "tc-1".into(),
                        name: "orders.lookup".into(),
                        arguments: json!({"order_id": "ORD-100"}),
                    }],
                    latency_ms: Some(180),
                    kv_hit_rate: Some(0.994),
                },
                "\"method\":\"world.step\"",
            ),
            (
                WorldRpcRequest::Checkpoint {
                    session_id: "sw-1".into(),
                    label: Some("before-offer".into()),
                },
                "\"method\":\"world.checkpoint\"",
            ),
            (
                WorldRpcRequest::Restore {
                    session_id: "sw-1".into(),
                    checkpoint_id: "cp-1".into(),
                },
                "\"method\":\"world.restore\"",
            ),
            (
                WorldRpcRequest::Score {
                    session_id: Some("sw-1".into()),
                    trajectory: WorldTrajectory {
                        scenario_id: "order-refund-01".into(),
                        seed: 42,
                        split: ScenarioSplit::Promotion,
                        actor_model: Some("scripted".into()),
                        turns: vec![],
                        outcome: Some(RolloutOutcome::Success),
                        final_state: json!({}),
                    },
                },
                "\"method\":\"world.score\"",
            ),
        ];

        for (req, expected_tag) in reqs {
            let wire = serde_json::to_string(&req).unwrap();
            assert!(
                wire.contains(expected_tag),
                "expected `{expected_tag}` in `{wire}`"
            );
            let _roundtrip: WorldRpcRequest = serde_json::from_str(&wire).unwrap();
        }
    }
}
