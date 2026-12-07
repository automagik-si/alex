//! Turn classifier and anti-thinking-spiral recovery guard.
//!
//! Defends against empirical Qwen4 failure modes observed on live `PRO6000-BR1` traces:
//! 1. **Thinking spirals (`finish_reason=length` or `stop` with pure `reasoning_content`, zero
//!    content and zero tool calls):** NEVER blindly replays the exact same prompt AND NEVER mutates
//!    `chat_template_kwargs.reasoning_effort` mid-run (Lab Job 37 P0-3: changing effort invalidates
//!    Qwen4 token ~5, forcing a full N-token re-prefill + 2x live KV footprint). Instead, holds
//!    header effort constant, caps recovery `max_tokens` (`SPIRAL_RECOVERY_MAX_TOKENS`), and appends
//!    a crisp action-forcing tail nudge (`prompt-context-order`).
//! 2. **Truncated tool calls (`finish_reason=length` with tool calls):** refuses mutating calls
//!    (`write`, `edit`, `bash`, `spawn_agent`) with `ERROR:` tool results (never inserting a user
//!    message between `tool_calls` and their results), while allowing read-only calls to run.
//! 3. **Truncated text (`finish_reason=length` with partial content):** preserves the partial turn
//!    and injects a bounded resume instruction (max 3 per run).
//! 4. **Empty turns:** nudges up to 2 times without mutating header effort, and returns explicit
//!    `RecoveryAction::Exhausted` statuses when caps are reached (never false `"completed"`).

use alex_agentd::alex_llm::{ThinkingLevel, TurnResult};
use serde::{Deserialize, Serialize};

use crate::prompt::format_user_turn_with_context;

pub const MAX_SPIRAL_RECOVERIES: u32 = 3;
pub const MAX_LENGTH_RESUMES: u32 = 3;
pub const MAX_EMPTY_NUDGES: u32 = 2;
/// Bounded decode token budget applied on anti-spiral recovery turns (keeps prompt prefix 100% KV-warm).
pub const SPIRAL_RECOVERY_MAX_TOKENS: u32 = 8_192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnVerdict {
    Final,
    ToolCalls,
    Empty,
    ThoughtOnly,
    LengthNoTools { has_content: bool },
    LengthWithTools,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnRetryStats {
    #[serde(default)]
    pub empty_nudges: u64,
    #[serde(default)]
    pub spiral_recoveries: u64,
    #[serde(default)]
    pub length_resumes: u64,
    #[serde(default)]
    pub truncated_mutating_refusals: u64,
}

impl TurnRetryStats {
    pub fn is_empty(&self) -> bool {
        self.empty_nudges == 0
            && self.spiral_recoveries == 0
            && self.length_resumes == 0
            && self.truncated_mutating_refusals == 0
    }
}

/// Classify a completed model turn before deciding whether to execute tools, recover, or run the gate.
pub fn classify_turn(res: &TurnResult) -> TurnVerdict {
    let is_length = res
        .finish_reason
        .as_deref()
        .is_some_and(|fr| fr.eq_ignore_ascii_case("length"));
    let has_tools = !res.tool_calls.is_empty();
    let has_content = !res.content.trim().is_empty();
    let has_reasoning = res
        .reasoning_content
        .as_deref()
        .is_some_and(|r| !r.trim().is_empty());

    if is_length {
        if has_tools {
            return TurnVerdict::LengthWithTools;
        }
        return TurnVerdict::LengthNoTools { has_content };
    }
    if has_tools {
        return TurnVerdict::ToolCalls;
    }
    if has_content {
        return TurnVerdict::Final;
    }
    if has_reasoning {
        return TurnVerdict::ThoughtOnly;
    }
    TurnVerdict::Empty
}

/// Returns true for tools that mutate workspace state or spawn side effects (refused on cut turns).
pub fn is_mutating_or_side_effect_tool(name: &str) -> bool {
    matches!(name, "write" | "edit" | "bash" | "bash_input" | "spawn_agent")
}

/// Step down thinking effort for one anti-spiral recovery turn (`xhigh`/`high`/`medium` -> `low`).
pub fn step_down_effort_for_recovery(current: ThinkingLevel) -> ThinkingLevel {
    match current {
        ThinkingLevel::XHigh | ThinkingLevel::High | ThinkingLevel::Medium => ThinkingLevel::Low,
        ThinkingLevel::Low => ThinkingLevel::Low,
        ThinkingLevel::Off => ThinkingLevel::Off,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryAction {
    /// Proceed normally (final text answer or normal tool execution).
    Proceed,
    /// Do NOT keep the empty/spiral turn as final; inject an append-only steering user turn
    /// while holding header `reasoning_effort` constant (Lab Job 37 P0-3).
    SteerAndContinue {
        keep_assistant_turn: bool,
        user_nudge: String,
        next_turn_thinking_override: Option<ThinkingLevel>,
        next_turn_max_tokens_override: Option<u32>,
        kind: &'static str,
    },
    /// Execute read-only calls normally, but refuse every mutating call with `ERROR:` tool results.
    RefuseMutatingToolsFromCutTurn,
    /// Recovery cap exhausted without producing a valid completion (never falsely mark `"completed"`).
    Exhausted {
        status: &'static str,
        keep_assistant_turn: bool,
    },
}

#[derive(Debug, Default)]
pub struct TurnGuardState {
    pub stats: TurnRetryStats,
    pub next_turn_thinking_override: Option<ThinkingLevel>,
    pub next_turn_max_tokens_override: Option<u32>,
}

impl TurnGuardState {
    pub fn take_next_thinking_override(&mut self) -> Option<ThinkingLevel> {
        self.next_turn_thinking_override.take()
    }

    pub fn take_next_max_tokens_override(&mut self) -> Option<u32> {
        self.next_turn_max_tokens_override.take()
    }

    pub fn decide(&mut self, verdict: TurnVerdict, _base_thinking: ThinkingLevel) -> RecoveryAction {
        match verdict {
            TurnVerdict::Final | TurnVerdict::ToolCalls => RecoveryAction::Proceed,

            TurnVerdict::LengthWithTools => RecoveryAction::RefuseMutatingToolsFromCutTurn,

            // Anti-thinking-spiral defense (Lab Job 37 P0-3):
            // NEVER mutate header `reasoning_effort` (busts Qwen4 token ~5 RadixAttention KV prefix).
            // Instead, hold effort constant, bound recovery decode budget, and append a crisp tail nudge.
            TurnVerdict::ThoughtOnly | TurnVerdict::LengthNoTools { has_content: false } => {
                if (self.stats.spiral_recoveries as u32) >= MAX_SPIRAL_RECOVERIES {
                    return RecoveryAction::Exhausted {
                        status: "spiral_exhausted",
                        keep_assistant_turn: false,
                    };
                }
                self.stats.spiral_recoveries += 1;
                let nudge = format_user_turn_with_context(
                    &[format!(
                        "<turn_recovery kind=\"thinking_spiral\" attempt=\"{}/{MAX_SPIRAL_RECOVERIES}\" max_tokens_cap=\"{SPIRAL_RECOVERY_MAX_TOKENS}\">\n\
                         Your previous turn spent its reasoning budget without emitting a tool call or response.\n\
                         </turn_recovery>",
                        self.stats.spiral_recoveries,
                    )],
                    "Keep reasoning strictly brief and emit your concrete next tool call (or concise final answer) immediately.",
                );
                self.next_turn_thinking_override = None;
                self.next_turn_max_tokens_override = Some(SPIRAL_RECOVERY_MAX_TOKENS);
                RecoveryAction::SteerAndContinue {
                    keep_assistant_turn: false,
                    user_nudge: nudge,
                    next_turn_thinking_override: None,
                    next_turn_max_tokens_override: Some(SPIRAL_RECOVERY_MAX_TOKENS),
                    kind: "thinking_spiral",
                }
            }

            TurnVerdict::LengthNoTools { has_content: true } => {
                if (self.stats.length_resumes as u32) >= MAX_LENGTH_RESUMES {
                    return RecoveryAction::Exhausted {
                        status: "length_resume_exhausted",
                        keep_assistant_turn: true,
                    };
                }
                self.stats.length_resumes += 1;
                let nudge = format_user_turn_with_context(
                    &[format!(
                        "<turn_recovery kind=\"length_resume\" attempt=\"{}/{MAX_LENGTH_RESUMES}\">\n\
                         Your previous response hit the output length limit before completing.\n\
                         </turn_recovery>",
                        self.stats.length_resumes,
                    )],
                    "Continue from where you stopped without repeating prior text, or call the next required tool.",
                );
                self.next_turn_thinking_override = None;
                self.next_turn_max_tokens_override = None;
                RecoveryAction::SteerAndContinue {
                    keep_assistant_turn: true,
                    user_nudge: nudge,
                    next_turn_thinking_override: None,
                    next_turn_max_tokens_override: None,
                    kind: "length_resume",
                }
            }

            TurnVerdict::Empty => {
                if (self.stats.empty_nudges as u32) >= MAX_EMPTY_NUDGES {
                    return RecoveryAction::Exhausted {
                        status: "empty_turn_exhausted",
                        keep_assistant_turn: false,
                    };
                }
                self.stats.empty_nudges += 1;
                let nudge = format_user_turn_with_context(
                    &[format!(
                        "<turn_recovery kind=\"empty_turn\" attempt=\"{}/{MAX_EMPTY_NUDGES}\">\n\
                         Your previous turn returned no content and no tool calls.\n\
                         </turn_recovery>",
                        self.stats.empty_nudges,
                    )],
                    "Continue the task: emit your next tool call or provide a complete final answer.",
                );
                self.next_turn_thinking_override = None;
                self.next_turn_max_tokens_override = None;
                RecoveryAction::SteerAndContinue {
                    keep_assistant_turn: false,
                    user_nudge: nudge,
                    next_turn_thinking_override: None,
                    next_turn_max_tokens_override: None,
                    kind: "empty_turn",
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alex_agentd::alex_llm::{TokenUsage, ToolCall, TurnTiming};

    fn mk_turn(content: &str, reasoning: Option<&str>, tools: Vec<ToolCall>, fr: Option<&str>) -> TurnResult {
        TurnResult {
            content: content.to_string(),
            reasoning_content: reasoning.map(str::to_string),
            tool_calls: tools,
            finish_reason: fr.map(str::to_string),
            usage: TokenUsage::default(),
            timing: TurnTiming::default(),
        }
    }

    #[test]
    fn classifies_all_turn_shapes_accurately() {
        assert_eq!(classify_turn(&mk_turn("Done.", Some("ok"), vec![], Some("stop"))), TurnVerdict::Final);
        assert_eq!(classify_turn(&mk_turn("", None, vec![], Some("stop"))), TurnVerdict::Empty);
        assert_eq!(
            classify_turn(&mk_turn("", Some("still thinking..."), vec![], Some("stop"))),
            TurnVerdict::ThoughtOnly
        );
        assert_eq!(
            classify_turn(&mk_turn("", Some("32k spiral..."), vec![], Some("length"))),
            TurnVerdict::LengthNoTools { has_content: false }
        );
        assert_eq!(
            classify_turn(&mk_turn("partial text", Some("ok"), vec![], Some("length"))),
            TurnVerdict::LengthNoTools { has_content: true }
        );
        let tc = ToolCall { id: "1".into(), name: "write".into(), arguments: "{".into() };
        assert_eq!(classify_turn(&mk_turn("", None, vec![tc.clone()], Some("length"))), TurnVerdict::LengthWithTools);
        assert_eq!(classify_turn(&mk_turn("", None, vec![tc], Some("tool_calls"))), TurnVerdict::ToolCalls);
    }

    #[test]
    fn spiral_recovery_holds_header_effort_constant_and_caps_recovery_tokens() {
        let mut guard = TurnGuardState::default();
        let action = guard.decide(TurnVerdict::LengthNoTools { has_content: false }, ThinkingLevel::XHigh);
        match action {
            RecoveryAction::SteerAndContinue {
                keep_assistant_turn,
                user_nudge,
                next_turn_thinking_override,
                next_turn_max_tokens_override,
                kind,
            } => {
                assert!(!keep_assistant_turn);
                assert_eq!(kind, "thinking_spiral");
                assert_eq!(next_turn_thinking_override, None, "P0-3: must NEVER mutate header reasoning_effort");
                assert_eq!(next_turn_max_tokens_override, Some(SPIRAL_RECOVERY_MAX_TOKENS));
                assert!(user_nudge.find("<turn_recovery").unwrap() < user_nudge.find("Keep reasoning").unwrap());
            }
            other => panic!("expected SteerAndContinue, got {other:?}"),
        }
        assert_eq!(guard.take_next_thinking_override(), None);
        assert_eq!(guard.take_next_max_tokens_override(), Some(SPIRAL_RECOVERY_MAX_TOKENS));
        assert_eq!(guard.take_next_max_tokens_override(), None);
        assert_eq!(guard.stats.spiral_recoveries, 1);
    }

    #[test]
    fn spiral_recovery_is_strictly_bounded() {
        let mut guard = TurnGuardState::default();
        for _ in 0..MAX_SPIRAL_RECOVERIES {
            assert!(matches!(
                guard.decide(TurnVerdict::ThoughtOnly, ThinkingLevel::High),
                RecoveryAction::SteerAndContinue { .. }
            ));
        }
        assert_eq!(
            guard.decide(TurnVerdict::ThoughtOnly, ThinkingLevel::High),
            RecoveryAction::Exhausted {
                status: "spiral_exhausted",
                keep_assistant_turn: false,
            }
        );
    }

    #[test]
    fn empty_and_length_exhaustion_return_explicit_non_completed_statuses() {
        let mut g1 = TurnGuardState::default();
        for _ in 0..MAX_EMPTY_NUDGES {
            assert!(matches!(g1.decide(TurnVerdict::Empty, ThinkingLevel::High), RecoveryAction::SteerAndContinue { .. }));
        }
        assert_eq!(
            g1.decide(TurnVerdict::Empty, ThinkingLevel::High),
            RecoveryAction::Exhausted {
                status: "empty_turn_exhausted",
                keep_assistant_turn: false,
            }
        );

        let mut g2 = TurnGuardState::default();
        for _ in 0..MAX_LENGTH_RESUMES {
            assert!(matches!(
                g2.decide(TurnVerdict::LengthNoTools { has_content: true }, ThinkingLevel::High),
                RecoveryAction::SteerAndContinue { .. }
            ));
        }
        assert_eq!(
            g2.decide(TurnVerdict::LengthNoTools { has_content: true }, ThinkingLevel::High),
            RecoveryAction::Exhausted {
                status: "length_resume_exhausted",
                keep_assistant_turn: true,
            }
        );
    }
}
