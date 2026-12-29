//! Turn classifier and anti-thinking-spiral recovery guard.
//!
//! Defends against empirical reasoning-model failure modes observed on live long-horizon traces:
//! 1. **Thinking spirals (`finish_reason=length` or `stop` with pure `reasoning_content`, zero
//!    content and zero tool calls):**
//!    - **Never** choke `max_tokens` (e.g. to 8K) while keeping `high`/`xhigh` effort active —
//!      empirical Terminal-Bench 4 traces showed that clamping `max_tokens` chops `<think>` mid-thought
//!      before `</think>`, guaranteeing repeated zero-tool `finish_reason=length` turns!
//!    - **Consecutive attempt 1 (KV-warm, zero prefix bust):** holds header `reasoning_effort`
//!      constant and appends a crisp action-forcing tail nudge telling the model to stop solving
//!      in its head and emit a concrete tool call immediately.
//!    - **Consecutive attempt 2 (break reasoning lock-up):** steps `reasoning_effort` down to `low`
//!      for one recovery turn (1 bounded re-prefill to rescue a genuinely stuck reasoning loop).
//!    - **Consecutive attempt 3 (guaranteed break):** disables thinking (`off`) for one turn so
//!      the model emits a concrete tool call or final answer immediately.
//!    - Resets consecutive streaks on every normal `ToolCalls`/`Final` turn so a 100-turn trajectory
//!      is never aborted by isolated one-off long reasoning turns.
//! 2. **Truncated tool calls (`finish_reason=length` with tool calls):** refuses mutating calls
//!    (`write`, `edit`, `bash`, `bash_input`, `spawn_agent`) with `ERROR:` tool results (never
//!    inserting a user message between `tool_calls` and their results), while allowing read-only
//!    calls to run.
//! 3. **Truncated text (`finish_reason=length` with partial content):** preserves the partial turn
//!    and injects a bounded resume instruction (max 3 consecutive).
//! 4. **Empty turns:** nudges up to 2 consecutive times without mutating header effort, and returns
//!    explicit `RecoveryAction::Exhausted` statuses when consecutive caps are reached (never false
//!    `"completed"`).

use alex_agentd::alex_llm::{ThinkingLevel, TurnResult};
use serde::{Deserialize, Serialize};

use crate::prompt::format_user_turn_with_context;

pub const MAX_SPIRAL_RECOVERIES: u32 = 3;
pub const MAX_LENGTH_RESUMES: u32 = 3;
pub const MAX_EMPTY_NUDGES: u32 = 2;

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
    matches!(name, "write" | "edit" | "bash" | "bash_input" | "task" | "spawn_agent")
}

/// Step down thinking effort by one effective provider tier on length-only thinking spirals:
/// - `XHigh` (`"xhigh"`) -> `High` (`"high"`)
/// - `High` (`"high"`) / `Medium` (`"high"` on Qwen4) -> `Low` (`"low"`)
/// - `Low` (`"low"`) / `Off` -> `Off`
///
/// Guarantees the serialized `reasoning_effort` actually decreases on attempt 1 so workers never
/// burn a second full output budget at the exact effective effort that just exhausted `max_tokens`.
pub fn step_down_one_tier(current: ThinkingLevel) -> ThinkingLevel {
    match current {
        ThinkingLevel::XHigh => ThinkingLevel::High,
        ThinkingLevel::High | ThinkingLevel::Medium => ThinkingLevel::Low,
        ThinkingLevel::Low | ThinkingLevel::Off => ThinkingLevel::Off,
    }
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
    pub consecutive_spirals: u32,
    pub consecutive_length_resumes: u32,
    pub consecutive_empty: u32,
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

    fn reset_streaks(&mut self) {
        self.consecutive_spirals = 0;
        self.consecutive_length_resumes = 0;
        self.consecutive_empty = 0;
    }

    pub fn decide(&mut self, verdict: TurnVerdict, base_thinking: ThinkingLevel) -> RecoveryAction {
        match verdict {
            TurnVerdict::Final | TurnVerdict::ToolCalls => {
                self.reset_streaks();
                RecoveryAction::Proceed
            }

            TurnVerdict::LengthWithTools => {
                self.consecutive_spirals = 0;
                self.consecutive_empty = 0;
                RecoveryAction::RefuseMutatingToolsFromCutTurn
            }

            // Anti-thinking-spiral 3-tier recovery ladder:
            //   - `LengthNoTools { has_content: false }` (hard `finish_reason=length` exhaustion
            //     with zero content/tools): step down effort IMMEDIATELY on attempt 1 (`xhigh->high`,
            //     `high->medium`, `medium->low`, `low->off`) so we never burn a second full output
            //     budget at the exact effort tier that just spiraled. Attempt 2 drops to `low`/`off`,
            //     Attempt 3 drops to `off`, Attempt 4 exhausts (`spiral_exhausted`).
            //   - `ThoughtOnly` (non-length reasoning-only turn): Attempt 1 holds header effort
            //     constant (KV-warm nudge), Attempt 2 steps down to `low`, Attempt 3 drops to `off`.
            TurnVerdict::ThoughtOnly | TurnVerdict::LengthNoTools { has_content: false } => {
                let is_length_exhaustion =
                    matches!(verdict, TurnVerdict::LengthNoTools { has_content: false });
                self.consecutive_length_resumes = 0;
                self.consecutive_empty = 0;
                if self.consecutive_spirals >= MAX_SPIRAL_RECOVERIES {
                    return RecoveryAction::Exhausted {
                        status: "spiral_exhausted",
                        keep_assistant_turn: false,
                    };
                }
                self.consecutive_spirals += 1;
                self.stats.spiral_recoveries += 1;
                let attempt = self.consecutive_spirals;
                let thinking_override = match attempt {
                    1 if is_length_exhaustion => {
                        let stepped = step_down_one_tier(base_thinking);
                        (stepped != base_thinking).then_some(stepped)
                    }
                    1 => None,
                    2 => {
                        let stepped = if is_length_exhaustion
                            && matches!(
                                base_thinking,
                                ThinkingLevel::High | ThinkingLevel::Medium | ThinkingLevel::Low
                            )
                        {
                            ThinkingLevel::Off
                        } else {
                            step_down_effort_for_recovery(base_thinking)
                        };
                        if stepped != base_thinking {
                            Some(stepped)
                        } else if base_thinking != ThinkingLevel::Off {
                            Some(ThinkingLevel::Off)
                        } else {
                            None
                        }
                    }
                    _ => (base_thinking != ThinkingLevel::Off).then_some(ThinkingLevel::Off),
                };
                let (mode_note, instruction) = match attempt {
                    1 if is_length_exhaustion => (
                        "Your previous turn exhausted its full output length budget on internal reasoning without emitting a tool call or response. Effort is stepped down one tier for this turn.",
                        "Stop solving the whole problem in your head — emit a concrete tool call (`bash`, `write`, `edit`, or `read`) now to prototype, inspect, or verify, and iterate from real output.",
                    ),
                    1 => (
                        "Your previous turn spent its reasoning without emitting a tool call or response.",
                        "Stop solving the whole problem in your head — emit a concrete tool call (`bash`, `write`, `edit`, or `read`) now to prototype, inspect, or verify, and iterate from real output.",
                    ),
                    2 => (
                        "Two consecutive turns produced only internal reasoning without any tool call or response. Effort is temporarily stepped down for this turn.",
                        "Keep reasoning strictly minimal and emit your next concrete tool call (`bash`, `write`, `edit`, or `read`) or final answer immediately.",
                    ),
                    _ => (
                        "Three consecutive turns produced only internal reasoning. Reasoning is disabled for this recovery turn.",
                        "Emit your next concrete tool call or concise final answer directly now.",
                    ),
                };
                let nudge = format_user_turn_with_context(
                    &[format!(
                        "<turn_recovery kind=\"thinking_spiral\" attempt=\"{attempt}/{MAX_SPIRAL_RECOVERIES}\">\n\
                         {mode_note}\n\
                         </turn_recovery>"
                    )],
                    instruction,
                );
                self.next_turn_thinking_override = thinking_override;
                self.next_turn_max_tokens_override = None;
                RecoveryAction::SteerAndContinue {
                    keep_assistant_turn: false,
                    user_nudge: nudge,
                    next_turn_thinking_override: thinking_override,
                    next_turn_max_tokens_override: None,
                    kind: "thinking_spiral",
                }
            }

            TurnVerdict::LengthNoTools { has_content: true } => {
                self.consecutive_spirals = 0;
                self.consecutive_empty = 0;
                if self.consecutive_length_resumes >= MAX_LENGTH_RESUMES {
                    return RecoveryAction::Exhausted {
                        status: "length_resume_exhausted",
                        keep_assistant_turn: true,
                    };
                }
                self.consecutive_length_resumes += 1;
                self.stats.length_resumes += 1;
                let attempt = self.consecutive_length_resumes;
                let nudge = format_user_turn_with_context(
                    &[format!(
                        "<turn_recovery kind=\"length_resume\" attempt=\"{attempt}/{MAX_LENGTH_RESUMES}\">\n\
                         Your previous response hit the output length limit before completing.\n\
                         </turn_recovery>"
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
                self.consecutive_spirals = 0;
                self.consecutive_length_resumes = 0;
                if self.consecutive_empty >= MAX_EMPTY_NUDGES {
                    return RecoveryAction::Exhausted {
                        status: "empty_turn_exhausted",
                        keep_assistant_turn: false,
                    };
                }
                self.consecutive_empty += 1;
                self.stats.empty_nudges += 1;
                let attempt = self.consecutive_empty;
                let nudge = format_user_turn_with_context(
                    &[format!(
                        "<turn_recovery kind=\"empty_turn\" attempt=\"{attempt}/{MAX_EMPTY_NUDGES}\">\n\
                         Your previous turn returned no content and no tool calls.\n\
                         </turn_recovery>"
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
    fn length_only_spiral_steps_down_effort_immediately_without_choking_max_tokens() {
        let mut guard = TurnGuardState::default();

        // Attempt 1 on LengthNoTools { has_content: false }: IMMEDIATELY steps down XHigh -> High
        // (never burning a second 16K+ turn at the exact effort that just exhausted max_tokens!).
        let a1 = guard.decide(TurnVerdict::LengthNoTools { has_content: false }, ThinkingLevel::XHigh);
        match a1 {
            RecoveryAction::SteerAndContinue {
                keep_assistant_turn,
                user_nudge,
                next_turn_thinking_override,
                next_turn_max_tokens_override,
                kind,
            } => {
                assert!(!keep_assistant_turn);
                assert_eq!(kind, "thinking_spiral");
                assert_eq!(
                    next_turn_thinking_override,
                    Some(ThinkingLevel::High),
                    "Attempt 1 on length-only spiral must immediately step down one effort tier"
                );
                assert_eq!(next_turn_max_tokens_override, None, "Must never choke max_tokens mid-thought");
                assert!(user_nudge.find("<turn_recovery").unwrap() < user_nudge.find("Stop solving").unwrap());
            }
            other => panic!("expected SteerAndContinue, got {other:?}"),
        }
        assert_eq!(guard.take_next_thinking_override(), Some(ThinkingLevel::High));
        assert_eq!(guard.take_next_max_tokens_override(), None);

        // Attempt 2: drops to Low.
        let a2 = guard.decide(TurnVerdict::LengthNoTools { has_content: false }, ThinkingLevel::XHigh);
        assert!(matches!(
            a2,
            RecoveryAction::SteerAndContinue {
                next_turn_thinking_override: Some(ThinkingLevel::Low),
                next_turn_max_tokens_override: None,
                ..
            }
        ));
        assert_eq!(guard.take_next_thinking_override(), Some(ThinkingLevel::Low));

        // Attempt 3: drops to Off.
        let a3 = guard.decide(TurnVerdict::LengthNoTools { has_content: false }, ThinkingLevel::XHigh);
        assert!(matches!(
            a3,
            RecoveryAction::SteerAndContinue {
                next_turn_thinking_override: Some(ThinkingLevel::Off),
                next_turn_max_tokens_override: None,
                ..
            }
        ));
        assert_eq!(guard.take_next_thinking_override(), Some(ThinkingLevel::Off));

        // Attempt 4: consecutive cap reached -> explicit spiral_exhausted.
        assert_eq!(
            guard.decide(TurnVerdict::LengthNoTools { has_content: false }, ThinkingLevel::XHigh),
            RecoveryAction::Exhausted {
                status: "spiral_exhausted",
                keep_assistant_turn: false,
            }
        );
        assert_eq!(guard.stats.spiral_recoveries, 3);

        // Verify High -> Low -> Off -> Exhausted actually steps down effective Qwen4 effort on every attempt!
        let mut g_high = TurnGuardState::default();
        let h1 = g_high.decide(TurnVerdict::LengthNoTools { has_content: false }, ThinkingLevel::High);
        assert!(matches!(
            h1,
            RecoveryAction::SteerAndContinue {
                next_turn_thinking_override: Some(ThinkingLevel::Low),
                ..
            }
        ));
        assert_ne!(
            ThinkingLevel::High.qwen4_effort(),
            ThinkingLevel::Low.qwen4_effort(),
            "High length-only attempt 1 must reduce effective serialized effort"
        );
        let h2 = g_high.decide(TurnVerdict::LengthNoTools { has_content: false }, ThinkingLevel::High);
        assert!(matches!(
            h2,
            RecoveryAction::SteerAndContinue {
                next_turn_thinking_override: Some(ThinkingLevel::Off),
                ..
            }
        ));

        // Low -> Off immediately on length-only attempt 1.
        let mut g_low = TurnGuardState::default();
        let l1 = g_low.decide(TurnVerdict::LengthNoTools { has_content: false }, ThinkingLevel::Low);
        assert!(matches!(
            l1,
            RecoveryAction::SteerAndContinue {
                next_turn_thinking_override: Some(ThinkingLevel::Off),
                ..
            }
        ));
    }

    #[test]
    fn non_length_thought_only_holds_effort_on_attempt_1_then_steps_down() {
        let mut guard = TurnGuardState::default();
        let a1 = guard.decide(TurnVerdict::ThoughtOnly, ThinkingLevel::High);
        assert!(matches!(
            a1,
            RecoveryAction::SteerAndContinue {
                next_turn_thinking_override: None,
                next_turn_max_tokens_override: None,
                ..
            }
        ));
        assert_eq!(guard.take_next_thinking_override(), None);

        let a2 = guard.decide(TurnVerdict::ThoughtOnly, ThinkingLevel::High);
        assert!(matches!(
            a2,
            RecoveryAction::SteerAndContinue {
                next_turn_thinking_override: Some(ThinkingLevel::Low),
                next_turn_max_tokens_override: None,
                ..
            }
        ));
    }

    #[test]
    fn spiral_streak_resets_after_normal_tool_turn() {
        let mut guard = TurnGuardState::default();
        for _ in 0..2 {
            assert!(matches!(
                guard.decide(TurnVerdict::ThoughtOnly, ThinkingLevel::High),
                RecoveryAction::SteerAndContinue { .. }
            ));
        }
        assert_eq!(guard.consecutive_spirals, 2);

        // A real tool-call turn resets consecutive streak while preserving total telemetry stats.
        assert_eq!(guard.decide(TurnVerdict::ToolCalls, ThinkingLevel::High), RecoveryAction::Proceed);
        assert_eq!(guard.consecutive_spirals, 0);
        assert_eq!(guard.stats.spiral_recoveries, 2);

        // Next isolated spiral starts back at Attempt 1 (KV-warm, constant effort).
        assert!(matches!(
            guard.decide(TurnVerdict::ThoughtOnly, ThinkingLevel::High),
            RecoveryAction::SteerAndContinue {
                next_turn_thinking_override: None,
                next_turn_max_tokens_override: None,
                ..
            }
        ));
        assert_eq!(guard.consecutive_spirals, 1);
        assert_eq!(guard.stats.spiral_recoveries, 3);

        // Verify High -> Low -> Off -> Exhausted actually steps down effective Qwen4 effort on every attempt!
        let mut g_high = TurnGuardState::default();
        let h1 = g_high.decide(TurnVerdict::LengthNoTools { has_content: false }, ThinkingLevel::High);
        assert!(matches!(
            h1,
            RecoveryAction::SteerAndContinue {
                next_turn_thinking_override: Some(ThinkingLevel::Low),
                ..
            }
        ));
        assert_ne!(
            ThinkingLevel::High.qwen4_effort(),
            ThinkingLevel::Low.qwen4_effort(),
            "High length-only attempt 1 must reduce effective serialized effort"
        );
        let h2 = g_high.decide(TurnVerdict::LengthNoTools { has_content: false }, ThinkingLevel::High);
        assert!(matches!(
            h2,
            RecoveryAction::SteerAndContinue {
                next_turn_thinking_override: Some(ThinkingLevel::Off),
                ..
            }
        ));

        // Low -> Off immediately on length-only attempt 1.
        let mut g_low = TurnGuardState::default();
        let l1 = g_low.decide(TurnVerdict::LengthNoTools { has_content: false }, ThinkingLevel::Low);
        assert!(matches!(
            l1,
            RecoveryAction::SteerAndContinue {
                next_turn_thinking_override: Some(ThinkingLevel::Off),
                ..
            }
        ));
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
