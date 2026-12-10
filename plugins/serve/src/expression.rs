//! Universal, unbiased conscious expression layer for `alex-serve` (Option A).
//!
//! Emits structured `thread/expression/updated` signals across three clean layers:
//! 1. **Lifecycle** (0 ms, 0 tokens): `turn/started -> focused`, error -> `sad`, idle -> `calm`.
//! 2. **Voice brain** (`live_voice.rs`, 0 extra calls): tightened `speak` tool enum + subtle
//!    Drama 3 inline tag fallback when the spoken text carries none, with rolling inertia.
//! 3. **Reply side-pass (Shared-KV RadixAttention Prefix Fork + Rolling Inertia)**:
//!    reuses the exact live thread conversation prefix (`thread.messages`, same model, same
//!    `tools`, same `session_id`) so SGLang RadixAttention hits ~99% KV cache, appending only
//!    one temporary `[expression-tick]` check message (never persisted into `thread.messages`)
//!    with the current expression + dwell time so Alex stays composed and human rather than
//!    oscillating on every turn. Consciously returns `null` for dry JSON/code/terminal output.

use std::time::{Duration, Instant};

use alex_agentd::alex_llm::{
    AlexLlmClient, ChatMessage, RequestOverrides, StreamTurnOpts, ThinkingLevel, ToolDef,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Closed 7-state canonical expression vocabulary (100% renderer-agnostic).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Expression {
    Calm,
    Pleased,
    Delighted,
    Focused,
    Curious,
    Asleep,
    Sad,
}

impl Expression {
    pub const ALL: [&'static str; 7] = [
        "calm",
        "pleased",
        "delighted",
        "focused",
        "curious",
        "asleep",
        "sad",
    ];

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "calm" => Some(Self::Calm),
            "pleased" => Some(Self::Pleased),
            "delighted" => Some(Self::Delighted),
            "focused" => Some(Self::Focused),
            "curious" => Some(Self::Curious),
            "asleep" => Some(Self::Asleep),
            "sad" => Some(Self::Sad),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Calm => "calm",
            Self::Pleased => "pleased",
            Self::Delighted => "delighted",
            Self::Focused => "focused",
            Self::Curious => "curious",
            Self::Asleep => "asleep",
            Self::Sad => "sad",
        }
    }

    pub const fn default_intensity(self) -> f32 {
        match self {
            Self::Calm => 0.35,
            Self::Pleased => 0.65,
            Self::Delighted => 0.85,
            Self::Focused => 0.65,
            Self::Curious => 0.6,
            Self::Asleep => 0.4,
            Self::Sad => 0.6,
        }
    }

    /// Subtle Drama 3 inline delivery tag when the spoken utterance carries no explicit `(...)` tag.
    pub const fn drama3_prefix_tag(self) -> Option<&'static str> {
        match self {
            Self::Delighted => Some("(excited)"),
            Self::Pleased => Some("(warm)"),
            Self::Curious => Some("(curious)"),
            Self::Sad => Some("(empathetic)"),
            Self::Asleep => Some("(soft)"),
            Self::Calm | Self::Focused => None,
        }
    }
}

/// Origin layer for a `thread/expression/updated` notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExpressionSource {
    Lifecycle,
    Voice,
    Reply,
}

impl ExpressionSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lifecycle => "lifecycle",
            Self::Voice => "voice",
            Self::Reply => "reply",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "lifecycle" => Some(Self::Lifecycle),
            "voice" => Some(Self::Voice),
            "reply" => Some(Self::Reply),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ExpressionUpdate {
    pub expression: Option<Expression>,
    pub intensity: f32,
    pub source: ExpressionSource,
    pub reason: Option<String>,
}

impl ExpressionUpdate {
    pub fn some(expression: Expression, intensity: Option<f32>, source: ExpressionSource) -> Self {
        let clamped = intensity
            .unwrap_or_else(|| expression.default_intensity())
            .clamp(0.0, 1.0);
        Self {
            expression: Some(expression),
            intensity: clamped,
            source,
            reason: None,
        }
    }

    pub fn none(source: ExpressionSource, reason: Option<String>) -> Self {
        Self {
            expression: None,
            intensity: 0.0,
            source,
            reason,
        }
    }

    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        let r = reason.into();
        if !r.trim().is_empty() {
            self.reason = Some(r);
        }
        self
    }

    /// Exact Codex App-Server `thread/expression/updated` notification params.
    pub fn to_codex_params(&self, thread_id: &str) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("threadId".into(), json!(thread_id));
        obj.insert(
            "expression".into(),
            match self.expression {
                Some(e) => json!(e.as_str()),
                None => Value::Null,
            },
        );
        obj.insert(
            "intensity".into(),
            json!(((self.intensity.clamp(0.0, 1.0) as f64) * 1000.0).round() / 1000.0),
        );
        obj.insert("source".into(), json!(self.source.as_str()));
        if let Some(ref reason) = self.reason {
            obj.insert("reason".into(), json!(reason));
        }
        Value::Object(obj)
    }

    /// FramelessBidi `/v1/live` event bridged by `codex_rpc` into `thread/expression/updated`.
    pub fn to_frameless_event(&self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("type".into(), json!("expression.updated"));
        obj.insert(
            "expression".into(),
            match self.expression {
                Some(e) => json!(e.as_str()),
                None => Value::Null,
            },
        );
        obj.insert(
            "intensity".into(),
            json!(((self.intensity.clamp(0.0, 1.0) as f64) * 1000.0).round() / 1000.0),
        );
        obj.insert("source".into(), json!(self.source.as_str()));
        if let Some(ref reason) = self.reason {
            obj.insert("reason".into(), json!(reason));
        }
        Value::Object(obj)
    }
}

/// Outcome of a Layer 3 Shared-KV `[expression-tick]` check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpressionTickDecision {
    /// Keep the settled expression unchanged (rolling inertia — stay composed and human).
    Hold,
    /// Consciously neutralize expression (`null`), e.g. for dry or neutral output.
    Clear,
    /// Transition to a new canonical emotional state.
    Set(Expression),
}

/// Rolling expression state tracked on `ThreadState` and `LiveSessionState`.
///
/// Separates the settled conversational expression (`last_expression`, `last_expression_at`)
/// from transient working states (`emitted_expression`, e.g. `focused` during `turn/started`)
/// so holding naturally across turns preserves accurate dwell time without getting stuck on
/// `focused` or bouncing like a cartoon every turn.
#[derive(Debug, Clone, Default)]
pub struct ExpressionInertia {
    pub last_expression: Option<Expression>,
    pub last_expression_at: Option<Instant>,
    pub emitted_expression: Option<Expression>,
}

impl ExpressionInertia {
    /// Snapshot `(last_expression, dwell_seconds)` for the next `[expression-tick]`.
    pub fn snapshot(&self) -> (Option<Expression>, u64) {
        self.snapshot_at(Instant::now())
    }

    pub fn snapshot_at(&self, now: Instant) -> (Option<Expression>, u64) {
        let dwell = self
            .last_expression_at
            .map(|t| now.saturating_duration_since(t).as_secs())
            .unwrap_or(0);
        (self.last_expression, dwell)
    }

    /// Record a transient lifecycle working state (e.g. `turn/started -> focused`) without
    /// clobbering the settled conversational expression or resetting its dwell timer.
    pub fn record_working(&mut self, expr: Expression) {
        self.emitted_expression = Some(expr);
    }

    /// Record a settled expression from lifecycle terminal states, voice turns, or dry-null.
    pub fn record_settled(&mut self, expr: Option<Expression>) {
        self.record_settled_at(expr, Instant::now());
    }

    pub fn record_settled_at(&mut self, expr: Option<Expression>, now: Instant) {
        if self.last_expression != expr || self.last_expression_at.is_none() {
            self.last_expression = expr;
            self.last_expression_at = Some(now);
        }
        self.emitted_expression = expr;
    }

    /// Apply a `[expression-tick]` decision and return the wire update to emit (if any).
    ///
    /// - `Hold` keeps `last_expression` and `last_expression_at` untouched; emits a restore frame
    ///   (`reason: "hold"`) only if the wire was temporarily showing a working state like `focused`,
    ///   and emits `None` (zero redundant wire frames) if already synchronized.
    /// - `Set(e)` with `Some(e) == last_expression` behaves as a composed inertia hold (dwell
    ///   timer preserved).
    /// - `Set(e)` with a genuine shift updates `last_expression` + `last_expression_at`.
    pub fn apply_tick(
        &mut self,
        decision: ExpressionTickDecision,
        source: ExpressionSource,
    ) -> Option<ExpressionUpdate> {
        self.apply_tick_at(decision, source, Instant::now())
    }

    pub fn apply_tick_at(
        &mut self,
        decision: ExpressionTickDecision,
        source: ExpressionSource,
        now: Instant,
    ) -> Option<ExpressionUpdate> {
        match decision {
            ExpressionTickDecision::Hold => {
                if self.emitted_expression != self.last_expression {
                    self.emitted_expression = self.last_expression;
                    Some(match self.last_expression {
                        Some(e) => ExpressionUpdate::some(e, None, source).with_reason("hold"),
                        None => ExpressionUpdate::none(source, Some("hold".into())),
                    })
                } else {
                    None
                }
            }
            ExpressionTickDecision::Clear => {
                if self.last_expression.is_some() || self.last_expression_at.is_none() {
                    self.last_expression = None;
                    self.last_expression_at = Some(now);
                }
                if self.emitted_expression.is_some() {
                    self.emitted_expression = None;
                    Some(ExpressionUpdate::none(source, None))
                } else {
                    None
                }
            }
            ExpressionTickDecision::Set(e) => {
                if self.last_expression == Some(e) {
                    // Model named the same state we already hold — preserve dwell timer.
                    if self.emitted_expression != Some(e) {
                        self.emitted_expression = Some(e);
                        Some(ExpressionUpdate::some(e, None, source).with_reason("hold"))
                    } else {
                        None
                    }
                } else {
                    self.last_expression = Some(e);
                    self.last_expression_at = Some(now);
                    self.emitted_expression = Some(e);
                    Some(ExpressionUpdate::some(e, None, source))
                }
            }
        }
    }
}

/// Apply a subtle Drama 3 inline tag prefix only when `text` does not already carry one.
pub fn apply_drama3_expression_tag(text: &str, expression: Option<Expression>) -> String {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.starts_with('(') {
        return trimmed.to_string();
    }
    if let Some(tag) = expression.and_then(Expression::drama3_prefix_tag) {
        format!("{tag} {trimmed}")
    } else {
        trimmed.to_string()
    }
}

/// Zero-token pre-filter detecting dry JSON, code, unified diffs, markdown tables, or raw
/// terminal output where no artificial emotion should be projected (`expression = null`).
pub fn looks_dry_technical_reply(reply: &str) -> bool {
    let trimmed = reply.trim();
    if trimmed.is_empty() {
        return true;
    }
    if (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
    {
        return true;
    }
    if trimmed.contains("```") || trimmed.contains("diff --git ") || trimmed.contains("@@ -") {
        return true;
    }
    let table_lines = trimmed
        .lines()
        .filter(|l| {
            let t = l.trim();
            t.starts_with('|') && t.ends_with('|') && t.matches('|').count() >= 3
        })
        .count();
    if table_lines >= 2 {
        return true;
    }
    let log_lines = trimmed
        .lines()
        .filter(|l| {
            let t = l.trim();
            t.starts_with("$ ")
                || t.starts_with("error[E")
                || t.starts_with("Traceback (most recent call last):")
                || t.starts_with("at ")
        })
        .count();
    log_lines >= 2
}

/// Format the compact trailing `[expression-tick]` prompt appended temporarily onto the live
/// conversation prefix (never persisted back into `thread.messages`).
pub fn format_expression_tick_prompt(last_expression: Option<Expression>, dwell_secs: u64) -> String {
    let current = last_expression.map(Expression::as_str).unwrap_or("none");
    format!(
        "[expression-tick] Do NOT invoke any tools. Current expression: {current} (held {dwell_secs}s). \
         Seeing the full conversation above, reply ONLY with JSON \
         {{\"expression\": <state|null>, \"hold\": true|false}} where <state> is one of \
         \"calm\", \"pleased\", \"delighted\", \"focused\", \"curious\", \"asleep\", \"sad\", or null. \
         Default to hold/null unless the emotional beat genuinely shifted — stay composed and human, never overreact."
    )
}

/// Build the Shared-KV RadixAttention prefix-fork message list: byte-identical clone of
/// `live_messages` (stripping any unpaired trailing `Assistant { tool_calls }`) plus ONE
/// temporary trailing `[expression-tick]` user check message.
pub fn build_expression_tick_messages(
    live_messages: &[ChatMessage],
    last_expression: Option<Expression>,
    dwell_secs: u64,
) -> Vec<ChatMessage> {
    let mut fork_msgs = Vec::with_capacity(live_messages.len() + 1);
    fork_msgs.extend(live_messages.iter().cloned());
    while matches!(
        fork_msgs.last(),
        Some(ChatMessage::Assistant { tool_calls, .. }) if !tool_calls.is_empty()
    ) {
        fork_msgs.pop();
    }
    fork_msgs.push(ChatMessage::user_text(format_expression_tick_prompt(
        last_expression,
        dwell_secs,
    )));
    fork_msgs
}

/// Strictly parse `[expression-tick]` JSON output `{"expression": <state|null>, "hold": true|false}`.
/// Fails closed to `ExpressionTickDecision::Hold` on malformed/invalid outputs so transient glitches
/// never cause expression flicker.
pub fn parse_expression_tick_output(raw: &str) -> ExpressionTickDecision {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return ExpressionTickDecision::Hold;
    }
    let candidate = trimmed
        .strip_prefix("```json")
        .or_else(|| trimmed.strip_prefix("```"))
        .map(str::trim)
        .map(|s| s.strip_suffix("```").unwrap_or(s).trim())
        .unwrap_or(trimmed);

    let Some(start) = candidate.find('{') else {
        return ExpressionTickDecision::Hold;
    };
    let slice = &candidate[start..];
    let mut de = serde_json::Deserializer::from_str(slice).into_iter::<Value>();
    let Some(Ok(obj)) = de.next() else {
        return ExpressionTickDecision::Hold;
    };
    if obj.get("hold").and_then(Value::as_bool) == Some(true) {
        return ExpressionTickDecision::Hold;
    }
    match obj.get("expression") {
        Some(Value::Null) => ExpressionTickDecision::Clear,
        Some(Value::String(s)) => match Expression::parse(s) {
            Some(expr) => ExpressionTickDecision::Set(expr),
            None => ExpressionTickDecision::Hold,
        },
        None if obj.get("hold").and_then(Value::as_bool) == Some(false) => {
            ExpressionTickDecision::Clear
        }
        _ => ExpressionTickDecision::Hold,
    }
}

/// Execute the Layer 3 Shared-KV RadixAttention Prefix Fork `[expression-tick]`.
///
/// Keeps `live_messages`, `tools` (`disable_tools: false` -> `tool_choice: "auto"`), `model`,
/// and `session_id` byte-identical to the live turn so SGLang RadixAttention serves the entire
/// conversation prefix straight from KV cache (~99% hit rate, near-zero prefill).
/// Never panics; fails closed to `ExpressionTickDecision::Hold` on timeout, error, or tool call.
pub async fn classify_reply_expression_radix_fork(
    client: &AlexLlmClient,
    live_messages: &[ChatMessage],
    tools: &[ToolDef],
    session_id: &str,
    last_expression: Option<Expression>,
    dwell_secs: u64,
) -> ExpressionTickDecision {
    let fork_msgs = build_expression_tick_messages(live_messages, last_expression, dwell_secs);
    let opts = StreamTurnOpts {
        overrides: RequestOverrides {
            thinking_override: Some(ThinkingLevel::Off),
            temperature_override: Some(0.0),
            max_tokens_override: Some(32),
            disable_tools: false,
        },
        session_id: Some(session_id.to_string()),
        alex_turn_kind: Some("expression_tick"),
        replay_after_deltas: false,
        max_transient_attempts: 1,
        ..StreamTurnOpts::default()
    };
    let fut = client.stream_turn_with_opts(&fork_msgs, tools, opts, |_| {});
    let Ok(Ok(turn)) = tokio::time::timeout(Duration::from_secs(5), fut).await else {
        return ExpressionTickDecision::Hold;
    };
    if !turn.tool_calls.is_empty() {
        return ExpressionTickDecision::Hold;
    }
    parse_expression_tick_output(&turn.content)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closed_enum_parses_only_canonical_seven_states() {
        for name in Expression::ALL {
            let parsed = Expression::parse(name).expect("canonical state must parse");
            assert_eq!(parsed.as_str(), name);
        }
        assert_eq!(Expression::parse("  DELIGHTED "), Some(Expression::Delighted));
        assert_eq!(Expression::parse("owl_happy"), None);
        assert_eq!(Expression::parse("angry"), None);
        assert_eq!(Expression::parse(""), None);
    }

    #[test]
    fn drama3_prefix_tag_preserves_existing_tags_and_maps_subtle_defaults() {
        assert_eq!(
            apply_drama3_expression_tag(
                "Great news, everything passed!",
                Some(Expression::Delighted)
            ),
            "(excited) Great news, everything passed!"
        );
        assert_eq!(
            apply_drama3_expression_tag("(laughing) Great news!", Some(Expression::Delighted)),
            "(laughing) Great news!"
        );
        assert_eq!(
            apply_drama3_expression_tag("Everything is steady.", Some(Expression::Calm)),
            "Everything is steady."
        );
    }

    #[test]
    fn dry_technical_filter_returns_null_for_json_code_and_tables() {
        assert!(looks_dry_technical_reply("{\"ok\":true,\"count\":4}"));
        assert!(looks_dry_technical_reply(
            "Here is the fix:\n```rust\nfn f() {}\n```"
        ));
        assert!(looks_dry_technical_reply(
            "| A | B |\n|---|---|\n| 1 | 2 |"
        ));
        assert!(!looks_dry_technical_reply(
            "Awesome — all 24 tests are green and ready to merge!"
        ));
    }

    #[test]
    fn expression_tick_prompt_fork_and_parser_enforce_shared_kv_inertia_contract() {
        let history = vec![
            ChatMessage::System("You are Alex.".into()),
            ChatMessage::user_text("Did CI pass?"),
            ChatMessage::Assistant {
                content: Some("Yes, all green!".into()),
                reasoning_content: None,
                tool_calls: vec![],
            },
        ];
        let fork = build_expression_tick_messages(&history, Some(Expression::Pleased), 42);
        assert_eq!(fork.len(), history.len() + 1);
        // Exact prefix preserved byte-for-byte for RadixAttention KV reuse.
        assert_eq!(format!("{:?}", &fork[..history.len()]), format!("{:?}", &history));
        let tail_dbg = format!("{:?}", fork.last().unwrap());
        assert!(tail_dbg.contains("[expression-tick]"));
        assert!(tail_dbg.contains("Current expression: pleased (held 42s)"));
        assert!(tail_dbg.contains("Do NOT invoke any tools"));

        assert_eq!(
            parse_expression_tick_output("{\"expression\":\"pleased\",\"hold\":false}"),
            ExpressionTickDecision::Set(Expression::Pleased)
        );
        assert_eq!(
            parse_expression_tick_output("{\"expression\":null,\"hold\":true}"),
            ExpressionTickDecision::Hold
        );
        assert_eq!(
            parse_expression_tick_output("{\"expression\":\"delighted\",\"hold\":true}"),
            ExpressionTickDecision::Hold
        );
        assert_eq!(
            parse_expression_tick_output("```json\n{\"expression\": null, \"hold\": false}\n```"),
            ExpressionTickDecision::Clear
        );
        assert_eq!(
            parse_expression_tick_output("{\"expression\":\"ecstatic\",\"hold\":false}"),
            ExpressionTickDecision::Hold
        );
        assert_eq!(
            parse_expression_tick_output("not json"),
            ExpressionTickDecision::Hold
        );
    }

    #[test]
    fn expression_inertia_holds_dwell_across_working_turns_without_clown_oscillation() {
        let t0 = Instant::now();
        let mut inertia = ExpressionInertia::default();

        // Turn 1 starts -> working focused (does not set settled expression).
        inertia.record_working(Expression::Focused);
        assert_eq!(inertia.snapshot_at(t0), (None, 0));

        // Turn 1 settles -> delighted at t0 + 2s.
        let t1 = t0 + Duration::from_secs(2);
        let u1 = inertia
            .apply_tick_at(
                ExpressionTickDecision::Set(Expression::Delighted),
                ExpressionSource::Reply,
                t1,
            )
            .expect("genuine shift must emit");
        assert_eq!(u1.expression, Some(Expression::Delighted));
        assert_eq!(u1.reason, None);

        // Continuous Hz-rate hold tick while already on delighted -> zero redundant wire events!
        let t2 = t1 + Duration::from_secs(5);
        assert_eq!(
            inertia.apply_tick_at(ExpressionTickDecision::Hold, ExpressionSource::Reply, t2),
            None
        );
        assert_eq!(inertia.snapshot_at(t2), (Some(Expression::Delighted), 5));

        // Turn 2 starts -> transient focused; settled state & dwell remain delighted!
        inertia.record_working(Expression::Focused);
        let t3 = t1 + Duration::from_secs(18);
        assert_eq!(inertia.snapshot_at(t3), (Some(Expression::Delighted), 18));

        // Turn 2 completes with hold:true -> restores delighted cleanly & preserves 18s dwell!
        let u3 = inertia
            .apply_tick_at(ExpressionTickDecision::Hold, ExpressionSource::Reply, t3)
            .expect("must restore held face after transient focused");
        assert_eq!(u3.expression, Some(Expression::Delighted));
        assert_eq!(u3.reason.as_deref(), Some("hold"));
        assert_eq!(inertia.snapshot_at(t3), (Some(Expression::Delighted), 18));

        // Clear settles to null.
        let t4 = t3 + Duration::from_secs(4);
        let u4 = inertia
            .apply_tick_at(ExpressionTickDecision::Clear, ExpressionSource::Reply, t4)
            .expect("clear from delighted must emit null");
        assert_eq!(u4.expression, None);
        assert_eq!(inertia.snapshot_at(t4), (None, 0));
    }

    #[test]
    fn codex_notification_params_match_wire_schema() {
        let u = ExpressionUpdate::some(Expression::Curious, Some(1.4), ExpressionSource::Voice)
            .with_reason("follow-up question");
        let v = u.to_codex_params("thr_1");
        assert_eq!(v["threadId"], "thr_1");
        assert_eq!(v["expression"], "curious");
        assert_eq!(v["intensity"], 1.0);
        assert_eq!(v["source"], "voice");
        assert_eq!(v["reason"], "follow-up question");

        let n = ExpressionUpdate::none(ExpressionSource::Reply, None).to_codex_params("thr_1");
        assert_eq!(n["expression"], Value::Null);
        assert_eq!(n["intensity"], 0.0);
        assert_eq!(n["source"], "reply");
        assert!(n.get("reason").is_none());
    }
}
