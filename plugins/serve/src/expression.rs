//! Universal, unbiased conscious expression layer for `alex-serve` (Option A).
//!
//! Emits structured `thread/expression/updated` signals across three clean layers:
//! 1. **Lifecycle** (0 ms, 0 tokens): `turn/started -> focused`, error -> `sad`, idle -> `calm`.
//! 2. **Voice brain** (`live_voice.rs`, 0 extra calls): tightened `speak` tool enum + subtle
//!    Drama 3 inline tag fallback when the spoken text carries none.
//! 3. **Reply side-pass** (opt-in async after `turn/completed`, `enable_thinking: false`,
//!    `max_tokens: 24`): consciously returns `null` for dry JSON/code/terminal output so no
//!    forced emotion is ever projected onto technical output.

use std::time::Duration;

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

const REPLY_CLASSIFIER_SYSTEM: &str = "\
You choose an optional subtle emotional tone for an assistant reply.
Respond with ONLY a compact JSON object: {\"expression\": <value>}
Allowed values: \"calm\", \"pleased\", \"delighted\", \"focused\", \"curious\", \"sad\", or null.
Use null for dry technical answers, code, JSON, numbers, status tables, or neutral factual statements. Never force emotion.";

/// Build the minimal ~40ms side-pass `/chat/completions` payload (`enable_thinking: false`, `max_tokens: 24`).
pub fn build_reply_classifier_payload(model: &str, user_prompt: &str, reply: &str) -> Value {
    let prompt_snippet = clip_chars(user_prompt.trim(), 280);
    let reply_snippet = clip_chars(reply.trim(), 480);
    json!({
        "model": model,
        "messages": [
            { "role": "system", "content": REPLY_CLASSIFIER_SYSTEM },
            { "role": "user", "content": format!("User: {prompt_snippet}\nAssistant: {reply_snippet}") },
        ],
        "temperature": 0.0,
        "max_tokens": 24,
        "stream": false,
        "chat_template_kwargs": {
            "enable_thinking": false,
        },
    })
}

/// Strictly parse the classifier response into the closed enum (or `None` for `null`/invalid).
pub fn parse_reply_classifier_output(raw: &str) -> Option<Expression> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Strip optional ```json ... ``` fence and parse leading balanced JSON object.
    let candidate = trimmed
        .strip_prefix("```json")
        .or_else(|| trimmed.strip_prefix("```"))
        .map(str::trim)
        .map(|s| s.strip_suffix("```").unwrap_or(s).trim())
        .unwrap_or(trimmed);

    let start = candidate.find('{')?;
    let slice = &candidate[start..];
    let mut de = serde_json::Deserializer::from_str(slice).into_iter::<Value>();
    let obj = de.next()?.ok()?;
    let val = obj.get("expression")?;
    if val.is_null() {
        return None;
    }
    val.as_str().and_then(Expression::parse)
}

/// Execute the opt-in Layer 3 reply side-pass classifier. Never panics; fails closed to `None`.
pub async fn classify_reply_expression(
    base_url: &str,
    model: &str,
    api_key: Option<&str>,
    user_prompt: &str,
    reply: &str,
) -> Option<Expression> {
    if looks_dry_technical_reply(reply) {
        return None;
    }
    let http = reqwest::Client::builder()
        .pool_idle_timeout(Duration::from_secs(3))
        .build()
        .ok()?;
    let url = format!("{}/chat/completions", base_url.trim_end_matches('/'));
    let payload = build_reply_classifier_payload(model, user_prompt, reply);
    let mut req = http
        .post(&url)
        .json(&payload)
        .timeout(Duration::from_secs(5));
    if let Some(k) = api_key.filter(|k| !k.is_empty()) {
        req = req.bearer_auth(k);
    }
    let resp = req.send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body: Value = resp.json().await.ok()?;
    let content = body
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|c| c.first())
        .and_then(|c| c.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(Value::as_str)?;
    parse_reply_classifier_output(content)
}

fn clip_chars(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (idx, ch) in s.chars().enumerate() {
        if idx >= max_chars {
            break;
        }
        out.push(ch);
    }
    out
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
            apply_drama3_expression_tag("Great news, everything passed!", Some(Expression::Delighted)),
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
        assert!(looks_dry_technical_reply("Here is the fix:\n```rust\nfn f() {}\n```"));
        assert!(looks_dry_technical_reply("| A | B |\n|---|---|\n| 1 | 2 |"));
        assert!(!looks_dry_technical_reply(
            "Awesome — all 24 tests are green and ready to merge!"
        ));
    }

    #[test]
    fn reply_classifier_payload_and_parser_enforce_contract() {
        let payload = build_reply_classifier_payload("alex", "Did CI pass?", "Yes, all green!");
        assert_eq!(payload["max_tokens"], 24);
        assert_eq!(payload["temperature"], 0.0);
        assert_eq!(payload["chat_template_kwargs"]["enable_thinking"], false);

        assert_eq!(
            parse_reply_classifier_output("{\"expression\":\"pleased\"}"),
            Some(Expression::Pleased)
        );
        assert_eq!(
            parse_reply_classifier_output("```json\n{\"expression\": null}\n```"),
            None
        );
        assert_eq!(
            parse_reply_classifier_output("{\"expression\":\"ecstatic\"}"),
            None
        );
        assert_eq!(parse_reply_classifier_output("not json"), None);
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
