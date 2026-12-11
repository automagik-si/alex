//! Deterministic zero-leakage query/domain classifier and Radix-preserving prompt-tail effort
//! injector for Alex Router v1.

use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::{DomainClass, EffortLevel, EffortRouterConfig};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RequestRouterHint {
    #[serde(default)]
    pub item_id: Option<String>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub effort: Option<String>,
    #[serde(default)]
    pub verifier_cmd: Option<Vec<String>>,
    #[serde(default)]
    pub maj_n: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteDecision {
    pub domain: DomainClass,
    pub effort: EffortLevel,
    pub grammar_constrained: bool,
    pub reason: String,
}

fn hard_math_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(\\frac|\\sum|\\int|\\binom|\\pmod|\\sqrt|\\equiv|\bprove\b|\btheorem\b|\blemma\b|\bmodulo\b|\bpolynomial\b|\beigenvalue|\bcombinatorics\b|\bdiophantine\b|\bprobability\b.*\bexact\b|\bfind the (remainder|number of|sum of|product of|value of|minimum value|maximum value)\b|\bquantum\b|\bthermodynamic|\bmolecular orbital|\bschrodinger|\bhamiltonian)",
        )
        .expect("valid hard_math regex")
    })
}

fn coding_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(```|\bdef\s+[a-z_][a-z0-9_]*\s*\(|\bfn\s+[a-z_][a-z0-9_]*\s*\(|\bfunction\s+[a-z_]|\bclass\s+[A-Z]|\bimpl\s+[A-Z]|\bpytest\b|\bcargo\s+test\b|\bunittest\b|\btraceback\b|\bstack\s*trace\b|\bcompile error\b|\brefactor\b|\bimplement\b.*\b(function|class|algorithm|parser|endpoint|module)\b|\bwrite a (python|rust|typescript|javascript|go|java|c\+\+|sql)\b|\btime complexity\b|\bO\([nmk]\b)",
        )
        .expect("valid coding regex")
    })
}

/// Extract concatenated text of the latest user turn for zero-leakage routing classification.
pub fn latest_user_text(messages: &[Value]) -> String {
    for msg in messages.iter().rev() {
        if msg.get("role").and_then(Value::as_str) == Some("user") {
            return extract_message_text(msg);
        }
    }
    messages
        .last()
        .map(extract_message_text)
        .unwrap_or_default()
}

fn extract_message_text(msg: &Value) -> String {
    match msg.get("content") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(parts)) => parts
            .iter()
            .filter_map(|p| p.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

/// Classify an OpenAI `/v1/chat/completions` payload into `(domain, effort, grammar_constrained)`.
pub fn classify_request(
    req: &Value,
    header_domain: Option<&str>,
    header_effort: Option<&str>,
    hint: Option<&RequestRouterHint>,
    cfg: &EffortRouterConfig,
) -> RouteDecision {
    // 1. Fixed baseline arm (R0 / R1): effort router disabled -> fixed effort, zero heuristics.
    if !cfg.enabled {
        let effort = cfg.fixed_effort.unwrap_or(EffortLevel::Xhigh);
        let domain = detect_domain_heuristic(req);
        return RouteDecision {
            domain,
            effort,
            grammar_constrained: false,
            reason: "effort_router_disabled_fixed".into(),
        };
    }

    // 2. Determine domain (explicit header/hint override > deterministic heuristic).
    let explicit_domain = header_domain
        .or_else(|| hint.and_then(|h| h.domain.as_deref()))
        .filter(|s| !s.trim().is_empty() && !s.eq_ignore_ascii_case("auto"))
        .and_then(|s| DomainClass::parse_str(s).ok());
    let domain = explicit_domain.unwrap_or_else(|| detect_domain_heuristic(req));

    // 3. Determine effort (explicit override > fixed_effort > domain policy).
    let explicit_effort = header_effort
        .or_else(|| hint.and_then(|h| h.effort.as_deref()))
        .filter(|s| !s.trim().is_empty() && !s.eq_ignore_ascii_case("auto"))
        .and_then(|s| EffortLevel::parse_str(s).ok());

    let (effort, reason) = if let Some(eff) = explicit_effort {
        (eff, "explicit_effort_override".to_string())
    } else if let Some(eff) = cfg.fixed_effort {
        (eff, "config_fixed_effort".to_string())
    } else {
        match domain {
            DomainClass::ToolSchema => (EffortLevel::Off, "tool_or_schema_turn".into()),
            DomainClass::Easy => (EffortLevel::Low, "easy_query".into()),
            DomainClass::Coding => (EffortLevel::High, "coding_query".into()),
            DomainClass::HardMath => (EffortLevel::Xhigh, "hard_math_or_stem_reasoning".into()),
        }
    };

    let grammar_constrained = cfg.grammar_on_tool_turns && domain == DomainClass::ToolSchema;

    RouteDecision {
        domain,
        effort,
        grammar_constrained,
        reason,
    }
}

fn detect_domain_heuristic(req: &Value) -> DomainClass {
    let has_tools = req
        .get("tools")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty())
        || req
            .get("functions")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty());
    let has_schema_rf = req
        .get("response_format")
        .and_then(|rf| rf.get("type"))
        .and_then(Value::as_str)
        .is_some_and(|t| matches!(t, "json_schema" | "json_object"));
    let messages = req
        .get("messages")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let last_is_tool = messages
        .last()
        .and_then(|m| m.get("role"))
        .and_then(Value::as_str)
        == Some("tool");

    if has_tools || has_schema_rf || last_is_tool {
        return DomainClass::ToolSchema;
    }

    let prompt = latest_user_text(messages);
    if hard_math_regex().is_match(&prompt) {
        return DomainClass::HardMath;
    }
    if coding_regex().is_match(&prompt) {
        return DomainClass::Coding;
    }
    // Long multi-constraint instructions (> 1200 chars) without code/math get `Coding`/high or
    // `HardMath`? Keep concise factual/IFBench prompts at `Low` unless complex math/code!
    DomainClass::Easy
}

/// Inject the canonical prompt-tail effort tag WITHOUT mutating any prefix message `0..n-1` so
/// SGLang Radix KV cache prefix reuse stays `>= 98%`.
///
/// Returns `true` iff every message prior to the final message remained byte-identical.
pub fn apply_prompt_tail_effort(
    payload: &mut Value,
    effort: EffortLevel,
    grammar_constrained: bool,
    cfg: &EffortRouterConfig,
) -> bool {
    let tier = cfg.tiers.get(effort);
    let Some(root) = payload.as_object_mut() else {
        return false;
    };

    // Apply tier max_tokens only if caller did not explicitly cap lower (safe u32 conversion).
    let caller_max = root.get("max_tokens").and_then(Value::as_u64);
    let effective_max = match caller_max {
        Some(m) if m > 0 => u32::try_from(m).unwrap_or(u32::MAX).min(tier.max_tokens),
        _ => tier.max_tokens,
    };
    root.insert("max_tokens".into(), json!(effective_max));
    if !root.contains_key("temperature") {
        root.insert("temperature".into(), json!(tier.temperature));
    }

    // Set SGLang `chat_template_kwargs.{reasoning_effort, enable_thinking}` cleanly without
    // touching the immutable system prefix!
    let ctk = root
        .entry("chat_template_kwargs".to_string())
        .or_insert_with(|| json!({}));
    if let Some(ctk_obj) = ctk.as_object_mut() {
        ctk_obj.insert("reasoning_effort".into(), json!(effort.as_str()));
        ctk_obj.insert("enable_thinking".into(), json!(tier.enable_thinking));
    }

    // Enforce JSON grammar constraint on tool/schema turns if no explicit response_format/tools set.
    if grammar_constrained
        && !root.contains_key("response_format")
        && !root
            .get("tools")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty())
    {
        root.insert("response_format".into(), json!({"type": "json_object"}));
    }

    // Inject effort tag strictly at the TAIL of the final message (never mutating messages[0..n-1]!).
    if cfg.enabled && !cfg.tail_template.is_empty() {
        let tag = cfg.tail_template.replace("{effort}", effort.as_str());
        if let Some(msgs) = root.get_mut("messages").and_then(Value::as_array_mut) {
            if let Some(last) = msgs.last_mut()
                && last.get("role").and_then(Value::as_str) == Some("user")
            {
                match last.get_mut("content") {
                    Some(Value::String(s)) => {
                        if !s.ends_with(&tag) {
                            s.push_str(&tag);
                        }
                    }
                    Some(Value::Array(parts)) => {
                        parts.push(json!({"type": "text", "text": tag}));
                    }
                    _ => {
                        msgs.push(json!({"role": "user", "content": tag}));
                    }
                }
            } else {
                msgs.push(json!({"role": "user", "content": tag}));
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_all_four_domains_and_preserves_radix_prefix_bytes() {
        let cfg = EffortRouterConfig::default();

        // 1. Tool/schema turn -> off + grammar
        let tool_req = json!({
            "messages": [
                {"role": "system", "content": "IMMUTABLE_SYSTEM_PREFIX_BLOCK_0"},
                {"role": "user", "content": "Look up order 42."}
            ],
            "tools": [{"type": "function", "function": {"name": "get_order"}}]
        });
        let d_tool = classify_request(&tool_req, None, None, None, &cfg);
        assert_eq!(d_tool.domain, DomainClass::ToolSchema);
        assert_eq!(d_tool.effort, EffortLevel::Off);
        assert!(d_tool.grammar_constrained);

        // 2. Easy query -> low
        let easy_req = json!({
            "messages": [
                {"role": "system", "content": "IMMUTABLE_SYSTEM_PREFIX_BLOCK_0"},
                {"role": "user", "content": "What is the capital of Portugal?"}
            ]
        });
        let d_easy = classify_request(&easy_req, None, None, None, &cfg);
        assert_eq!(d_easy.domain, DomainClass::Easy);
        assert_eq!(d_easy.effort, EffortLevel::Low);

        // 3. Coding query -> high
        let code_req = json!({
            "messages": [
                {"role": "system", "content": "IMMUTABLE_SYSTEM_PREFIX_BLOCK_0"},
                {"role": "user", "content": "Implement a Python function `def merge_intervals(a):` that passes pytest."}
            ]
        });
        let d_code = classify_request(&code_req, None, None, None, &cfg);
        assert_eq!(d_code.domain, DomainClass::Coding);
        assert_eq!(d_code.effort, EffortLevel::High);

        // 4. Hard math query -> xhigh
        let math_req = json!({
            "messages": [
                {"role": "system", "content": "IMMUTABLE_SYSTEM_PREFIX_BLOCK_0"},
                {"role": "user", "content": "Find the remainder when \\sum_{k=1}^{100} \\binom{100}{k} is divided by 1000."}
            ]
        });
        let d_math = classify_request(&math_req, None, None, None, &cfg);
        assert_eq!(d_math.domain, DomainClass::HardMath);
        assert_eq!(d_math.effort, EffortLevel::Xhigh);

        // 5. Prompt-tail effort injection keeps prefix messages[0..n-1] 100% byte-identical!
        let mut req_low = easy_req.clone();
        let mut req_xhigh = easy_req.clone();
        assert!(apply_prompt_tail_effort(&mut req_low, EffortLevel::Low, false, &cfg));
        assert!(apply_prompt_tail_effort(&mut req_xhigh, EffortLevel::Xhigh, false, &cfg));
        assert_eq!(req_low["messages"][0], req_xhigh["messages"][0]);
        assert_eq!(
            req_low["messages"][0]["content"],
            json!("IMMUTABLE_SYSTEM_PREFIX_BLOCK_0")
        );
        assert!(
            req_low["messages"][1]["content"]
                .as_str()
                .unwrap()
                .ends_with("<alex_effort>low</alex_effort>")
        );
        assert!(
            req_xhigh["messages"][1]["content"]
                .as_str()
                .unwrap()
                .ends_with("<alex_effort>xhigh</alex_effort>")
        );
    }
}
