//! Shared zero-dependency wire protocol for RFC 0003 (`plugins/dataguard` — DataGuard &
//! Composable System-1 Lego Pipeline).
//!
//! Used by both `alex` Core (thin opt-in RPC bridge, 0 B extra crate deps) and the standalone
//! `alex-dataguard` plugin binary (`serve-rpc` newline-delimited JSON-RPC over stdin/stdout).

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Current wire schema version for `alex-dataguard serve-rpc`.
pub const DATAGUARD_RPC_VERSION: u16 = 1;

/// Maximum decoded bytes allowed per inline image attachment (8 MiB).
pub const MAX_IMAGE_DECODED_BYTES: usize = 8 * 1024 * 1024;

/// Maximum inline image attachments allowed on a single guarded turn.
pub const MAX_IMAGES_PER_TURN: usize = 4;

/// Strict MIME type allowlist for multimodal guard inspection (inline base64 only — zero remote URLs / SSRF).
pub const ALLOWED_IMAGE_MIMES: &[&str] = &["image/png", "image/jpeg", "image/webp"];

/// Inline base64 image attachment for multimodal guard / PII inspection (no remote `http(s)://` URLs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageAttachment {
    pub mime_type: String,
    pub data_base64: String,
}

/// Action emitted by the inbound System-1 pipeline before the Main Brain is invoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboundAction {
    /// Proceed to the Main Brain with `scrubbed_text` and optional turn-tail disclosures.
    Allow,
    /// Short-circuit: do NOT call the Main Brain (e.g. prompt injection or fail-closed error).
    Block,
    /// Short-circuit or hand off immediately to a human/terminal workflow (e.g. urgency, opt-out).
    Escalate,
}

/// Action emitted by the post-flight outbound System-1 pipeline before text reaches the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboundAction {
    /// Draft passed all deterministic oracles and System-1 checks; deliver `final_text`.
    Allow,
    /// Draft was rewritten in a single pass by a `kind = "rewrite"` block and re-verified clean.
    Rewrite,
    /// Draft violated compliance/oracles and could not be safely repaired; block delivery.
    Block,
    /// Escalate to human operator instead of delivering the draft.
    Escalate,
}

/// One atomic rule/skill card injected strictly in the turn tail (never mutating `H_0`!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisclosedCard {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub content: String,
}

/// One structured span tag recorded by DataGuard (never logged with raw value in telemetry!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionSummary {
    pub tag: String,
    pub category: String,
    pub start: usize,
    pub end: usize,
}

/// Timing & verdict telemetry per wave/block (privacy-safe: zero raw PII!).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WaveMetric {
    pub wave: String,
    pub block_id: String,
    pub kind: String,
    pub elapsed_ms: u64,
    pub outcome: String,
}

/// Newline-delimited JSON-RPC request from `alex` Core to `alex-dataguard serve-rpc`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum DataGuardRpcRequest {
    /// Evaluate all configured `[[inbound.wave]]` blocks (PII scrub + injection + compliance/routing).
    Inbound {
        session_id: String,
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        context: Option<String>,
        /// Optional inline base64 image attachments for multimodal vision guards.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        images: Vec<ImageAttachment>,
    },
    /// Evaluate all configured `[[outbound.wave]]` blocks (deterministic oracles + compliance/rewrite + unscrub).
    Outbound {
        session_id: String,
        draft: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        context: Option<String>,
        /// Raw JSON payloads returned by tools during this turn (for `PriceFromPayload` & grounding oracles).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        tool_payloads: Vec<Value>,
        /// Whether to restore scrubbed session tokens before returning `final_text` to the user.
        #[serde(default = "default_true")]
        unscrub_for_user: bool,
        /// Optional inline base64 image attachments on outbound delivery.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        images: Vec<ImageAttachment>,
    },
    /// Inspect/optionally unscrub tool arguments before invoking a tool.
    /// Restores real values ONLY when `tool_name` is explicitly in `allow_unscrub_tools`.
    BeforeToolCall {
        session_id: String,
        tool_name: String,
        args_json: String,
    },
    /// Scrub PII/secrets from a tool result BEFORE feeding it into the Main Brain's context.
    AfterToolResult {
        session_id: String,
        tool_name: String,
        result_text: String,
    },
    /// Explicitly restore scrubbed placeholders for a given session (e.g. final user display).
    Unscrub {
        session_id: String,
        text: String,
    },
    /// Wipe an ephemeral in-RAM session vault immediately.
    CloseSession {
        session_id: String,
    },
    /// Lightweight liveness probe.
    Health,
}

fn default_true() -> bool {
    true
}

/// Newline-delimited JSON-RPC response from `alex-dataguard serve-rpc` to `alex` Core.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DataGuardRpcResponse {
    InboundResult {
        action: InboundAction,
        scrubbed_text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        safe_reply: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        violation_code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        unlocked_tools: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        disclosed_cards: Vec<DisclosedCard>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        smart_hint: Option<String>,
        #[serde(default)]
        tag_count: usize,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        redactions: Vec<RedactionSummary>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        wave_metrics: Vec<WaveMetric>,
    },
    OutboundResult {
        action: OutboundAction,
        final_text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        violation_code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        oracle_failures: Vec<String>,
        #[serde(default)]
        unscrubbed: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        orphan_tags: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        wave_metrics: Vec<WaveMetric>,
    },
    ToolResult {
        text: String,
        modified: bool,
        blocked: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(default)]
        tag_count: usize,
    },
    UnscrubResult {
        text: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        orphan_tags: Vec<String>,
    },
    Health {
        version: u16,
        enabled: bool,
        fail_closed: bool,
        inbound_waves: usize,
        outbound_waves: usize,
        active_sessions: usize,
    },
    Ok,
    Error {
        message: String,
        fail_closed: bool,
    },
}

/// Format turn-tail System-1 disclosures cleanly without touching the immutable system prefix `H_0`.
pub fn format_turn_tail_injection(
    unlocked_tools: &[String],
    disclosed_cards: &[DisclosedCard],
    smart_hint: Option<&str>,
) -> Option<String> {
    if unlocked_tools.is_empty() && disclosed_cards.is_empty() && smart_hint.is_none() {
        return None;
    }
    let mut out = String::from("<system1_turn_context>\n");
    if !unlocked_tools.is_empty() {
        out.push_str("UNLOCKED_TOOLS: ");
        out.push_str(&unlocked_tools.join(", "));
        out.push('\n');
    }
    if let Some(hint) = smart_hint.filter(|h| !h.trim().is_empty()) {
        out.push_str("HINT: ");
        out.push_str(hint.trim());
        out.push('\n');
    }
    for card in disclosed_cards {
        out.push_str(&format!("<rule_card id=\"{}\"", card.id));
        if let Some(t) = &card.title {
            out.push_str(&format!(" title=\"{}\"", t));
        }
        out.push_str(">\n");
        out.push_str(card.content.trim());
        out.push_str("\n</rule_card>\n");
    }
    out.push_str("</system1_turn_context>");
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpc_roundtrip_inbound_and_outbound() {
        let req = DataGuardRpcRequest::Inbound {
            session_id: "sess-1".into(),
            text: "Oi".into(),
            context: Some("canal=whatsapp".into()),
            images: vec![ImageAttachment {
                mime_type: "image/png".into(),
                data_base64: "iVBORw0KGgo=".into(),
            }],
        };
        let wire = serde_json::to_string(&req).unwrap();
        let parsed: DataGuardRpcRequest = serde_json::from_str(&wire).unwrap();
        match parsed {
            DataGuardRpcRequest::Inbound {
                session_id,
                text,
                context,
                images,
            } => {
                assert_eq!(session_id, "sess-1");
                assert_eq!(text, "Oi");
                assert_eq!(context.as_deref(), Some("canal=whatsapp"));
                assert_eq!(images.len(), 1);
                assert_eq!(images[0].mime_type, "image/png");
            }
            _ => panic!("wrong variant"),
        }

        // Backwards compatibility: omitting `images` deserializes cleanly to empty vec.
        let legacy: DataGuardRpcRequest =
            serde_json::from_str(r#"{"method":"inbound","session_id":"s2","text":"hello"}"#).unwrap();
        match legacy {
            DataGuardRpcRequest::Inbound { images, .. } => assert!(images.is_empty()),
            _ => panic!("wrong variant"),
        }

        let resp = DataGuardRpcResponse::OutboundResult {
            action: OutboundAction::Rewrite,
            final_text: "Resposta segura".into(),
            violation_code: Some("SAC_PRECONDITION_DATA".into()),
            reason: Some("Decreto 13.135/2026 art. 8".into()),
            oracle_failures: vec![],
            unscrubbed: true,
            orphan_tags: vec![],
            wave_metrics: vec![],
        };
        let wire_r = serde_json::to_string(&resp).unwrap();
        let parsed_r: DataGuardRpcResponse = serde_json::from_str(&wire_r).unwrap();
        match parsed_r {
            DataGuardRpcResponse::OutboundResult { action, final_text, .. } => {
                assert_eq!(action, OutboundAction::Rewrite);
                assert_eq!(final_text, "Resposta segura");
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn turn_tail_injection_skips_when_empty() {
        assert!(format_turn_tail_injection(&[], &[], None).is_none());
        let txt = format_turn_tail_injection(
            &["quote.cotar".into()],
            &[DisclosedCard {
                id: "cpt".into(),
                title: Some("CPT".into()),
                content: "Max 24m".into(),
            }],
            Some("stage=discovery"),
        )
        .unwrap();
        assert!(txt.contains("UNLOCKED_TOOLS: quote.cotar"));
        assert!(txt.contains("HINT: stage=discovery"));
        assert!(txt.contains("<rule_card id=\"cpt\" title=\"CPT\">"));
    }
}
