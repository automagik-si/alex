//! Shared zero-dependency wire protocol for RFC 0003 (`plugins/dataguard` — DataGuard &
//! Composable System-1 Lego Pipeline).
//!
//! Used by both `alex` Core (thin opt-in RPC bridge, 0 B extra crate deps) and the standalone
//! `alex-dataguard` plugin binary (`serve-rpc` newline-delimited JSON-RPC over stdin/stdout).

use std::fmt;
use std::str::FromStr;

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

/// Lifecycle hook where a guard policy pack or deterministic check executes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GuardHook {
    /// Ingress text/web/PR/MCP/image inspection before the Main Brain.
    InputGuard,
    /// Pre-execution tool call inspection (shell/edit/HTTP/vault egress).
    ToolGuard,
    /// Post-flight egress message/draft inspection before reaching the user.
    OutputGuard,
    /// Async shadow observation (always 0 disruption, records metrics/findings).
    AuditGuard,
}

impl GuardHook {
    pub const ALL: &'static [GuardHook] = &[
        GuardHook::InputGuard,
        GuardHook::ToolGuard,
        GuardHook::OutputGuard,
        GuardHook::AuditGuard,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            GuardHook::InputGuard => "input-guard",
            GuardHook::ToolGuard => "tool-guard",
            GuardHook::OutputGuard => "output-guard",
            GuardHook::AuditGuard => "audit-guard",
        }
    }
}

impl fmt::Display for GuardHook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for GuardHook {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "input-guard" | "input_guard" | "input" => Ok(GuardHook::InputGuard),
            "tool-guard" | "tool_guard" | "tool" => Ok(GuardHook::ToolGuard),
            "output-guard" | "output_guard" | "output" => Ok(GuardHook::OutputGuard),
            "audit-guard" | "audit_guard" | "audit" => Ok(GuardHook::AuditGuard),
            other => Err(format!(
                "invalid guard hook `{other}` (expected input-guard, tool-guard, output-guard, or audit-guard)"
            )),
        }
    }
}

/// Progressive rollout enforcement mode (`flag -> alarm -> mask -> block -> escalate`).
///
/// Defaults to `Flag` so Day-1 guard rollouts observe with zero user or tool disruption.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementMode {
    /// Observe & record would-be triggers with zero disruption (Day-1 default).
    #[default]
    Flag,
    /// Zero disruption + emit immediate privacy-safe operator alarm event.
    Alarm,
    /// Redact/mask matched spans (and safe rewrites) inline; never hard-block or escalate.
    Mask,
    /// Enforce masking AND hard block (withholding raw text / denying tool call).
    Block,
    /// Full enforcement including hard stop + human/emergency handoff escalation.
    Escalate,
}

impl EnforcementMode {
    pub const ALL: &'static [EnforcementMode] = &[
        EnforcementMode::Flag,
        EnforcementMode::Alarm,
        EnforcementMode::Mask,
        EnforcementMode::Block,
        EnforcementMode::Escalate,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            EnforcementMode::Flag => "flag",
            EnforcementMode::Alarm => "alarm",
            EnforcementMode::Mask => "mask",
            EnforcementMode::Block => "block",
            EnforcementMode::Escalate => "escalate",
        }
    }
}

impl fmt::Display for EnforcementMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EnforcementMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "flag" => Ok(EnforcementMode::Flag),
            "alarm" => Ok(EnforcementMode::Alarm),
            "mask" => Ok(EnforcementMode::Mask),
            "block" => Ok(EnforcementMode::Block),
            "escalate" => Ok(EnforcementMode::Escalate),
            other => Err(format!(
                "invalid enforcement mode `{other}` (expected flag, alarm, mask, block, or escalate)"
            )),
        }
    }
}

/// Privacy-safe operator alarm event emitted when `EnforcementMode::Alarm` (or a channel-bound
/// enforcement trigger) fires. MUST NEVER contain raw PII, secrets, or unredacted user payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardAlarmEvent {
    pub hook: GuardHook,
    pub rule_id: String,
    pub mode: EnforcementMode,
    pub would_action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub violation_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alarm_channel: Option<String>,
    pub ts_ms: u64,
}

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
    /// Explicit `tool-guard` hook request (deterministic pre-checks + `[[tool.wave]]` + unscrub policy).
    ToolGuard {
        session_id: String,
        tool_name: String,
        args_json: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        context: Option<String>,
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

fn is_false(v: &bool) -> bool {
    !*v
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        enforcement_mode: Option<EnforcementMode>,
        #[serde(default, skip_serializing_if = "is_false")]
        flagged: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        would_action: Option<String>,
        #[serde(default, skip_serializing_if = "is_false")]
        alarm_triggered: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        alarm_channel: Option<String>,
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        enforcement_mode: Option<EnforcementMode>,
        #[serde(default, skip_serializing_if = "is_false")]
        flagged: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        would_action: Option<String>,
        #[serde(default, skip_serializing_if = "is_false")]
        alarm_triggered: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        alarm_channel: Option<String>,
    },
    ToolResult {
        text: String,
        modified: bool,
        blocked: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(default)]
        tag_count: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        violation_code: Option<String>,
        #[serde(default, skip_serializing_if = "is_false")]
        escalated: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        enforcement_mode: Option<EnforcementMode>,
        #[serde(default, skip_serializing_if = "is_false")]
        flagged: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        would_action: Option<String>,
        #[serde(default, skip_serializing_if = "is_false")]
        alarm_triggered: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        alarm_channel: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        wave_metrics: Vec<WaveMetric>,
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
        #[serde(default)]
        tool_waves: usize,
        active_sessions: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        enforcement_mode: Option<EnforcementMode>,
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
            enforcement_mode: None,
            flagged: false,
            would_action: None,
            alarm_triggered: false,
            alarm_channel: None,
        };
        let wire_r = serde_json::to_string(&resp).unwrap();
        assert!(!wire_r.contains("enforcement_mode"));
        assert!(!wire_r.contains("flagged"));
        assert!(!wire_r.contains("alarm_triggered"));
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
    fn guard_hook_enforcement_mode_alarm_event_and_tool_guard_roundtrip() {
        // GuardHook kebab-case serialization
        assert_eq!(
            serde_json::to_string(&GuardHook::InputGuard).unwrap(),
            r#""input-guard""#
        );
        assert_eq!(
            serde_json::to_string(&GuardHook::ToolGuard).unwrap(),
            r#""tool-guard""#
        );
        assert_eq!(
            serde_json::to_string(&GuardHook::OutputGuard).unwrap(),
            r#""output-guard""#
        );
        assert_eq!(
            serde_json::to_string(&GuardHook::AuditGuard).unwrap(),
            r#""audit-guard""#
        );
        assert_eq!("tool-guard".parse::<GuardHook>().unwrap(), GuardHook::ToolGuard);

        // EnforcementMode default is Flag & snake_case serialization
        assert_eq!(EnforcementMode::default(), EnforcementMode::Flag);
        assert!(EnforcementMode::Flag < EnforcementMode::Alarm);
        assert!(EnforcementMode::Alarm < EnforcementMode::Mask);
        assert!(EnforcementMode::Mask < EnforcementMode::Block);
        assert!(EnforcementMode::Block < EnforcementMode::Escalate);
        for (mode, expected) in [
            (EnforcementMode::Flag, r#""flag""#),
            (EnforcementMode::Alarm, r#""alarm""#),
            (EnforcementMode::Mask, r#""mask""#),
            (EnforcementMode::Block, r#""block""#),
            (EnforcementMode::Escalate, r#""escalate""#),
        ] {
            assert_eq!(serde_json::to_string(&mode).unwrap(), expected);
            let parsed: EnforcementMode = serde_json::from_str(expected).unwrap();
            assert_eq!(parsed, mode);
        }

        // GuardAlarmEvent roundtrip
        let ev = GuardAlarmEvent {
            hook: GuardHook::ToolGuard,
            rule_id: "destructive_shell".into(),
            mode: EnforcementMode::Alarm,
            would_action: "block".into(),
            violation_code: Some("TOOL_DESTRUCTIVE_SHELL".into()),
            reason: Some("destructive rm targeting root".into()),
            alarm_channel: Some("ops-guard-digest".into()),
            ts_ms: 1_765_000_000_000,
        };
        let ev_wire = serde_json::to_string(&ev).unwrap();
        let ev_back: GuardAlarmEvent = serde_json::from_str(&ev_wire).unwrap();
        assert_eq!(ev_back, ev);

        // ToolGuard request roundtrip
        let req = DataGuardRpcRequest::ToolGuard {
            session_id: "s-tool".into(),
            tool_name: "bash".into(),
            args_json: r#"{"command":"git status"}"#.into(),
            context: Some("repo=demo".into()),
        };
        let req_wire = serde_json::to_string(&req).unwrap();
        assert!(req_wire.contains(r#""method":"tool_guard""#));
        let parsed_req: DataGuardRpcRequest = serde_json::from_str(&req_wire).unwrap();
        match parsed_req {
            DataGuardRpcRequest::ToolGuard {
                session_id,
                tool_name,
                args_json,
                context,
            } => {
                assert_eq!(session_id, "s-tool");
                assert_eq!(tool_name, "bash");
                assert!(args_json.contains("git status"));
                assert_eq!(context.as_deref(), Some("repo=demo"));
            }
            other => panic!("unexpected variant: {other:?}"),
        }

        // Backwards compatibility: legacy Health / InboundResult / OutboundResult / ToolResult JSON without new fields
        let legacy_health: DataGuardRpcResponse = serde_json::from_str(
            r#"{"kind":"health","version":1,"enabled":true,"fail_closed":true,"inbound_waves":1,"outbound_waves":1,"active_sessions":0}"#,
        )
        .unwrap();
        match legacy_health {
            DataGuardRpcResponse::Health {
                tool_waves,
                enforcement_mode,
                ..
            } => {
                assert_eq!(tool_waves, 0);
                assert_eq!(enforcement_mode, None);
            }
            other => panic!("unexpected: {other:?}"),
        }

        let legacy_tool: DataGuardRpcResponse = serde_json::from_str(
            r#"{"kind":"tool_result","text":"{}","modified":false,"blocked":false,"tag_count":0}"#,
        )
        .unwrap();
        match legacy_tool {
            DataGuardRpcResponse::ToolResult {
                violation_code,
                escalated,
                flagged,
                alarm_triggered,
                wave_metrics,
                ..
            } => {
                assert!(violation_code.is_none());
                assert!(!escalated);
                assert!(!flagged);
                assert!(!alarm_triggered);
                assert!(wave_metrics.is_empty());
            }
            other => panic!("unexpected: {other:?}"),
        }

        let legacy_in: DataGuardRpcResponse = serde_json::from_str(
            r#"{"kind":"inbound_result","action":"allow","scrubbed_text":"hi"}"#,
        )
        .unwrap();
        match legacy_in {
            DataGuardRpcResponse::InboundResult {
                enforcement_mode,
                flagged,
                would_action,
                alarm_triggered,
                alarm_channel,
                ..
            } => {
                assert!(enforcement_mode.is_none());
                assert!(!flagged);
                assert!(would_action.is_none());
                assert!(!alarm_triggered);
                assert!(alarm_channel.is_none());
            }
            other => panic!("unexpected: {other:?}"),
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
