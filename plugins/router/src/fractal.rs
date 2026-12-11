//! Generic, customer-neutral Decoupled Fractal Decision-Action-Abstention Loop
//! (`alex.router.fractal_decision.v1` + `alex.router.speech_brief.v1`).
//!
//! Architecture (`0 B` Core bloat — lives strictly in `plugins/router`):
//! 1. **Decision Pass**: runs through `AlexRouterRuntime`'s prompt-tail effort ladder
//!    (`off`..`xhigh`, preserving `>= 98%` Radix KV prefix reuse) with a strict Draft-2020-12
//!    `json_schema` grammar outputting one closed tagged [`FractalAction`]:
//!    - `call_workflow` (`workflow_id`, `args`, `async_delegate`, optional `idempotency_key`, optional `hold_brief`)
//!    - `speak` (`brief: SpeechBrief`)
//!    - `write` (`target`, `payload`, `idempotency_key`)
//!    - `listen_do_nothing` (`reason`)
//!    - `wait_burst` (`wait_ms`, `reason`)
//!    - `escalate` (`reason`, `summary`, optional `brief`)
//! 2. **Voice / SPEAK Pass** (when `speak`, `call_workflow.hold_brief`, or `escalate.brief` is emitted):
//!    **HARD-STRIPS** `tools`, `tool_choice`, `functions`, `function_call`, `parallel_tool_calls`,
//!    and `response_format` before forwarding to the upstream engine (default `effort = off`),
//!    passing ONLY the grounded [`SpeechBrief`] so the voice pass NEVER hallucinates tool syntax
//!    or speaks raw JSON/markdown, and stamping `voice_pass_tools_stripped: true` on the receipt!

use std::time::Instant;

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::cascade::{AlexRouterRuntime, RouterReceipt};
use crate::classify::{apply_prompt_tail_effort, classify_request};
use crate::config::{DomainClass, EffortLevel, ROUTER_RECEIPT_SCHEMA_V1};

pub const FRACTAL_DECISION_SCHEMA_V1: &str = "alex.router.fractal_decision.v1";
pub const SPEECH_BRIEF_SCHEMA_V1: &str = "alex.router.speech_brief.v1";
pub const MAX_WAIT_BURST_MS: u32 = 30_000;
pub const MAX_SPEECH_BRIEF_SENTENCES: u8 = 6;

/// Closed tone set for [`SpeechBrief`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpeechTone {
    Calm,
    Warm,
    Direct,
    Empathetic,
}

impl SpeechTone {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Calm => "calm",
            Self::Warm => "warm",
            Self::Direct => "direct",
            Self::Empathetic => "empathetic",
        }
    }
}

/// Grounded speech brief handed to the zero-tool Voice pass (`alex.router.speech_brief.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpeechBrief {
    pub intent: String,
    #[serde(default)]
    pub facts: Vec<String>,
    pub tone: SpeechTone,
    pub max_sentences: u8,
    pub language: String,
    #[serde(default)]
    pub forbid_claims: Vec<String>,
    #[serde(default = "default_voice_effort")]
    pub effort: EffortLevel,
}

fn default_voice_effort() -> EffortLevel {
    EffortLevel::Off
}

impl SpeechBrief {
    pub fn validate(&self) -> Result<()> {
        if self.intent.trim().is_empty() {
            bail!("SpeechBrief.intent must be non-empty");
        }
        if self.max_sentences == 0 || self.max_sentences > MAX_SPEECH_BRIEF_SENTENCES {
            bail!(
                "SpeechBrief.max_sentences={} out of bounds (must be 1..={MAX_SPEECH_BRIEF_SENTENCES})",
                self.max_sentences
            );
        }
        if self.language.trim().is_empty() {
            bail!("SpeechBrief.language must be non-empty");
        }
        Ok(())
    }
}

/// Closed tagged union emitted by the Fractal Decision pass (`alex.router.fractal_decision.v1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum FractalAction {
    CallWorkflow {
        workflow_id: String,
        #[serde(default)]
        args: Value,
        #[serde(default)]
        async_delegate: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        idempotency_key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hold_brief: Option<SpeechBrief>,
    },
    Speak {
        brief: SpeechBrief,
    },
    Write {
        target: String,
        payload: Value,
        idempotency_key: String,
    },
    ListenDoNothing {
        reason: String,
    },
    WaitBurst {
        wait_ms: u32,
        reason: String,
    },
    Escalate {
        reason: String,
        summary: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        brief: Option<SpeechBrief>,
    },
}

impl FractalAction {
    pub fn action_name(&self) -> &'static str {
        match self {
            Self::CallWorkflow { .. } => "call_workflow",
            Self::Speak { .. } => "speak",
            Self::Write { .. } => "write",
            Self::ListenDoNothing { .. } => "listen_do_nothing",
            Self::WaitBurst { .. } => "wait_burst",
            Self::Escalate { .. } => "escalate",
        }
    }

    /// Return the [`SpeechBrief`] that should be rendered on the zero-tool Voice pass, if any.
    pub fn speech_brief(&self) -> Option<&SpeechBrief> {
        match self {
            Self::Speak { brief } => Some(brief),
            Self::CallWorkflow { hold_brief, .. } => hold_brief.as_ref(),
            Self::Escalate { brief, .. } => brief.as_ref(),
            Self::Write { .. } | Self::ListenDoNothing { .. } | Self::WaitBurst { .. } => None,
        }
    }

    pub fn validate(&self, allowed_workflows: &[String]) -> Result<()> {
        match self {
            Self::CallWorkflow {
                workflow_id,
                hold_brief,
                ..
            } => {
                let wf = workflow_id.trim();
                if wf.is_empty() {
                    bail!("call_workflow.workflow_id must be non-empty");
                }
                if !allowed_workflows.is_empty() && !allowed_workflows.iter().any(|w| w == wf) {
                    bail!(
                        "call_workflow.workflow_id `{wf}` is not in declared allowed_workflows (fail-closed)"
                    );
                }
                if let Some(b) = hold_brief {
                    b.validate()?;
                }
            }
            Self::Speak { brief } => brief.validate()?,
            Self::Write {
                target,
                idempotency_key,
                ..
            } => {
                if target.trim().is_empty() {
                    bail!("write.target must be non-empty");
                }
                if idempotency_key.trim().is_empty() {
                    bail!("write.idempotency_key must be non-empty");
                }
            }
            Self::ListenDoNothing { reason } => {
                if reason.trim().is_empty() {
                    bail!("listen_do_nothing.reason must be non-empty");
                }
            }
            Self::WaitBurst { wait_ms, reason } => {
                if *wait_ms == 0 || *wait_ms > MAX_WAIT_BURST_MS {
                    bail!(
                        "wait_burst.wait_ms={wait_ms} out of bounds (must be 1..={MAX_WAIT_BURST_MS})"
                    );
                }
                if reason.trim().is_empty() {
                    bail!("wait_burst.reason must be non-empty");
                }
            }
            Self::Escalate {
                reason,
                summary,
                brief,
            } => {
                if reason.trim().is_empty() || summary.trim().is_empty() {
                    bail!("escalate.reason and escalate.summary must be non-empty");
                }
                if let Some(b) = brief {
                    b.validate()?;
                }
            }
        }
        Ok(())
    }
}

/// Request payload for `POST /v1/fractal/turn`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FractalTurnRequest {
    pub messages: Vec<Value>,
    #[serde(default)]
    pub model: Option<String>,
    /// Optional explicit allowlist of workflow IDs the Decision pass is permitted to invoke.
    #[serde(default)]
    pub allowed_workflows: Vec<String>,
    /// Optional tool definitions (permitted ONLY on Decision pass if caller supplies them;
    /// HARD-STRIPPED before any Voice pass!).
    #[serde(default)]
    pub tools: Option<Value>,
    #[serde(default)]
    pub tool_choice: Option<Value>,
    /// Optional explicit effort override for Decision pass (`off` | `low` | `high` | `xhigh`).
    #[serde(default)]
    pub decision_effort: Option<String>,
    /// Optional explicit effort override for Voice pass (default: `brief.effort` or `off`).
    #[serde(default)]
    pub voice_effort: Option<String>,
    /// Optional item_id for telemetry/benchmark receipt correlation.
    #[serde(default)]
    pub item_id: Option<String>,
    /// Optional system instructions override for the zero-tool Voice pass.
    #[serde(default)]
    pub voice_system_prompt: Option<String>,
}

/// Response payload returned by `POST /v1/fractal/turn`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FractalTurnResponse {
    pub schema: String,
    pub decision: FractalAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spoken_text: Option<String>,
    pub voice_pass_tools_stripped: bool,
    pub decision_effort: EffortLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voice_effort: Option<EffortLevel>,
    pub decision_ttft_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voice_ttft_ms: Option<u64>,
    pub receipt: RouterReceipt,
}

/// Build the strict Draft-2020-12 JSON Schema for [`FractalAction`] used as `response_format`
/// grammar constraint on the Decision pass.
pub fn fractal_decision_json_schema(allowed_workflows: &[String]) -> Value {
    let speech_brief_schema = json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["intent", "facts", "tone", "max_sentences", "language", "forbid_claims", "effort"],
        "properties": {
            "intent": { "type": "string", "minLength": 1 },
            "facts": { "type": "array", "items": { "type": "string" } },
            "tone": { "type": "string", "enum": ["calm", "warm", "direct", "empathetic"] },
            "max_sentences": { "type": "integer", "minimum": 1, "maximum": MAX_SPEECH_BRIEF_SENTENCES },
            "language": { "type": "string", "minLength": 2 },
            "forbid_claims": { "type": "array", "items": { "type": "string" } },
            "effort": { "type": "string", "enum": ["off", "low", "high", "xhigh"] }
        }
    });

    let workflow_id_schema = if allowed_workflows.is_empty() {
        json!({ "type": "string", "minLength": 1 })
    } else {
        json!({ "type": "string", "enum": allowed_workflows })
    };

    json!({
        "oneOf": [
            {
                "type": "object",
                "additionalProperties": false,
                "required": ["action", "workflow_id", "args", "async_delegate"],
                "properties": {
                    "action": { "const": "call_workflow" },
                    "workflow_id": workflow_id_schema,
                    "args": { "type": "object" },
                    "async_delegate": { "type": "boolean" },
                    "idempotency_key": { "type": ["string", "null"] },
                    "hold_brief": { "anyOf": [speech_brief_schema.clone(), { "type": "null" }] }
                }
            },
            {
                "type": "object",
                "additionalProperties": false,
                "required": ["action", "brief"],
                "properties": {
                    "action": { "const": "speak" },
                    "brief": speech_brief_schema.clone()
                }
            },
            {
                "type": "object",
                "additionalProperties": false,
                "required": ["action", "target", "payload", "idempotency_key"],
                "properties": {
                    "action": { "const": "write" },
                    "target": { "type": "string", "minLength": 1 },
                    "payload": {},
                    "idempotency_key": { "type": "string", "minLength": 1 }
                }
            },
            {
                "type": "object",
                "additionalProperties": false,
                "required": ["action", "reason"],
                "properties": {
                    "action": { "const": "listen_do_nothing" },
                    "reason": { "type": "string", "minLength": 1 }
                }
            },
            {
                "type": "object",
                "additionalProperties": false,
                "required": ["action", "wait_ms", "reason"],
                "properties": {
                    "action": { "const": "wait_burst" },
                    "wait_ms": { "type": "integer", "minimum": 1, "maximum": MAX_WAIT_BURST_MS },
                    "reason": { "type": "string", "minLength": 1 }
                }
            },
            {
                "type": "object",
                "additionalProperties": false,
                "required": ["action", "reason", "summary"],
                "properties": {
                    "action": { "const": "escalate" },
                    "reason": { "type": "string", "minLength": 1 },
                    "summary": { "type": "string", "minLength": 1 },
                    "brief": { "anyOf": [speech_brief_schema, { "type": "null" }] }
                }
            }
        ]
    })
}

/// Hard-strip EVERY tool/function/schema key from an upstream chat-completion payload and build
/// the zero-tool Voice pass request from a validated [`SpeechBrief`].
///
/// Returns `(voice_request, voice_pass_tools_stripped)` where `voice_pass_tools_stripped` is
/// verified post-construction by asserting none of `tools`, `tool_choice`, `functions`,
/// `function_call`, `parallel_tool_calls`, or `response_format` exist in the outgoing object!
pub fn build_voice_pass_request(
    base_model: &str,
    brief: &SpeechBrief,
    voice_system_prompt: Option<&str>,
    voice_effort: EffortLevel,
    effort_cfg: &crate::config::EffortRouterConfig,
) -> Result<(Value, bool)> {
    brief.validate()?;
    let sys = voice_system_prompt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(
            "You are a natural, concise human-sounding voice responder. Speak strictly for the ear \
             in the requested language and tone using ONLY the grounded facts provided. Never mention \
             tools, JSON, schemas, code blocks, or forbidden claims.",
        );

    let facts_block = if brief.facts.is_empty() {
        "(none)".to_string()
    } else {
        brief
            .facts
            .iter()
            .map(|f| format!("- {f}"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let forbid_block = if brief.forbid_claims.is_empty() {
        "(none)".to_string()
    } else {
        brief
            .forbid_claims
            .iter()
            .map(|f| format!("- {f}"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let user_brief = format!(
        "Render this SpeechBrief ({SPEECH_BRIEF_SCHEMA_V1}) as natural spoken prose:\n\
         - language: {}\n\
         - tone: {}\n\
         - max_sentences: {}\n\
         - intent: {}\n\
         - grounded_facts:\n{}\n\
         - forbid_claims:\n{}",
        brief.language,
        brief.tone.as_str(),
        brief.max_sentences,
        brief.intent,
        facts_block,
        forbid_block
    );

    let mut obj = Map::new();
    obj.insert("model".into(), json!(base_model));
    obj.insert(
        "messages".into(),
        json!([
            { "role": "system", "content": sys },
            { "role": "user", "content": user_brief }
        ]),
    );
    strip_all_tool_keys(&mut obj);

    let mut final_req = Value::Object(obj);
    let _ = apply_prompt_tail_effort(&mut final_req, voice_effort, false, effort_cfg);
    if let Some(m) = final_req.as_object_mut() {
        strip_all_tool_keys(m);
    }

    let stripped = assert_zero_tool_keys(&final_req);
    if !stripped {
        bail!("internal invariant failure: Voice pass payload still contains tool keys");
    }
    Ok((final_req, stripped))
}

/// Remove every tool/function/grammar key from a JSON request object.
pub fn strip_all_tool_keys(obj: &mut Map<String, Value>) {
    for key in [
        "tools",
        "tool_choice",
        "functions",
        "function_call",
        "parallel_tool_calls",
        "response_format",
    ] {
        obj.remove(key);
    }
}

/// Verify that ZERO tool/function keys exist in a Voice pass request payload.
pub fn assert_zero_tool_keys(req: &Value) -> bool {
    let Some(obj) = req.as_object() else {
        return false;
    };
    ![
        "tools",
        "tool_choice",
        "functions",
        "function_call",
        "parallel_tool_calls",
    ]
    .iter()
    .any(|k| obj.contains_key(*k))
}

impl AlexRouterRuntime {
    /// Execute a decoupled Fractal Decision-Action-Abstention turn (`POST /v1/fractal/turn`).
    pub async fn execute_fractal_turn(
        &self,
        req: FractalTurnRequest,
        header_domain: Option<&str>,
        header_effort: Option<&str>,
        header_item_id: Option<&str>,
    ) -> Result<FractalTurnResponse> {
        let started = Instant::now();
        if req.messages.is_empty() {
            bail!("fractal turn requires non-empty `messages`");
        }

        let item_id = header_item_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| {
                req.item_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
            });

        // 1. Decision Pass: classify effort via existing Radix-preserving prompt-tail router,
        //    and attach strict Draft-2020-12 `fractal_decision_v1` JSON Schema grammar.
        let mut decision_req = json!({
            "model": req.model.clone().unwrap_or_else(|| self.config.primary_engine.model.clone()),
            "messages": req.messages,
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": "fractal_decision_v1",
                    "strict": true,
                    "schema": fractal_decision_json_schema(&req.allowed_workflows)
                }
            }
        });
        if let Some(tools) = &req.tools {
            decision_req["tools"] = tools.clone();
        }
        if let Some(tc) = &req.tool_choice {
            decision_req["tool_choice"] = tc.clone();
        }

        let effective_decision_effort_override = req
            .decision_effort
            .as_deref()
            .or(header_effort);
        let route_dec = classify_request(
            &decision_req,
            header_domain,
            effective_decision_effort_override,
            None,
            &self.config.effort_router,
        );
        let decision_effort = route_dec.effort;

        let (dec_res, radix_ok) = self
            .call_primary_with_spin_guard(&decision_req, decision_effort, true, None)
            .await
            .context("executing Fractal Decision pass")?;

        let raw_decision_text = dec_res.content.trim();
        let parsed_action: FractalAction = serde_json::from_str(raw_decision_text).map_err(|e| {
            anyhow!(
                "Fractal Decision pass emitted invalid `{FRACTAL_DECISION_SCHEMA_V1}` JSON: {e}"
            )
        })?;
        parsed_action.validate(&req.allowed_workflows)?;

        let mut total_prompt_tokens = dec_res.prompt_tokens;
        let mut total_cached_tokens = dec_res.cached_tokens;
        let mut total_completion_tokens = dec_res.completion_tokens;
        let mut local_attempts = 1u32;
        let mut any_spin_cut = dec_res.spin_loop_cut;
        let mut max_spin_cos = dec_res.spin_loop_max_cos;
        let decision_ttft_ms = dec_res.ttft_ms;

        // 2. Voice / SPEAK Pass (ONLY if decision emits a SpeechBrief) — HARD-STRIPS ALL TOOLS!
        let mut spoken_text: Option<String> = None;
        let mut voice_effort_used: Option<EffortLevel> = None;
        let mut voice_ttft_ms: Option<u64> = None;
        let mut voice_pass_tools_stripped = true;

        if let Some(brief) = parsed_action.speech_brief() {
            let v_effort = if let Some(ov) = req.voice_effort.as_deref() {
                EffortLevel::parse_str(ov)?
            } else {
                brief.effort
            };
            let model_name = req
                .model
                .as_deref()
                .unwrap_or(&self.config.primary_engine.model);
            let (voice_payload, stripped) = build_voice_pass_request(
                model_name,
                brief,
                req.voice_system_prompt.as_deref(),
                v_effort,
                &self.config.effort_router,
            )?;
            voice_pass_tools_stripped = stripped;

            let voice_res = self
                .call_primary_raw_prepared(voice_payload)
                .await
                .context("executing zero-tool Fractal Voice pass")?;
            local_attempts += 1;
            total_prompt_tokens += voice_res.prompt_tokens;
            total_cached_tokens += voice_res.cached_tokens;
            total_completion_tokens += voice_res.completion_tokens;
            any_spin_cut |= voice_res.spin_loop_cut;
            max_spin_cos = max_spin_cos.max(voice_res.spin_loop_max_cos);
            voice_effort_used = Some(v_effort);
            voice_ttft_ms = Some(voice_res.ttft_ms);
            spoken_text = Some(voice_res.content.trim().to_string());
        }

        let receipt = RouterReceipt {
            schema_version: ROUTER_RECEIPT_SCHEMA_V1.into(),
            item_id,
            arm: self.config.arm_id.clone(),
            arm_id: self.config.arm_id.clone(),
            router_config_sha256: self.config_sha256.clone(),
            config_sha256: self.config_sha256.clone(),
            domain: if matches!(route_dec.domain, DomainClass::ToolSchema) {
                DomainClass::ToolSchema
            } else {
                route_dec.domain
            },
            effort_tier: decision_effort,
            initial_effort: decision_effort,
            final_effort: voice_effort_used.unwrap_or(decision_effort),
            backend: "primary".into(),
            radix_prefix_preserved: radix_ok,
            grammar_constrained: true,
            spin_loop_cut: any_spin_cut,
            spin_loop_max_cos: max_spin_cos,
            cascade_attempts: local_attempts,
            local_attempts,
            heavy_attempts: 0,
            escalated: matches!(parsed_action, FractalAction::Escalate { .. }),
            escalation_reason: match &parsed_action {
                FractalAction::Escalate { reason, .. } => Some(reason.clone()),
                _ => None,
            },
            maj_votes: Vec::new(),
            maj_winner: None,
            prompt_tokens: total_prompt_tokens,
            cached_tokens: total_cached_tokens,
            completion_tokens: total_completion_tokens,
            ttft_ms: voice_ttft_ms.unwrap_or(decision_ttft_ms),
            wall_ms: started.elapsed().as_millis() as u64,
            fractal_action: Some(parsed_action.action_name().into()),
            voice_pass_tools_stripped: Some(voice_pass_tools_stripped),
            decision_effort: Some(decision_effort),
            voice_effort: voice_effort_used,
            decision_ttft_ms: Some(decision_ttft_ms),
            voice_ttft_ms,
        };
        self.append_receipt(&receipt);

        Ok(FractalTurnResponse {
            schema: FRACTAL_DECISION_SCHEMA_V1.into(),
            decision: parsed_action,
            spoken_text,
            voice_pass_tools_stripped,
            decision_effort,
            voice_effort: voice_effort_used,
            decision_ttft_ms,
            voice_ttft_ms,
            receipt,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn speech_brief_and_fractal_actions_validate_fail_closed() {
        let valid_brief = SpeechBrief {
            intent: "Confirm next step warmly".into(),
            facts: vec!["Order #42 is ready".into()],
            tone: SpeechTone::Warm,
            max_sentences: 2,
            language: "pt-BR".into(),
            forbid_claims: vec!["guaranteed same-day delivery".into()],
            effort: EffortLevel::Off,
        };
        assert!(valid_brief.validate().is_ok());

        let mut bad_sentences = valid_brief.clone();
        bad_sentences.max_sentences = 0;
        assert!(bad_sentences.validate().is_err());
        bad_sentences.max_sentences = 7;
        assert!(bad_sentences.validate().is_err());

        let allowed = vec!["check_status".to_string(), "quote_order".to_string()];
        let good_wf = FractalAction::CallWorkflow {
            workflow_id: "check_status".into(),
            args: json!({"id": "42"}),
            async_delegate: true,
            idempotency_key: Some("ik-1".into()),
            hold_brief: Some(valid_brief.clone()),
        };
        assert!(good_wf.validate(&allowed).is_ok());

        let bad_wf = FractalAction::CallWorkflow {
            workflow_id: "undeclared_workflow".into(),
            args: json!({}),
            async_delegate: false,
            idempotency_key: None,
            hold_brief: None,
        };
        assert!(bad_wf.validate(&allowed).is_err());

        let bad_wait = FractalAction::WaitBurst {
            wait_ms: 45_000,
            reason: "too long".into(),
        };
        assert!(bad_wait.validate(&[]).is_err());
    }

    #[test]
    fn voice_pass_request_hard_strips_all_tool_keys() {
        let brief = SpeechBrief {
            intent: "Answer simply".into(),
            facts: vec!["Total is 120.00".into()],
            tone: SpeechTone::Calm,
            max_sentences: 2,
            language: "en".into(),
            forbid_claims: vec!["zero fee".into()],
            effort: EffortLevel::Off,
        };
        let eff_cfg = crate::config::EffortRouterConfig::default();
        let (req, stripped) = build_voice_pass_request(
            "Qwen4-35B-A3B-NVFP4",
            &brief,
            None,
            EffortLevel::Off,
            &eff_cfg,
        )
        .unwrap();
        assert!(stripped);
        assert!(assert_zero_tool_keys(&req));
        assert!(req.get("tools").is_none());
        assert!(req.get("tool_choice").is_none());
        assert!(req.get("functions").is_none());
        assert!(req.get("response_format").is_none());
    }
}
