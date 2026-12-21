//! Generic, customer-neutral Decoupled Fractal Decision-Action-Abstention Loop
//! (`alex.router.fractal_decision.v1` + `alex.router.speech_brief.v1`).
//!
//! Architecture (`0 B` Core bloat — lives strictly in `plugins/router`):
//! 1. **Decision Pass**: runs through `AlexRouterRuntime`'s prompt-tail effort ladder
//!    (`off`..`xhigh`, preserving `>= 98%` Radix KV prefix reuse) with a strict Draft-2020-12
//!    `json_schema` grammar outputting one closed tagged [`FractalAction`]:
//!    - `call_workflow` (`workflow_id` strictly in `declared_workflows`, `args` JSON object,
//!      `async_delegate`, optional `idempotency_key`, optional `hold_brief`)
//!    - `speak` (`speech_brief: SpeechBrief`)
//!    - `write` (`target`, `payload`, `idempotency_key`)
//!    - `listen_do_nothing` (`reason`)
//!    - `wait_burst` (`wait_ms` in `100..=15_000`, `reason`)
//!    - `escalate` (`reason`, `summary`, optional `brief`)
//! 2. **Voice / SPEAK Pass** (ONLY when `speak`, `call_workflow.hold_brief`, or `escalate.brief`
//!    is emitted): **HARD-STRIPS** every key in [`VOICE_FORBIDDEN_KEYS`] before forwarding to the
//!    upstream engine (default `effort = off`), using ONLY the router-owned grounding system
//!    prompt + validated [`SpeechBrief`], and stamps honest `fractal_*` telemetry on the receipt.

use std::time::Instant;

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::cascade::{AlexRouterRuntime, RouterReceipt};
use crate::classify::{apply_prompt_tail_effort, classify_request};
use crate::config::{EffortLevel, ROUTER_RECEIPT_SCHEMA_V1};

pub const FRACTAL_DECISION_SCHEMA_V1: &str = "alex.router.fractal_decision.v1";
pub const SPEECH_BRIEF_SCHEMA_V1: &str = "alex.router.speech_brief.v1";
pub const MIN_WAIT_BURST_MS: u32 = 100;
pub const MAX_WAIT_BURST_MS: u32 = 15_000;
pub const MAX_SPEECH_BRIEF_BULLETS: usize = 6;
pub const MAX_SPEECH_BRIEF_SENTENCES: u8 = 6;
pub const MAX_BRIEF_LIST_ITEMS: usize = 64;
pub const MAX_DECLARED_WORKFLOWS: usize = 64;

/// Single source of truth for keys forbidden on the zero-tool Voice / SPEAK pass.
pub const VOICE_FORBIDDEN_KEYS: &[&str] = &[
    "tools",
    "tool_choice",
    "functions",
    "function_call",
    "parallel_tool_calls",
    "response_format",
    "structured_outputs",
    "ebnf",
    "regex",
];

const ROUTER_OWNED_VOICE_SYSTEM_PROMPT: &str =
    "You are a natural, concise human-sounding voice responder. Speak strictly for the ear \
     in the requested language and tone using ONLY the grounded intent bullets and facts provided. \
     Never mention tools, JSON, schemas, code blocks, or forbidden claims.";

/// Typed error separating caller validation errors (HTTP `400`) from upstream/model failures (HTTP `502`).
#[derive(Debug)]
pub enum FractalTurnError {
    BadRequest(String),
    Upstream(anyhow::Error),
}

impl std::fmt::Display for FractalTurnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadRequest(msg) => write!(f, "{msg}"),
            Self::Upstream(err) => write!(f, "{err:#}"),
        }
    }
}

impl std::error::Error for FractalTurnError {}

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
    /// `1..=6` concise non-empty intent bullets to communicate naturally.
    pub intent_bullets: Vec<String>,
    #[serde(default)]
    pub facts: Vec<String>,
    pub tone: SpeechTone,
    #[serde(default = "default_max_sentences")]
    pub max_sentences: u8,
    pub language: String,
    #[serde(default)]
    pub forbid_claims: Vec<String>,
    #[serde(default = "default_voice_effort")]
    pub effort: EffortLevel,
}

fn default_max_sentences() -> u8 {
    2
}

fn default_voice_effort() -> EffortLevel {
    EffortLevel::Off
}

impl SpeechBrief {
    pub fn validate(&self) -> Result<()> {
        if self.intent_bullets.is_empty() || self.intent_bullets.len() > MAX_SPEECH_BRIEF_BULLETS {
            bail!(
                "SpeechBrief.intent_bullets len={} out of bounds (must be 1..={MAX_SPEECH_BRIEF_BULLETS})",
                self.intent_bullets.len()
            );
        }
        if self.intent_bullets.iter().any(|b| !has_non_whitespace_char(b)) {
            bail!("SpeechBrief.intent_bullets must not contain empty/blank entries");
        }
        if self.facts.len() > MAX_BRIEF_LIST_ITEMS {
            bail!(
                "SpeechBrief.facts len={} exceeds max {MAX_BRIEF_LIST_ITEMS}",
                self.facts.len()
            );
        }
        if self.forbid_claims.len() > MAX_BRIEF_LIST_ITEMS {
            bail!(
                "SpeechBrief.forbid_claims len={} exceeds max {MAX_BRIEF_LIST_ITEMS}",
                self.forbid_claims.len()
            );
        }
        if self.max_sentences == 0 || self.max_sentences > MAX_SPEECH_BRIEF_SENTENCES {
            bail!(
                "SpeechBrief.max_sentences={} out of bounds (must be 1..={MAX_SPEECH_BRIEF_SENTENCES})",
                self.max_sentences
            );
        }
        if self.language.trim().len() < 2 {
            bail!("SpeechBrief.language must be a non-empty language tag (min length 2)");
        }
        Ok(())
    }
}

/// Closed tagged union emitted by the Fractal Decision pass (`alex.router.fractal_decision.v1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum FractalAction {
    CallWorkflow {
        workflow_id: String,
        args: Value,
        async_delegate: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        idempotency_key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hold_brief: Option<SpeechBrief>,
    },
    Speak {
        #[serde(alias = "brief")]
        speech_brief: SpeechBrief,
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

    pub fn workflow_id(&self) -> Option<&str> {
        match self {
            Self::CallWorkflow { workflow_id, .. } => Some(workflow_id.as_str()),
            _ => None,
        }
    }

    /// Return the [`SpeechBrief`] that should be rendered on the zero-tool Voice pass, if any.
    pub fn speech_brief(&self) -> Option<&SpeechBrief> {
        match self {
            Self::Speak { speech_brief } => Some(speech_brief),
            Self::CallWorkflow { hold_brief, .. } => hold_brief.as_ref(),
            Self::Escalate { brief, .. } => brief.as_ref(),
            Self::Write { .. } | Self::ListenDoNothing { .. } | Self::WaitBurst { .. } => None,
        }
    }

    pub fn validate(&self, declared_workflows: &[String]) -> Result<()> {
        match self {
            Self::CallWorkflow {
                workflow_id,
                args,
                hold_brief,
                ..
            } => {
                if workflow_id.trim().is_empty() {
                    bail!("call_workflow.workflow_id must be non-empty");
                }
                // Fail-closed exact match (no whitespace padding forgiveness, matching schema enum):
                // empty `declared_workflows` refuses ALL `call_workflow` actions!
                if !declared_workflows.iter().any(|w| w == workflow_id) {
                    bail!(
                        "call_workflow.workflow_id `{workflow_id}` is not in declared_workflows (fail-closed)"
                    );
                }
                if !args.is_object() {
                    bail!("call_workflow.args must be a JSON object (fail-closed)");
                }
                if let Some(b) = hold_brief {
                    b.validate()?;
                }
            }
            Self::Speak { speech_brief } => speech_brief.validate()?,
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
                if !(MIN_WAIT_BURST_MS..=MAX_WAIT_BURST_MS).contains(wait_ms) {
                    bail!(
                        "wait_burst.wait_ms={wait_ms} out of bounds (must be {MIN_WAIT_BURST_MS}..={MAX_WAIT_BURST_MS})"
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
    /// Explicit allowlist of workflow IDs the Decision pass is permitted to invoke.
    /// Empty list fails closed (forbids `call_workflow` in both grammar and runtime validation).
    #[serde(default, alias = "allowed_workflows")]
    pub declared_workflows: Vec<String>,
    /// Optional tool definitions supplied by caller (NEVER forwarded on Voice pass and
    /// stripped from Decision pass `json_schema` calls so native tool calls cannot preempt JSON).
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
}

/// Response payload returned by `POST /v1/fractal/turn`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FractalTurnResponse {
    pub schema: String,
    pub decision: FractalAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spoken_text: Option<String>,
    pub voice_pass_executed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voice_pass_tools_stripped: Option<bool>,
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
///
/// When `declared_workflows` is empty, the `call_workflow` branch is omitted from `oneOf` so
/// the grammar fails closed and cannot emit undeclared workflows.
pub fn fractal_decision_json_schema(declared_workflows: &[String]) -> Value {
    let speech_brief_schema = json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["intent_bullets", "facts", "tone", "max_sentences", "language", "forbid_claims", "effort"],
        "properties": {
            "intent_bullets": {
                "type": "array",
                "minItems": 1,
                "maxItems": MAX_SPEECH_BRIEF_BULLETS,
                "items": { "type": "string", "minLength": 1, "pattern": "[^\\s\\u0085]" }
            },
            "facts": {
                "type": "array",
                "maxItems": MAX_BRIEF_LIST_ITEMS,
                "items": { "type": "string" }
            },
            "tone": { "type": "string", "enum": ["calm", "warm", "direct", "empathetic"] },
            "max_sentences": { "type": "integer", "minimum": 1, "maximum": MAX_SPEECH_BRIEF_SENTENCES },
            "language": { "type": "string", "minLength": 2 },
            "forbid_claims": {
                "type": "array",
                "maxItems": MAX_BRIEF_LIST_ITEMS,
                "items": { "type": "string" }
            },
            "effort": { "type": "string", "enum": ["off", "low", "high", "xhigh"] }
        }
    });

    let mut branches = Vec::with_capacity(6);
    if !declared_workflows.is_empty() {
        branches.push(json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["action", "workflow_id", "args", "async_delegate"],
            "properties": {
                "action": { "const": "call_workflow" },
                "workflow_id": { "type": "string", "enum": declared_workflows },
                "args": { "type": "object" },
                "async_delegate": { "type": "boolean" },
                "idempotency_key": { "type": ["string", "null"] },
                "hold_brief": { "anyOf": [speech_brief_schema.clone(), { "type": "null" }] }
            }
        }));
    }

    branches.push(json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["action", "speech_brief"],
        "properties": {
            "action": { "const": "speak" },
            "speech_brief": speech_brief_schema.clone()
        }
    }));
    branches.push(json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["action", "target", "payload", "idempotency_key"],
        "properties": {
            "action": { "const": "write" },
            "target": { "type": "string", "minLength": 1 },
            "payload": {},
            "idempotency_key": { "type": "string", "minLength": 1 }
        }
    }));
    branches.push(json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["action", "reason"],
        "properties": {
            "action": { "const": "listen_do_nothing" },
            "reason": { "type": "string", "minLength": 1 }
        }
    }));
    branches.push(json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["action", "wait_ms", "reason"],
        "properties": {
            "action": { "const": "wait_burst" },
            "wait_ms": {
                "type": "integer",
                "minimum": MIN_WAIT_BURST_MS,
                "maximum": MAX_WAIT_BURST_MS
            },
            "reason": { "type": "string", "minLength": 1 }
        }
    }));
    branches.push(json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["action", "reason", "summary"],
        "properties": {
            "action": { "const": "escalate" },
            "reason": { "type": "string", "minLength": 1 },
            "summary": { "type": "string", "minLength": 1 },
            "brief": { "anyOf": [speech_brief_schema, { "type": "null" }] }
        }
    }));

    json!({ "oneOf": branches })
}

/// Hard-strip EVERY key in [`VOICE_FORBIDDEN_KEYS`] and build the zero-tool Voice pass request
/// strictly from the router-owned grounding system prompt and a validated [`SpeechBrief`].
pub fn build_voice_pass_request(
    base_model: &str,
    brief: &SpeechBrief,
    voice_effort: EffortLevel,
    effort_cfg: &crate::config::EffortRouterConfig,
) -> Result<(Value, bool)> {
    brief.validate()?;

    let intent_block = brief
        .intent_bullets
        .iter()
        .map(|b| format!("- {}", b.trim()))
        .collect::<Vec<_>>()
        .join("\n");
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
         - intent_bullets:\n{}\n\
         - grounded_facts:\n{}\n\
         - forbid_claims:\n{}",
        brief.language,
        brief.tone.as_str(),
        brief.max_sentences,
        intent_block,
        facts_block,
        forbid_block
    );

    let mut obj = Map::new();
    obj.insert("model".into(), json!(base_model));
    obj.insert(
        "messages".into(),
        json!([
            { "role": "system", "content": ROUTER_OWNED_VOICE_SYSTEM_PROMPT },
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
        bail!("internal invariant failure: Voice pass payload still contains forbidden keys");
    }
    Ok((final_req, stripped))
}

/// Exact Unicode whitespace parity with JSON Schema ECMA-262 `[^\s\u0085]`:
/// matches iff `s` contains at least one char outside `char::is_whitespace()` ∪ `{'\u{FEFF}'}`
/// (identical across all Unicode code points, including `U+0085` NEXT LINE and `U+FEFF` BOM).
fn has_non_whitespace_char(s: &str) -> bool {
    s.chars().any(|c| !c.is_whitespace() && c != '\u{FEFF}')
}

/// Remove every forbidden tool/function/grammar key from a JSON request object.
pub fn strip_all_tool_keys(obj: &mut Map<String, Value>) {
    for key in VOICE_FORBIDDEN_KEYS {
        obj.remove(*key);
    }
}

/// Verify that ZERO forbidden tool/function/grammar keys exist in a Voice pass request payload.
pub fn assert_zero_tool_keys(req: &Value) -> bool {
    let Some(obj) = req.as_object() else {
        return false;
    };
    !VOICE_FORBIDDEN_KEYS.iter().any(|k| obj.contains_key(*k))
}

impl AlexRouterRuntime {
    /// Execute a decoupled Fractal Decision-Action-Abstention turn (`POST /v1/fractal/turn`).
    pub async fn execute_fractal_turn(
        &self,
        req: FractalTurnRequest,
        header_domain: Option<&str>,
        header_effort: Option<&str>,
        header_item_id: Option<&str>,
    ) -> std::result::Result<FractalTurnResponse, FractalTurnError> {
        let started = Instant::now();

        // 0. Upfront caller validation (ALL caller errors return HTTP 400 before any upstream call).
        if req.messages.is_empty() {
            return Err(FractalTurnError::BadRequest(
                "fractal turn requires non-empty `messages`".into(),
            ));
        }
        for (idx, msg) in req.messages.iter().enumerate() {
            let Some(obj) = msg.as_object() else {
                return Err(FractalTurnError::BadRequest(format!(
                    "messages[{idx}] must be a JSON object"
                )));
            };
            let role_ok = obj
                .get("role")
                .and_then(Value::as_str)
                .is_some_and(|r| !r.trim().is_empty());
            if !role_ok {
                return Err(FractalTurnError::BadRequest(format!(
                    "messages[{idx}].role must be a non-empty string"
                )));
            }
        }
        if req.declared_workflows.len() > MAX_DECLARED_WORKFLOWS {
            return Err(FractalTurnError::BadRequest(format!(
                "declared_workflows len={} exceeds max {MAX_DECLARED_WORKFLOWS}",
                req.declared_workflows.len()
            )));
        }
        for wf in &req.declared_workflows {
            if wf.trim().is_empty() || wf != wf.trim() {
                return Err(FractalTurnError::BadRequest(
                    "declared_workflows must contain non-empty workflow IDs without leading/trailing whitespace".into(),
                ));
            }
        }
        // Validate every supplied effort field independently (including blank strings & headers)
        // before applying precedence so an invalid header is never masked by a valid body field!
        let body_decision_effort = match req.decision_effort.as_deref() {
            Some(raw) => Some(EffortLevel::parse_str(raw.trim()).map_err(|e| {
                FractalTurnError::BadRequest(format!("invalid decision_effort `{raw}`: {e}"))
            })?),
            None => None,
        };
        let hdr_decision_effort = match header_effort {
            Some(raw) => Some(EffortLevel::parse_str(raw.trim()).map_err(|e| {
                FractalTurnError::BadRequest(format!("invalid X-Alex-Effort `{raw}`: {e}"))
            })?),
            None => None,
        };
        let explicit_decision_effort = body_decision_effort.or(hdr_decision_effort);
        let explicit_voice_effort = match req.voice_effort.as_deref() {
            Some(raw) => Some(EffortLevel::parse_str(raw.trim()).map_err(|e| {
                FractalTurnError::BadRequest(format!("invalid voice_effort `{raw}`: {e}"))
            })?),
            None => None,
        };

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

        // 1. Decision Pass: pin strictly to frozen primary engine model, use strict Draft-2020-12
        //    `fractal_decision_v1` json_schema grammar, and DO NOT forward raw `tools`/`tool_choice`
        //    directives alongside `json_schema` (prevents upstream native tool calls from bypassing
        //    the closed FractalAction JSON contract).
        let frozen_model = self.config().primary_engine.model.as_str();
        let decision_req = json!({
            "model": frozen_model,
            "messages": req.messages,
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": "fractal_decision_v1",
                    "strict": true,
                    "schema": fractal_decision_json_schema(&req.declared_workflows)
                }
            }
        });

        let route_dec = classify_request(
            &decision_req,
            header_domain,
            explicit_decision_effort.map(|e| e.as_str()),
            None,
            &self.config().effort_router,
        );
        let decision_effort = explicit_decision_effort.unwrap_or(route_dec.effort);

        let decision_started = Instant::now();
        let (dec_res, radix_ok) = self
            .call_primary_with_spin_guard(&decision_req, decision_effort, true, None)
            .await
            .context("executing Fractal Decision pass")
            .map_err(FractalTurnError::Upstream)?;
        let decision_wall_ms = decision_started.elapsed().as_millis() as u64;

        let raw_decision_text = dec_res.content.trim();
        let parsed_action: FractalAction = serde_json::from_str(raw_decision_text)
            .map_err(|e| {
                FractalTurnError::Upstream(anyhow!(
                    "Fractal Decision pass emitted invalid `{FRACTAL_DECISION_SCHEMA_V1}` JSON: {e}"
                ))
            })?;
        parsed_action
            .validate(&req.declared_workflows)
            .map_err(FractalTurnError::Upstream)?;

        let mut total_prompt_tokens = dec_res.prompt_tokens;
        let mut total_cached_tokens = dec_res.cached_tokens;
        let mut total_completion_tokens = dec_res.completion_tokens;
        let mut any_usage_incomplete = !dec_res.usage_reported;
        let mut any_first_pass_usage_missing = dec_res.first_pass_usage_missing;
        let mut any_usage_estimated = dec_res.usage_estimated;
        let mut local_attempts = 1u32;
        let mut any_spin_cut = dec_res.spin_loop_cut;
        let mut max_spin_cos = dec_res.spin_loop_max_cos;
        let decision_ttft_ms = dec_res.ttft_ms;

        // 2. Voice / SPEAK Pass (ONLY if decision emits a SpeechBrief) — HARD-STRIPS ALL TOOLS!
        let mut spoken_text: Option<String> = None;
        let mut voice_effort_used: Option<EffortLevel> = None;
        let mut voice_ttft_ms: Option<u64> = None;
        let mut voice_pass_executed = false;
        let mut voice_pass_tools_stripped: Option<bool> = None;

        if let Some(brief) = parsed_action.speech_brief() {
            let v_effort = explicit_voice_effort.unwrap_or(brief.effort);
            let (voice_payload, stripped) = build_voice_pass_request(
                frozen_model,
                brief,
                v_effort,
                &self.config().effort_router,
            )
            .map_err(FractalTurnError::Upstream)?;

            let voice_res = self
                .call_primary_raw_prepared(voice_payload)
                .await
                .context("executing zero-tool Fractal Voice pass")
                .map_err(FractalTurnError::Upstream)?;
            let trimmed_spoken = voice_res.content.trim();
            if trimmed_spoken.is_empty() {
                return Err(FractalTurnError::Upstream(anyhow!(
                    "zero-tool Fractal Voice pass returned empty spoken content (fail-closed)"
                )));
            }
            voice_pass_executed = true;
            voice_pass_tools_stripped = Some(stripped);
            local_attempts += 1;
            total_prompt_tokens += voice_res.prompt_tokens;
            total_cached_tokens += voice_res.cached_tokens;
            total_completion_tokens += voice_res.completion_tokens;
            any_usage_incomplete |= !voice_res.usage_reported;
            any_first_pass_usage_missing |= voice_res.first_pass_usage_missing;
            any_usage_estimated |= voice_res.usage_estimated;
            any_spin_cut |= voice_res.spin_loop_cut;
            max_spin_cos = max_spin_cos.max(voice_res.spin_loop_max_cos);
            voice_effort_used = Some(v_effort);
            voice_ttft_ms = Some(voice_res.ttft_ms);
            spoken_text = Some(trimmed_spoken.to_string());
        }

        let receipt = RouterReceipt {
            schema_version: ROUTER_RECEIPT_SCHEMA_V1.into(),
            item_id,
            arm: self.config().arm_id.clone(),
            arm_id: self.config().arm_id.clone(),
            router_config_sha256: self.config_sha256().to_string(),
            config_sha256: self.config_sha256().to_string(),
            domain: route_dec.domain,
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
            usage_incomplete: any_usage_incomplete,
            first_pass_usage_missing: any_first_pass_usage_missing,
            usage_estimated: any_usage_estimated,
            ttft_ms: voice_ttft_ms.unwrap_or(decision_ttft_ms),
            wall_ms: started.elapsed().as_millis() as u64,
            fractal_action_kind: Some(parsed_action.action_name().into()),
            fractal_decision_effort: Some(decision_effort),
            fractal_voice_pass_executed: Some(voice_pass_executed),
            fractal_voice_pass_tools_stripped: voice_pass_tools_stripped,
            fractal_workflow_id: parsed_action.workflow_id().map(ToString::to_string),
            fractal_decision_wall_ms: Some(decision_wall_ms),
        };
        if let Err(err) = self.append_receipt(&receipt) {
            eprintln!("alex-router warning: failed to append fractal receipt: {err:#}");
        }

        Ok(FractalTurnResponse {
            schema: FRACTAL_DECISION_SCHEMA_V1.into(),
            decision: parsed_action,
            spoken_text,
            voice_pass_executed,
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
            intent_bullets: vec!["Confirm next step warmly".into()],
            facts: vec!["Order #42 is ready".into()],
            tone: SpeechTone::Warm,
            max_sentences: 2,
            language: "pt-BR".into(),
            forbid_claims: vec!["guaranteed same-day delivery".into()],
            effort: EffortLevel::Off,
        };
        assert!(valid_brief.validate().is_ok());

        // 0 bullets, >6 bullets, ASCII blank, U+0085 NEXT LINE, and U+FEFF BOM fail closed.
        let mut bad_bullets = valid_brief.clone();
        bad_bullets.intent_bullets = vec![];
        assert!(bad_bullets.validate().is_err());
        bad_bullets.intent_bullets = vec!["   ".into()];
        assert!(bad_bullets.validate().is_err());
        bad_bullets.intent_bullets = vec!["\u{0085}".into()];
        assert!(bad_bullets.validate().is_err());
        bad_bullets.intent_bullets = vec!["\u{FEFF}".into()];
        assert!(bad_bullets.validate().is_err());
        bad_bullets.intent_bullets = (0..7).map(|i| format!("b{i}")).collect();
        assert!(bad_bullets.validate().is_err());

        let mut bad_sentences = valid_brief.clone();
        bad_sentences.max_sentences = 0;
        assert!(bad_sentences.validate().is_err());
        bad_sentences.max_sentences = 7;
        assert!(bad_sentences.validate().is_err());

        let declared = vec!["check_status".to_string(), "quote_order".to_string()];
        let good_wf = FractalAction::CallWorkflow {
            workflow_id: "check_status".into(),
            args: json!({"id": "42"}),
            async_delegate: true,
            idempotency_key: Some("ik-1".into()),
            hold_brief: Some(valid_brief.clone()),
        };
        assert!(good_wf.validate(&declared).is_ok());

        // Empty declared_workflows & whitespace-padded workflow_id MUST fail closed!
        assert!(good_wf.validate(&[]).is_err());
        let padded_wf = FractalAction::CallWorkflow {
            workflow_id: " check_status ".into(),
            args: json!({}),
            async_delegate: false,
            idempotency_key: None,
            hold_brief: None,
        };
        assert!(padded_wf.validate(&declared).is_err());
        let schema_empty = fractal_decision_json_schema(&[]);
        assert!(
            !schema_empty.to_string().contains("call_workflow"),
            "empty declared_workflows must omit call_workflow from grammar"
        );
        // Schema intent_bullets items must require non-whitespace ([^\s\u0085]) matching Rust parity.
        let schema_with_wf = fractal_decision_json_schema(&declared);
        assert!(schema_with_wf.to_string().contains(r#""pattern":"[^\\s\\u0085]""#));

        // Non-object args MUST fail closed!
        let bad_args = FractalAction::CallWorkflow {
            workflow_id: "check_status".into(),
            args: json!("not-an-object"),
            async_delegate: false,
            idempotency_key: None,
            hold_brief: None,
        };
        assert!(bad_args.validate(&declared).is_err());

        // Unknown action fields and missing required args/async_delegate fail deserialization!
        assert!(
            serde_json::from_str::<FractalAction>(
                r#"{"action":"call_workflow","workflow_id":"check_status"}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<FractalAction>(
                r#"{"action":"listen_do_nothing","reason":"ok","extra_field":1}"#
            )
            .is_err()
        );

        // wait_burst strictly 100..=15_000 ms.
        assert!(
            FractalAction::WaitBurst {
                wait_ms: 99,
                reason: "too short".into(),
            }
            .validate(&[])
            .is_err()
        );
        assert!(
            FractalAction::WaitBurst {
                wait_ms: 15_001,
                reason: "too long".into(),
            }
            .validate(&[])
            .is_err()
        );
        assert!(
            FractalAction::WaitBurst {
                wait_ms: 100,
                reason: "ok".into(),
            }
            .validate(&[])
            .is_ok()
        );
        assert!(
            FractalAction::WaitBurst {
                wait_ms: 15_000,
                reason: "ok".into(),
            }
            .validate(&[])
            .is_ok()
        );
    }

    #[test]
    fn voice_pass_request_hard_strips_all_forbidden_keys_including_response_format() {
        let brief = SpeechBrief {
            intent_bullets: vec!["Answer simply".into(), "State exact total".into()],
            facts: vec!["Total is 120.00".into()],
            tone: SpeechTone::Calm,
            max_sentences: 2,
            language: "en".into(),
            forbid_claims: vec!["zero fee".into()],
            effort: EffortLevel::Off,
        };
        let eff_cfg = crate::config::EffortRouterConfig::default();
        let (mut req, stripped) =
            build_voice_pass_request("Qwen4-35B-A3B-NVFP4", &brief, EffortLevel::Off, &eff_cfg)
                .unwrap();
        assert!(stripped);
        assert!(assert_zero_tool_keys(&req));
        for key in VOICE_FORBIDDEN_KEYS {
            assert!(req.get(*key).is_none(), "key `{key}` must be absent");
        }
        // Verify assert_zero_tool_keys catches response_format if injected!
        req["response_format"] = json!({"type": "json_object"});
        assert!(!assert_zero_tool_keys(&req));
    }
}
