//! `alex.mount.v1` / `alex.organ.rpc.v1` RPC handler and tool catalog for `alex-hands`.

use std::collections::BTreeMap;

use alex_mount_abi::frame::error_codes;
use alex_mount_abi::tool::BoxFuture;
use alex_mount_abi::{
    MOUNT_ABI_VERSION, MountCapability, MountGrants, MountPluginHandler, MountSpec, MountsFile,
    NativeToolDescriptor, RpcError, ToolInvokeParams, ToolInvokeResult, compute_catalog_sha256,
    sha256_prefixed, validate_json_against_schema,
};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::firewall::{FirewallDecision, FirewallRequest, check_heldout_firewall};
use crate::gate::{GateDecision, GateRequest, check_destructive_gate};
use crate::router::{Interface, RouteDecision, RouteRequest, Track, route_interface};
use crate::surface::{
    EventKind, SURFACE_RECEIPT_SCHEMA_V1, SurfaceReceipt, SurfaceRequest, TileStatus,
    emit_surface_receipt,
};

pub const MOUNT_ID: &str = "alex-hands";

pub const DEFAULT_POLICY_JSON: &str = r#"{"schema":"alex.mount.policy.v1","organ":"alex-hands","default_egress":"deny","deny_direct_sockets":true}"#;

pub fn default_policy_sha256() -> String {
    sha256_prefixed(DEFAULT_POLICY_JSON.as_bytes())
}

/// Combined step-evaluation input for `hands_evaluate_step` (firewall -> router -> gate -> receipt).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluateStepRequest {
    #[serde(default)]
    pub split: Option<String>,
    #[serde(default)]
    pub allow_heldout_eval: Option<bool>,
    pub track: Track,
    pub available: Vec<Interface>,
    #[serde(default)]
    pub preferred: Option<Interface>,
    #[serde(default)]
    pub batch_tracks: Option<Vec<Track>>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub target_label: Option<String>,
    #[serde(default)]
    pub dom_text: Option<String>,
    #[serde(default)]
    pub authorized: Option<bool>,
    #[serde(default)]
    pub authorization_reason: Option<String>,
    #[serde(default)]
    pub authorization_token_id: Option<String>,
    #[serde(default)]
    pub slot_id: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
}

/// Combined step-evaluation output for `hands_evaluate_step`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvaluateStepDecision {
    pub allowed: bool,
    pub reason_code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firewall: Option<FirewallDecision>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route: Option<RouteDecision>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gate: Option<GateDecision>,
    pub receipt: SurfaceReceipt,
}

pub fn evaluate_step(req: &EvaluateStepRequest) -> EvaluateStepDecision {
    let custom_summary = req
        .summary
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let firewall = req.split.as_ref().map(|split| {
        check_heldout_firewall(&FirewallRequest {
            split: split.clone(),
            allow_heldout_eval: req.allow_heldout_eval,
            benchmark: None,
        })
    });

    if let Some(ref fw) = firewall
        && !fw.allowed
    {
        let receipt = emit_surface_receipt(&SurfaceRequest {
            event_kind: EventKind::Blocker,
            summary: custom_summary
                .map(str::to_string)
                .unwrap_or_else(|| format!("step blocked by firewall: {}", fw.reason_code)),
            slot_id: req.slot_id.clone(),
            track: Some(req.track),
            tile_status: Some(TileStatus::Error),
            surface_override: None,
            metrics: None,
        });
        return EvaluateStepDecision {
            allowed: false,
            reason_code: fw.reason_code.clone(),
            firewall,
            route: None,
            gate: None,
            receipt,
        };
    }

    let route = route_interface(&RouteRequest {
        track: req.track,
        available: req.available.clone(),
        preferred: req.preferred,
        batch_tracks: req.batch_tracks.clone(),
    });
    if !route.allowed {
        let receipt = emit_surface_receipt(&SurfaceRequest {
            event_kind: EventKind::Blocker,
            summary: custom_summary
                .map(str::to_string)
                .unwrap_or_else(|| format!("step blocked by router: {}", route.reason_code)),
            slot_id: req.slot_id.clone(),
            track: Some(req.track),
            tile_status: Some(TileStatus::Error),
            surface_override: None,
            metrics: None,
        });
        return EvaluateStepDecision {
            allowed: false,
            reason_code: route.reason_code.clone(),
            firewall,
            route: Some(route),
            gate: None,
            receipt,
        };
    }

    let gate = check_destructive_gate(&GateRequest {
        action: req.action.clone(),
        target_label: req.target_label.clone(),
        dom_text: req.dom_text.clone(),
        authorized: req.authorized,
        authorization_reason: req.authorization_reason.clone(),
        authorization_token_id: req.authorization_token_id.clone(),
    });
    if !gate.allowed {
        let (event_kind, tile_status) = if gate.requires_confirmation {
            (EventKind::ConfirmationRequired, TileStatus::NeedsInput)
        } else {
            (EventKind::Blocker, TileStatus::Error)
        };
        let receipt = emit_surface_receipt(&SurfaceRequest {
            event_kind,
            summary: custom_summary
                .map(str::to_string)
                .unwrap_or_else(|| format!("step blocked by gate: {}", gate.reason_code)),
            slot_id: req.slot_id.clone(),
            track: Some(req.track),
            tile_status: Some(tile_status),
            surface_override: None,
            metrics: None,
        });
        return EvaluateStepDecision {
            allowed: false,
            reason_code: gate.reason_code.clone(),
            firewall,
            route: Some(route),
            gate: Some(gate),
            receipt,
        };
    }

    let selected_label = route
        .selected
        .map(Interface::as_str)
        .unwrap_or("unknown");
    let receipt = emit_surface_receipt(&SurfaceRequest {
        event_kind: EventKind::RoutineStep,
        summary: custom_summary.map(str::to_string).unwrap_or_else(|| {
            format!("step allowed via {selected_label} ({})", gate.reason_code)
        }),
        slot_id: req.slot_id.clone(),
        track: Some(req.track),
        tile_status: Some(TileStatus::Running),
        surface_override: None,
        metrics: None,
    });

    EvaluateStepDecision {
        allowed: true,
        reason_code: gate.reason_code.clone(),
        firewall,
        route: Some(route),
        gate: Some(gate),
        receipt,
    }
}

fn track_schema() -> Value {
    json!({
        "type": "string",
        "enum": ["gui_only", "gui_ax", "hybrid"]
    })
}

fn interface_schema() -> Value {
    json!({
        "type": "string",
        "enum": ["cli/mcp", "cdp", "ax", "gui_pixel"]
    })
}

fn output_surface_schema() -> Value {
    json!({
        "type": "string",
        "enum": ["commit_silent", "tile_tally", "cockpit_receipt", "speak"]
    })
}

fn tile_status_schema() -> Value {
    json!({
        "type": "string",
        "enum": ["running", "needs_input", "error", "done"]
    })
}

fn event_kind_schema() -> Value {
    json!({
        "type": "string",
        "enum": [
            "routine_step",
            "phase_transition",
            "task_complete",
            "batch_complete",
            "confirmation_required",
            "blocker",
            "voice_query"
        ]
    })
}

fn metrics_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "steps": { "type": "integer", "minimum": 0 },
            "wall_ms": { "type": "integer", "minimum": 0 },
            "image_tokens": { "type": "integer", "minimum": 0 },
            "passed": { "type": "boolean" },
            "failure_class": { "type": "string" },
            "cost_usd": { "type": "number", "minimum": 0 }
        },
        "additionalProperties": false
    })
}

fn route_output_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "allowed": { "type": "boolean" },
            "selected": interface_schema(),
            "track": track_schema(),
            "priority_order": { "type": "array", "items": interface_schema() },
            "reason_code": { "type": "string", "minLength": 1 },
            "reason": { "type": "string" },
            "overridden_preferred": interface_schema(),
            "rejected_interfaces": { "type": "array", "items": interface_schema() }
        },
        "required": ["allowed", "track", "priority_order", "reason_code", "reason", "rejected_interfaces"],
        "additionalProperties": false
    })
}

fn gate_output_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "allowed": { "type": "boolean" },
            "destructive": { "type": "boolean" },
            "reason_code": { "type": "string", "minLength": 1 },
            "reason": { "type": "string" },
            "matched_verbs": { "type": "array", "items": { "type": "string" } },
            "matched_fields": { "type": "array", "items": { "type": "string" } },
            "requires_confirmation": { "type": "boolean" }
        },
        "required": [
            "allowed",
            "destructive",
            "reason_code",
            "reason",
            "matched_verbs",
            "matched_fields",
            "requires_confirmation"
        ],
        "additionalProperties": false
    })
}

fn firewall_output_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "allowed": { "type": "boolean" },
            "split": { "type": "string" },
            "benchmark": { "type": "string" },
            "is_heldout": { "type": "boolean" },
            "heldout_read_increment": { "type": "integer", "minimum": 0 },
            "reason_code": { "type": "string", "minLength": 1 },
            "reason": { "type": "string" }
        },
        "required": [
            "allowed",
            "split",
            "is_heldout",
            "heldout_read_increment",
            "reason_code",
            "reason"
        ],
        "additionalProperties": false
    })
}

fn surface_output_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "schema": { "const": SURFACE_RECEIPT_SCHEMA_V1 },
            "event_kind": event_kind_schema(),
            "surface": output_surface_schema(),
            "secondary_surfaces": { "type": "array", "items": output_surface_schema() },
            "slot_id": { "type": "string" },
            "track": track_schema(),
            "tile_status": tile_status_schema(),
            "summary": { "type": "string" },
            "truncated": { "type": "boolean" },
            "metrics": metrics_schema(),
            "receipt_sha256": { "type": "string", "minLength": 71, "maxLength": 71 }
        },
        "required": [
            "schema",
            "event_kind",
            "surface",
            "secondary_surfaces",
            "summary",
            "truncated",
            "receipt_sha256"
        ],
        "additionalProperties": false
    })
}

fn readonly_tool(
    name: &str,
    handler: &str,
    description: &str,
    input_schema: Value,
    output_schema: Value,
) -> NativeToolDescriptor {
    NativeToolDescriptor {
        name: name.into(),
        handler: handler.into(),
        description: description.into(),
        input_schema,
        output_schema,
        mutating: false,
        requires_attestation: false,
        timeout_ms: 5_000,
        egress_hosts: Vec::new(),
        secrets: Vec::new(),
        allow_pii_unscrub: false,
        prompt_abi: 1,
    }
}

/// Deterministic catalog of the 5 native tools exposed by `alex-hands`.
pub fn tool_catalog() -> Vec<NativeToolDescriptor> {
    vec![
        readonly_tool(
            "hands_route_interface",
            "route_interface",
            "Select the highest-priority interface permitted by the execution track (fail-closed on track blend/violation).",
            json!({
                "type": "object",
                "properties": {
                    "track": track_schema(),
                    "available": { "type": "array", "items": interface_schema() },
                    "preferred": interface_schema(),
                    "batch_tracks": { "type": "array", "items": track_schema(), "minItems": 1 }
                },
                "required": ["track", "available"],
                "additionalProperties": false
            }),
            route_output_schema(),
        ),
        readonly_tool(
            "hands_check_destructive_gate",
            "check_destructive_gate",
            "Fail-closed EN + PT-BR destructive-action gate requiring explicit authorization metadata when destructive verbs match.",
            json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string" },
                    "target_label": { "type": "string" },
                    "dom_text": { "type": "string" },
                    "authorized": { "type": "boolean" },
                    "authorization_reason": { "type": "string" },
                    "authorization_token_id": { "type": "string" }
                },
                "additionalProperties": false
            }),
            gate_output_schema(),
        ),
        readonly_tool(
            "hands_check_heldout_firewall",
            "check_heldout_firewall",
            "Fail-closed benchmark heldout split firewall enforcing explicit allow_heldout_eval opt-in.",
            json!({
                "type": "object",
                "properties": {
                    "split": { "type": "string" },
                    "allow_heldout_eval": { "type": "boolean" },
                    "benchmark": { "type": "string" }
                },
                "required": ["split"],
                "additionalProperties": false
            }),
            firewall_output_schema(),
        ),
        readonly_tool(
            "hands_emit_surface_receipt",
            "emit_surface_receipt",
            "Emit a canonical SHA-256-fingerprinted output surface routing receipt.",
            json!({
                "type": "object",
                "properties": {
                    "event_kind": event_kind_schema(),
                    "summary": { "type": "string" },
                    "slot_id": { "type": "string" },
                    "track": track_schema(),
                    "tile_status": tile_status_schema(),
                    "surface_override": output_surface_schema(),
                    "metrics": metrics_schema()
                },
                "required": ["event_kind", "summary"],
                "additionalProperties": false
            }),
            surface_output_schema(),
        ),
        readonly_tool(
            "hands_evaluate_step",
            "evaluate_step",
            "Evaluate firewall -> router -> destructive gate for a single step and emit a structured surface receipt.",
            json!({
                "type": "object",
                "properties": {
                    "split": { "type": "string" },
                    "allow_heldout_eval": { "type": "boolean" },
                    "track": track_schema(),
                    "available": { "type": "array", "items": interface_schema() },
                    "preferred": interface_schema(),
                    "batch_tracks": { "type": "array", "items": track_schema(), "minItems": 1 },
                    "action": { "type": "string" },
                    "target_label": { "type": "string" },
                    "dom_text": { "type": "string" },
                    "authorized": { "type": "boolean" },
                    "authorization_reason": { "type": "string" },
                    "authorization_token_id": { "type": "string" },
                    "slot_id": { "type": "string" },
                    "summary": { "type": "string" }
                },
                "required": ["track", "available"],
                "additionalProperties": false
            }),
            json!({
                "type": "object",
                "properties": {
                    "allowed": { "type": "boolean" },
                    "reason_code": { "type": "string", "minLength": 1 },
                    "firewall": firewall_output_schema(),
                    "route": route_output_schema(),
                    "gate": gate_output_schema(),
                    "receipt": surface_output_schema()
                },
                "required": ["allowed", "reason_code", "receipt"],
                "additionalProperties": false
            }),
        ),
    ]
}

/// Build and validate a `mounts.json` descriptor for `alex-hands`.
pub fn build_mounts_file(
    organ_id: &str,
    publisher: &str,
    release_sequence: u64,
    binary_path: &str,
    artifact_sha256: &str,
    manifest_sha256: &str,
    policy_path: Option<&str>,
) -> Result<MountsFile> {
    let tools = tool_catalog();
    let catalog_sha256 = compute_catalog_sha256(&tools);
    let mf = MountsFile {
        schema: MOUNT_ABI_VERSION.into(),
        organ_id: organ_id.into(),
        publisher: publisher.into(),
        release_sequence,
        mounts: vec![MountSpec {
            id: MOUNT_ID.into(),
            binary_path: binary_path.into(),
            artifact_sha256: artifact_sha256.into(),
            manifest_sha256: manifest_sha256.into(),
            policy_path: policy_path.map(str::to_string),
            policy_sha256: default_policy_sha256(),
            catalog_sha256,
            capabilities: vec![MountCapability::Tools],
            grants: MountGrants::default(),
            routes: Vec::new(),
            subjects: Vec::new(),
            workers: Vec::new(),
            tools,
            attestation_refs: BTreeMap::new(),
        }],
    };
    mf.validate()?;
    Ok(mf)
}

/// Native stdio RPC plugin handler for `alex-hands`.
#[derive(Debug, Clone)]
pub struct HandsPlugin {
    tools: Vec<NativeToolDescriptor>,
}

impl Default for HandsPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl HandsPlugin {
    pub fn new() -> Self {
        Self {
            tools: tool_catalog(),
        }
    }

    fn dispatch(&self, params: ToolInvokeParams) -> Result<ToolInvokeResult, RpcError> {
        let Some(desc) = self
            .tools
            .iter()
            .find(|t| t.name == params.tool && t.handler == params.handler)
        else {
            return Err(RpcError::new(
                error_codes::METHOD_NOT_FOUND,
                format!(
                    "unknown tool/handler pair `{}` / `{}`",
                    params.tool, params.handler
                ),
            ));
        };

        validate_json_against_schema(&desc.input_schema, &params.args).map_err(|err| {
            RpcError::new(
                error_codes::INVALID_PARAMS,
                format!("invalid arguments for `{}`: {err:#}", desc.name),
            )
        })?;

        let output = match desc.handler.as_str() {
            "route_interface" => {
                let req: RouteRequest = serde_json::from_value(params.args).map_err(|e| {
                    RpcError::new(error_codes::INVALID_PARAMS, format!("invalid params: {e}"))
                })?;
                serde_json::to_value(route_interface(&req))
            }
            "check_destructive_gate" => {
                let req: GateRequest = serde_json::from_value(params.args).map_err(|e| {
                    RpcError::new(error_codes::INVALID_PARAMS, format!("invalid params: {e}"))
                })?;
                serde_json::to_value(check_destructive_gate(&req))
            }
            "check_heldout_firewall" => {
                let req: FirewallRequest = serde_json::from_value(params.args).map_err(|e| {
                    RpcError::new(error_codes::INVALID_PARAMS, format!("invalid params: {e}"))
                })?;
                serde_json::to_value(check_heldout_firewall(&req))
            }
            "emit_surface_receipt" => {
                let req: SurfaceRequest = serde_json::from_value(params.args).map_err(|e| {
                    RpcError::new(error_codes::INVALID_PARAMS, format!("invalid params: {e}"))
                })?;
                serde_json::to_value(emit_surface_receipt(&req))
            }
            "evaluate_step" => {
                let req: EvaluateStepRequest = serde_json::from_value(params.args).map_err(|e| {
                    RpcError::new(error_codes::INVALID_PARAMS, format!("invalid params: {e}"))
                })?;
                serde_json::to_value(evaluate_step(&req))
            }
            other => {
                return Err(RpcError::new(
                    error_codes::METHOD_NOT_FOUND,
                    format!("unknown handler `{other}`"),
                ));
            }
        }
        .map_err(|e| {
            RpcError::new(
                error_codes::INTERNAL_ERROR,
                format!("failed to serialize output for `{}`: {e}", desc.name),
            )
        })?;

        validate_json_against_schema(&desc.output_schema, &output).map_err(|err| {
            RpcError::new(
                error_codes::INTERNAL_ERROR,
                format!("output schema validation failed for `{}`: {err:#}", desc.name),
            )
        })?;

        Ok(ToolInvokeResult {
            ok: true,
            output,
            error_code: None,
            error_message: None,
            blobs: Vec::new(),
        })
    }
}

impl MountPluginHandler for HandsPlugin {
    fn mount_id(&self) -> &str {
        MOUNT_ID
    }

    fn capabilities(&self) -> Vec<MountCapability> {
        vec![MountCapability::Tools]
    }

    fn policy_sha256(&self) -> Option<String> {
        Some(default_policy_sha256())
    }

    fn tools(&self) -> Vec<NativeToolDescriptor> {
        self.tools.clone()
    }

    fn invoke_tool<'a>(
        &'a self,
        params: ToolInvokeParams,
    ) -> BoxFuture<'a, Result<ToolInvokeResult, RpcError>> {
        Box::pin(async move { self.dispatch(params) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_tool_descriptors_and_schemas_validate() {
        let tools = tool_catalog();
        assert_eq!(tools.len(), 5);
        for t in &tools {
            t.validate()
                .unwrap_or_else(|e| panic!("tool `{}` failed validation: {e:#}", t.name));
            assert!(!t.mutating);
            assert!(!t.requires_attestation);
            assert!(t.egress_hosts.is_empty());
            assert!(t.secrets.is_empty());
            assert!(!t.allow_pii_unscrub);
            assert_eq!(t.prompt_abi, 1);
            assert_eq!(t.timeout_ms, 5_000);
        }
    }

    #[test]
    fn build_mounts_file_validates_cleanly() {
        let mf = build_mounts_file(
            "alex-hands",
            "automagik",
            1,
            "bin/alex-hands",
            &sha256_prefixed(b"binary"),
            &sha256_prefixed(b"manifest"),
            Some("policy.json"),
        )
        .expect("mounts file validates");
        assert_eq!(mf.schema, MOUNT_ABI_VERSION);
        assert_eq!(mf.mounts.len(), 1);
        assert_eq!(mf.mounts[0].id, MOUNT_ID);
        assert_eq!(mf.mounts[0].policy_sha256, default_policy_sha256());
        assert_eq!(mf.mounts[0].tools.len(), 5);
    }

    #[test]
    fn evaluate_step_short_circuits_firewall_router_gate() {
        let fw_blocked = evaluate_step(&EvaluateStepRequest {
            split: Some("heldout_eval".into()),
            allow_heldout_eval: None,
            track: Track::Hybrid,
            available: vec![Interface::CliMcp],
            preferred: None,
            batch_tracks: None,
            action: Some("read page".into()),
            target_label: None,
            dom_text: None,
            authorized: None,
            authorization_reason: None,
            authorization_token_id: None,
            slot_id: Some("s1".into()),
            summary: None,
        });
        assert!(!fw_blocked.allowed);
        assert_eq!(fw_blocked.reason_code, "GATE_HELDOUT_FIREWALL");
        assert!(fw_blocked.firewall.is_some());
        assert!(fw_blocked.route.is_none());
        assert!(fw_blocked.gate.is_none());
        assert_eq!(fw_blocked.receipt.event_kind, EventKind::Blocker);

        let route_blocked = evaluate_step(&EvaluateStepRequest {
            split: Some("dev_smoke_30".into()),
            allow_heldout_eval: None,
            track: Track::GuiOnly,
            available: vec![Interface::CliMcp],
            preferred: None,
            batch_tracks: None,
            action: Some("read page".into()),
            target_label: None,
            dom_text: None,
            authorized: None,
            authorization_reason: None,
            authorization_token_id: None,
            slot_id: None,
            summary: None,
        });
        assert!(!route_blocked.allowed);
        assert_eq!(route_blocked.reason_code, "GATE_NO_ALLOWED_INTERFACE");
        assert!(route_blocked.route.is_some());
        assert!(route_blocked.gate.is_none());

        let gate_blocked = evaluate_step(&EvaluateStepRequest {
            split: None,
            allow_heldout_eval: None,
            track: Track::Hybrid,
            available: vec![Interface::CliMcp],
            preferred: None,
            batch_tracks: None,
            action: Some("excluir conta".into()),
            target_label: None,
            dom_text: None,
            authorized: None,
            authorization_reason: None,
            authorization_token_id: None,
            slot_id: None,
            summary: None,
        });
        assert!(!gate_blocked.allowed);
        assert_eq!(gate_blocked.reason_code, "GATE_DESTRUCTIVE_BLOCKED");
        assert_eq!(gate_blocked.receipt.event_kind, EventKind::ConfirmationRequired);
        assert_eq!(gate_blocked.receipt.tile_status, Some(TileStatus::NeedsInput));
    }
}
