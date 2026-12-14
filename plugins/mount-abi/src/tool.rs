//! Native tool descriptors, bidirectional local JSON Schema 2020-12 validation (no remote `$ref`),
//! `alex.organ.rpc.v1` wire payloads, and the plugin-side `serve_rpc_stdio` runtime loop.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncWrite, BufReader};
use tokio::sync::{Mutex, Semaphore, oneshot};

use crate::frame::{
    BlobHandle, CancelParams, RpcEnvelope, RpcError, error_codes, read_rpc_frame, write_rpc_frame,
};
use crate::manifest::{
    MOUNT_ABI_VERSION, MountCapability, PROMPT_ABI_V1, compute_catalog_sha256,
    is_valid_secret_name, validate_hostname, validate_safe_slug,
};

pub const DEFAULT_TOOL_TIMEOUT_MS: u64 = 15_000;
pub const MAX_TOOL_TIMEOUT_MS: u64 = 120_000;
pub const DEFAULT_MAX_INFLIGHT_REQUESTS: usize = 64;

/// First-class native tool descriptor exposed via `tools.list` and pinned in `mounts.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeToolDescriptor {
    pub name: String,
    pub handler: String,
    pub description: String,
    pub input_schema: Value,
    pub output_schema: Value,
    #[serde(default)]
    pub mutating: bool,
    #[serde(default)]
    pub requires_attestation: bool,
    #[serde(default = "default_tool_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub egress_hosts: Vec<String>,
    #[serde(default)]
    pub secrets: Vec<String>,
    #[serde(default)]
    pub allow_pii_unscrub: bool,
    #[serde(default = "default_prompt_abi")]
    pub prompt_abi: u32,
}

fn default_tool_timeout_ms() -> u64 {
    DEFAULT_TOOL_TIMEOUT_MS
}

fn default_prompt_abi() -> u32 {
    PROMPT_ABI_V1
}

impl NativeToolDescriptor {
    pub fn validate(&self) -> Result<()> {
        validate_safe_slug("tool name", &self.name)?;
        validate_safe_slug("tool handler", &self.handler)?;
        if self.description.trim().is_empty() || self.description.len() > 1024 {
            bail!("tool `{}` description must be 1..=1024 chars", self.name);
        }
        if self.timeout_ms == 0 || self.timeout_ms > MAX_TOOL_TIMEOUT_MS {
            bail!(
                "tool `{}` timeout_ms={} out of range (1..={MAX_TOOL_TIMEOUT_MS})",
                self.name,
                self.timeout_ms
            );
        }
        if self.prompt_abi != PROMPT_ABI_V1 {
            bail!(
                "tool `{}` unsupported prompt_abi {} (expected {PROMPT_ABI_V1})",
                self.name,
                self.prompt_abi
            );
        }
        for host in &self.egress_hosts {
            validate_hostname("tool egress_host", host)?;
        }
        for secret in &self.secrets {
            if !is_valid_secret_name(secret) {
                bail!("tool `{}` invalid secret name `{secret}`", self.name);
            }
        }
        validate_json_schema_definition(&self.input_schema)?;
        validate_json_schema_definition(&self.output_schema)?;
        Ok(())
    }
}

/// Host-resolved caller identity & phase (NEVER populated from model arguments).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostIdentity {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<String>,
    #[serde(default)]
    pub shadow_mode: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelloParams {
    pub abi: String,
    pub mount_id: String,
    pub generation: u64,
    pub shadow_mode: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelloResult {
    pub abi: String,
    pub mount_id: String,
    pub generation: u64,
    pub capabilities: Vec<MountCapability>,
    pub catalog_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthResult {
    pub ok: bool,
    pub generation: u64,
    pub inflight: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShutdownParams {
    pub drain_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolsListResult {
    pub catalog_sha256: String,
    pub tools: Vec<NativeToolDescriptor>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolInvokeParams {
    pub tool: String,
    pub handler: String,
    pub generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<String>,
    #[serde(default)]
    pub identity: HostIdentity,
    pub args: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolInvokeResult {
    pub ok: bool,
    pub output: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blobs: Vec<BlobHandle>,
}

/// Pre-TLS egress authorization request built by the host BEFORE credentials, DNS, or TLS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressAuthorizeParams {
    pub generation: u64,
    pub caller_tool: String,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    pub has_body: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_sha256: Option<String>,
    pub canonical_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressDecision {
    pub allow: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
    pub canonical_digest: String,
}

/// Plugin -> Host mediated outbound HTTP request (`host.http.send`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostHttpRequest {
    pub caller_tool: String,
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostHttpResponse {
    pub status: u16,
    pub ok: bool,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    pub body_text: String,
}

/// Host `HttpTransport` logical-destination local invocation (`logical.handle`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogicalRequest {
    pub destination: String,
    pub method: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Value>,
    pub caller_tool: String,
    pub generation: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogicalResponse {
    pub status: u16,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    pub body: Value,
}

/// Host-owned webhook ingress forwarded over IPC (`route.handle` / `webhook.receive`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookRequest {
    pub method: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    pub body_utf8: String,
    pub generation: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookResponse {
    pub status: u16,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    pub body: Value,
}

/// Host-owned NATS stimulus delivery (`stimulus.deliver` / `ingress.deliver`).
/// Host MUST ACK NATS strictly AFTER `ack == true && dedup_committed == true`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StimulusDeliverParams {
    pub subject: String,
    pub message_id: String,
    pub sequence: u64,
    pub payload: Value,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    pub generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StimulusDeliverResult {
    pub ack: bool,
    pub dedup_committed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Generation-leased worker lifecycle control (`worker.start/tick/drain/stop`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerControlParams {
    pub worker_id: String,
    pub generation: u64,
    pub lease_token: String,
    pub lease_expires_at_ms: u64,
    #[serde(default)]
    pub shadow_mode: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerTickResult {
    pub ok: bool,
    pub processed: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Supported local JSON Schema 2020-12 vocabulary (fail-closed on any unsupported assertion
/// keyword such as `pattern`, `if`/`then`/`else`, `patternProperties`, or `dependentSchemas`
/// so schemas are never silently ignored).
const SUPPORTED_SCHEMA_KEYWORDS: &[&str] = &[
    "$schema",
    "$id",
    "$defs",
    "definitions",
    "$ref",
    "title",
    "description",
    "default",
    "examples",
    "type",
    "const",
    "enum",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "minItems",
    "maxItems",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
    "allOf",
    "anyOf",
    "oneOf",
    "not",
];

/// Validate a JSON Schema 2020-12 definition statically, strictly rejecting remote `$ref`
/// and any unsupported assertion keyword (fail-closed).
pub fn validate_json_schema_definition(schema: &Value) -> Result<()> {
    fn walk(root: &Value, node: &Value, depth: usize) -> Result<()> {
        if depth > 32 {
            bail!("JSON Schema exceeds max nesting depth (32)");
        }
        match node {
            Value::Bool(_) => Ok(()),
            Value::Object(map) => {
                for (k, v) in map {
                    if !SUPPORTED_SCHEMA_KEYWORDS.contains(&k.as_str()) {
                        bail!(
                            "unsupported JSON Schema keyword `{k}` rejected fail-closed (not in enforced local 2020-12 subset)"
                        );
                    }
                    if k == "$ref" {
                        let Some(s) = v.as_str() else {
                            bail!("JSON Schema `$ref` must be a string");
                        };
                        if !s.starts_with('#') {
                            bail!("remote JSON Schema `$ref` (`{s}`) is forbidden (fail-closed)");
                        }
                        let _ = resolve_local_ref(root, s)?;
                    } else if k == "$id" {
                        let Some(id_val) = v.as_str() else {
                            bail!("JSON Schema `$id` must be a string");
                        };
                        if id_val.starts_with("file://") {
                            bail!("file:// JSON Schema `$id` (`{id_val}`) is forbidden");
                        }
                    } else if matches!(k.as_str(), "$schema" | "title" | "description") {
                        if !v.is_string() {
                            bail!("JSON Schema `{k}` must be a string");
                        }
                    } else if k == "type" {
                        let valid_t = |s: &str| {
                            matches!(
                                s,
                                "null" | "boolean" | "integer" | "number" | "string" | "array" | "object"
                            )
                        };
                        match v {
                            Value::String(s) if valid_t(s) => {}
                            Value::Array(arr)
                                if !arr.is_empty()
                                    && arr.iter().all(|x| x.as_str().is_some_and(valid_t)) => {}
                            _ => bail!("JSON Schema `type` has invalid value `{v}`"),
                        }
                    } else if k == "required" {
                        let Some(arr) = v.as_array() else {
                            bail!("JSON Schema `required` must be an array of strings");
                        };
                        if !arr.iter().all(Value::is_string) {
                            bail!("JSON Schema `required` entries must all be strings");
                        }
                    } else if k == "enum" {
                        let Some(arr) = v.as_array() else {
                            bail!("JSON Schema `enum` must be an array");
                        };
                        if arr.is_empty() {
                            bail!("JSON Schema `enum` must be non-empty");
                        }
                    } else if matches!(k.as_str(), "minItems" | "maxItems" | "minLength" | "maxLength") {
                        if v.as_u64().is_none() {
                            bail!("JSON Schema `{k}` must be a non-negative integer");
                        }
                    } else if matches!(k.as_str(), "minimum" | "maximum") {
                        if !v.as_f64().is_some_and(f64::is_finite) {
                            bail!("JSON Schema `{k}` must be a finite number");
                        }
                    } else if matches!(k.as_str(), "properties" | "$defs" | "definitions") {
                        let Some(sub) = v.as_object() else {
                            bail!("JSON Schema `{k}` must be an object");
                        };
                        for child in sub.values() {
                            walk(root, child, depth + 1)?;
                        }
                    } else if matches!(k.as_str(), "items" | "additionalProperties" | "not") {
                        walk(root, v, depth + 1)?;
                    } else if matches!(k.as_str(), "allOf" | "anyOf" | "oneOf") {
                        let Some(arr) = v.as_array() else {
                            bail!("JSON Schema `{k}` must be an array");
                        };
                        if arr.is_empty() {
                            bail!("JSON Schema `{k}` must be non-empty");
                        }
                        for child in arr {
                            walk(root, child, depth + 1)?;
                        }
                    }
                }
                Ok(())
            }
            _ => bail!("JSON Schema node must be an object or boolean"),
        }
    }
    walk(schema, schema, 0)
}

/// Validate a JSON instance against a local JSON Schema 2020-12 definition (both directions:
/// tool input arguments and tool output payloads). Rejects remote `$ref` fail-closed.
pub fn validate_json_against_schema(schema: &Value, instance: &Value) -> Result<()> {
    validate_json_schema_definition(schema)?;
    validate_node(schema, schema, instance, "$", 0)
}

fn resolve_local_ref<'a>(root: &'a Value, reference: &str) -> Result<&'a Value> {
    if reference == "#" {
        return Ok(root);
    }
    let Some(pointer) = reference.strip_prefix('#') else {
        bail!("remote JSON Schema `$ref` (`{reference}`) is forbidden");
    };
    root.pointer(pointer)
        .ok_or_else(|| anyhow::anyhow!("unresolved local JSON Schema `$ref` `{reference}`"))
}

fn validate_node(
    root: &Value,
    schema: &Value,
    instance: &Value,
    path: &str,
    depth: usize,
) -> Result<()> {
    if depth > 32 {
        bail!("schema validation depth exceeded at `{path}`");
    }
    match schema {
        Value::Bool(true) => return Ok(()),
        Value::Bool(false) => bail!("value rejected by `false` schema at `{path}`"),
        Value::Object(_) => {}
        _ => bail!("invalid schema node at `{path}`"),
    }
    let obj = schema.as_object().unwrap();

    if let Some(ref_str) = obj.get("$ref").and_then(Value::as_str) {
        let target = resolve_local_ref(root, ref_str)?;
        validate_node(root, target, instance, path, depth + 1)?;
    }

    if let Some(const_val) = obj.get("const")
        && instance != const_val
    {
        bail!("schema const mismatch at `{path}`");
    }

    if let Some(enum_arr) = obj.get("enum").and_then(Value::as_array)
        && !enum_arr.iter().any(|v| v == instance)
    {
        bail!("value at `{path}` is not in schema `enum`");
    }

    if let Some(type_val) = obj.get("type") {
        let matches_type = |t: &str| match t {
            "null" => instance.is_null(),
            "boolean" => instance.is_boolean(),
            "integer" => {
                instance.as_i64().is_some()
                    || instance.as_u64().is_some()
                    || instance.as_f64().is_some_and(|f| f.is_finite() && f.fract() == 0.0)
            }
            "number" => instance.is_number(),
            "string" => instance.is_string(),
            "array" => instance.is_array(),
            "object" => instance.is_object(),
            _ => false,
        };
        let ok = match type_val {
            Value::String(t) => matches_type(t),
            Value::Array(arr) => arr.iter().filter_map(Value::as_str).any(matches_type),
            _ => false,
        };
        if !ok {
            bail!("type mismatch at `{path}` (expected {type_val})");
        }
    }

    if let Some(s) = instance.as_str() {
        let char_len = s.chars().count();
        if let Some(min_len) = obj.get("minLength").and_then(Value::as_u64)
            && (char_len as u64) < min_len
        {
            bail!("string at `{path}` shorter than minLength {min_len}");
        }
        if let Some(max_len) = obj.get("maxLength").and_then(Value::as_u64)
            && (char_len as u64) > max_len
        {
            bail!("string at `{path}` longer than maxLength {max_len}");
        }
    }

    if let Some(num) = instance.as_f64() {
        if let Some(min) = obj.get("minimum").and_then(Value::as_f64)
            && num < min
        {
            bail!("number at `{path}` below minimum {min}");
        }
        if let Some(max) = obj.get("maximum").and_then(Value::as_f64)
            && num > max
        {
            bail!("number at `{path}` above maximum {max}");
        }
    }

    if let Some(arr) = instance.as_array() {
        if let Some(min_items) = obj.get("minItems").and_then(Value::as_u64)
            && (arr.len() as u64) < min_items
        {
            bail!("array at `{path}` shorter than minItems {min_items}");
        }
        if let Some(max_items) = obj.get("maxItems").and_then(Value::as_u64)
            && (arr.len() as u64) > max_items
        {
            bail!("array at `{path}` longer than maxItems {max_items}");
        }
        if let Some(item_schema) = obj.get("items") {
            for (idx, item) in arr.iter().enumerate() {
                validate_node(root, item_schema, item, &format!("{path}[{idx}]"), depth + 1)?;
            }
        }
    }

    if let Some(inst_obj) = instance.as_object() {
        if let Some(req) = obj.get("required").and_then(Value::as_array) {
            for r in req.iter().filter_map(Value::as_str) {
                if !inst_obj.contains_key(r) {
                    bail!("missing required property `{r}` at `{path}`");
                }
            }
        }
        let props = obj.get("properties").and_then(Value::as_object);
        let addl = obj.get("additionalProperties");
        for (k, v) in inst_obj {
            let child_path = format!("{path}.{k}");
            if let Some(prop_schema) = props.and_then(|p| p.get(k)) {
                validate_node(root, prop_schema, v, &child_path, depth + 1)?;
            } else if let Some(addl_schema) = addl {
                match addl_schema {
                    Value::Bool(false) => {
                        bail!("unexpected additional property `{k}` at `{path}`");
                    }
                    Value::Bool(true) => {}
                    other => validate_node(root, other, v, &child_path, depth + 1)?,
                }
            }
        }
    }

    if let Some(all_of) = obj.get("allOf").and_then(Value::as_array) {
        for sub in all_of {
            validate_node(root, sub, instance, path, depth + 1)?;
        }
    }
    if let Some(any_of) = obj.get("anyOf").and_then(Value::as_array)
        && !any_of
            .iter()
            .any(|sub| validate_node(root, sub, instance, path, depth + 1).is_ok())
    {
        bail!("value at `{path}` matched none of `anyOf` branches");
    }
    if let Some(one_of) = obj.get("oneOf").and_then(Value::as_array) {
        let count = one_of
            .iter()
            .filter(|sub| validate_node(root, sub, instance, path, depth + 1).is_ok())
            .count();
        if count != 1 {
            bail!("value at `{path}` matched {count} `oneOf` branches (expected 1)");
        }
    }
    if let Some(not_schema) = obj.get("not")
        && validate_node(root, not_schema, instance, path, depth + 1).is_ok()
    {
        bail!("value at `{path}` matched forbidden `not` schema");
    }

    Ok(())
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Trait implemented by a static Rust mount plugin running under `serve_rpc_stdio`.
pub trait MountPluginHandler: Send + Sync + 'static {
    fn mount_id(&self) -> &str;
    fn capabilities(&self) -> Vec<MountCapability>;
    fn policy_sha256(&self) -> Option<String> {
        None
    }
    fn tools(&self) -> Vec<NativeToolDescriptor> {
        Vec::new()
    }

    fn on_hello<'a>(&'a self, _params: HelloParams) -> BoxFuture<'a, Result<(), RpcError>> {
        Box::pin(async { Ok(()) })
    }

    fn invoke_tool<'a>(
        &'a self,
        _params: ToolInvokeParams,
    ) -> BoxFuture<'a, Result<ToolInvokeResult, RpcError>> {
        Box::pin(async {
            Err(RpcError::new(
                error_codes::METHOD_NOT_FOUND,
                "tools.invoke not implemented by mount plugin",
            ))
        })
    }

    fn authorize_egress<'a>(
        &'a self,
        _params: EgressAuthorizeParams,
    ) -> BoxFuture<'a, Result<EgressDecision, RpcError>> {
        Box::pin(async {
            Err(RpcError::new(
                error_codes::EGRESS_DENIED,
                "egress.authorize not implemented by mount plugin (fail-closed)",
            ))
        })
    }

    fn handle_logical<'a>(
        &'a self,
        _params: LogicalRequest,
    ) -> BoxFuture<'a, Result<LogicalResponse, RpcError>> {
        Box::pin(async {
            Err(RpcError::new(
                error_codes::METHOD_NOT_FOUND,
                "logical.handle not implemented by mount plugin",
            ))
        })
    }

    fn handle_webhook<'a>(
        &'a self,
        _params: WebhookRequest,
    ) -> BoxFuture<'a, Result<WebhookResponse, RpcError>> {
        Box::pin(async {
            Err(RpcError::new(
                error_codes::METHOD_NOT_FOUND,
                "route.handle not implemented by mount plugin",
            ))
        })
    }

    fn deliver_stimulus<'a>(
        &'a self,
        _params: StimulusDeliverParams,
    ) -> BoxFuture<'a, Result<StimulusDeliverResult, RpcError>> {
        Box::pin(async {
            Err(RpcError::new(
                error_codes::METHOD_NOT_FOUND,
                "stimulus.deliver not implemented by mount plugin",
            ))
        })
    }

    fn worker_start<'a>(
        &'a self,
        _params: WorkerControlParams,
    ) -> BoxFuture<'a, Result<WorkerTickResult, RpcError>> {
        Box::pin(async {
            Err(RpcError::new(
                error_codes::METHOD_NOT_FOUND,
                "worker.start not implemented by mount plugin",
            ))
        })
    }

    fn worker_tick<'a>(
        &'a self,
        _params: WorkerControlParams,
    ) -> BoxFuture<'a, Result<WorkerTickResult, RpcError>> {
        Box::pin(async {
            Err(RpcError::new(
                error_codes::METHOD_NOT_FOUND,
                "worker.tick not implemented by mount plugin",
            ))
        })
    }

    fn worker_drain<'a>(
        &'a self,
        _params: WorkerControlParams,
    ) -> BoxFuture<'a, Result<WorkerTickResult, RpcError>> {
        Box::pin(async {
            Ok(WorkerTickResult {
                ok: true,
                processed: 0,
                detail: Some("drained".into()),
            })
        })
    }

    fn worker_stop<'a>(
        &'a self,
        _params: WorkerControlParams,
    ) -> BoxFuture<'a, Result<WorkerTickResult, RpcError>> {
        Box::pin(async {
            Ok(WorkerTickResult {
                ok: true,
                processed: 0,
                detail: Some("stopped".into()),
            })
        })
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Run the `alex.organ.rpc.v1` `serve-rpc` loop over private process stdin/stdout.
pub async fn serve_rpc_stdio<H: MountPluginHandler>(handler: Arc<H>) -> Result<()> {
    let stdin = BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    serve_rpc_streams(handler, stdin, stdout, DEFAULT_MAX_INFLIGHT_REQUESTS).await
}

/// Generic stream-backed `serve-rpc` loop (reused by both `serve_rpc_stdio` and in-memory tests).
pub async fn serve_rpc_streams<H, R, W>(
    handler: Arc<H>,
    mut reader: R,
    writer: W,
    max_inflight: usize,
) -> Result<()>
where
    H: MountPluginHandler,
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let writer = Arc::new(Mutex::new(writer));
    let sem = Arc::new(Semaphore::new(max_inflight.max(1)));
    let active_generation = Arc::new(AtomicU64::new(0));
    let shutting_down = Arc::new(AtomicBool::new(false));
    let inflight_cancels: Arc<Mutex<HashMap<String, oneshot::Sender<()>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut read_buf = Vec::new();

    loop {
        let frame = match read_rpc_frame(&mut reader, &mut read_buf).await {
            Ok(Some(env)) => env,
            Ok(None) => break,
            Err(err_msg) => {
                // Malformed/oversized frame: log only if needed and close fail-closed.
                let _ = err_msg;
                break;
            }
        };

        let method = match frame.method.clone() {
            Some(m) => m,
            None => continue,
        };

        if method == "rpc.cancel" {
            if let Some(params) = frame.params
                && let Ok(cancel) = serde_json::from_value::<CancelParams>(params)
                && let Some(tx) = inflight_cancels.lock().await.remove(&cancel.id)
            {
                let _ = tx.send(());
            }
            continue;
        }

        let Some(req_id) = frame.id.clone() else {
            continue;
        };

        if method == "shutdown" {
            shutting_down.store(true, Ordering::SeqCst);
            let drain_ms = frame
                .params
                .as_ref()
                .and_then(|v| serde_json::from_value::<ShutdownParams>(v.clone()).ok())
                .map(|p| p.drain_ms.min(5_000))
                .unwrap_or(1_000);
            let deadline = tokio::time::Instant::now() + Duration::from_millis(drain_ms);
            while !inflight_cancels.lock().await.is_empty()
                && tokio::time::Instant::now() < deadline
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            // Cancel any remaining overdue tasks after drain deadline.
            let remaining: Vec<oneshot::Sender<()>> =
                inflight_cancels.lock().await.drain().map(|(_, tx)| tx).collect();
            for tx in remaining {
                let _ = tx.send(());
            }
            let generation = active_generation.load(Ordering::SeqCst);
            let resp = RpcEnvelope::response_ok(req_id, generation, json!({ "ok": true }));
            let mut w = writer.lock().await;
            let _ = write_rpc_frame(&mut *w, &resp).await;
            break;
        }

        if shutting_down.load(Ordering::SeqCst) {
            let generation = active_generation.load(Ordering::SeqCst);
            let resp = RpcEnvelope::response_err(
                req_id,
                generation,
                RpcError::new(error_codes::CANCELLED, "plugin is draining/shutting down"),
            );
            let mut w = writer.lock().await;
            let _ = write_rpc_frame(&mut *w, &resp).await;
            continue;
        }

        // Enforce bounded in-flight request queue fail-closed.
        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
            let generation = active_generation.load(Ordering::SeqCst);
            let resp = RpcEnvelope::response_err(
                req_id,
                generation,
                RpcError::new(error_codes::QUEUE_FULL, "plugin in-flight queue full"),
            );
            let mut w = writer.lock().await;
            let _ = write_rpc_frame(&mut *w, &resp).await;
            continue;
        };

        // Enforce generation fencing for all post-hello requests.
        let bound_gen = active_generation.load(Ordering::SeqCst);
        if !matches!(method.as_str(), "hello" | "initialize")
            && bound_gen != 0
            && frame.generation != bound_gen
        {
            drop(permit);
            let resp = RpcEnvelope::response_err(
                req_id,
                bound_gen,
                RpcError::new(
                    error_codes::STALE_GENERATION,
                    format!(
                        "stale generation {} (active generation is {bound_gen})",
                        frame.generation
                    ),
                ),
            );
            let mut w = writer.lock().await;
            let _ = write_rpc_frame(&mut *w, &resp).await;
            continue;
        }

        let (cancel_tx, cancel_rx) = oneshot::channel();
        inflight_cancels.lock().await.insert(req_id.clone(), cancel_tx);

        let handler_c = Arc::clone(&handler);
        let writer_c = Arc::clone(&writer);
        let gen_c = Arc::clone(&active_generation);
        let cancels_c = Arc::clone(&inflight_cancels);
        let params = frame.params.unwrap_or_else(|| json!({}));
        let deadline_ms = frame.deadline_ms;
        let frame_gen = frame.generation;

        tokio::spawn(async move {
            let _permit = permit;
            let inflight_now = cancels_c.lock().await.len();
            let fut = dispatch_plugin_method(
                handler_c,
                gen_c.clone(),
                &method,
                params,
                frame_gen,
                inflight_now,
            );

            let outcome = if let Some(dl) = deadline_ms {
                let now = now_unix_ms();
                if now >= dl {
                    Err(RpcError::new(
                        error_codes::DEADLINE_EXCEEDED,
                        "request deadline already expired",
                    ))
                } else {
                    let wait = Duration::from_millis(dl - now);
                    tokio::select! {
                        res = tokio::time::timeout(wait, fut) => match res {
                            Ok(r) => r,
                            Err(_) => Err(RpcError::new(error_codes::DEADLINE_EXCEEDED, "request deadline exceeded")),
                        },
                        _ = cancel_rx => Err(RpcError::new(error_codes::CANCELLED, "request cancelled by rpc.cancel")),
                    }
                }
            } else {
                tokio::select! {
                    r = fut => r,
                    _ = cancel_rx => Err(RpcError::new(error_codes::CANCELLED, "request cancelled by rpc.cancel")),
                }
            };

            cancels_c.lock().await.remove(&req_id);
            let resp_gen = gen_c.load(Ordering::SeqCst).max(frame_gen);
            let env = match outcome {
                Ok(v) => RpcEnvelope::response_ok(req_id, resp_gen, v),
                Err(e) => RpcEnvelope::response_err(req_id, resp_gen, e),
            };
            let mut w = writer_c.lock().await;
            let _ = write_rpc_frame(&mut *w, &env).await;
        });
    }

    Ok(())
}

async fn dispatch_plugin_method<H: MountPluginHandler>(
    handler: Arc<H>,
    active_gen: Arc<AtomicU64>,
    method: &str,
    params: Value,
    frame_gen: u64,
    inflight: usize,
) -> Result<Value, RpcError> {
    match method {
        "hello" | "initialize" => {
            let p: HelloParams = serde_json::from_value(params)
                .map_err(|e| RpcError::new(error_codes::INVALID_PARAMS, e.to_string()))?;
            if p.abi != MOUNT_ABI_VERSION {
                return Err(RpcError::new(
                    error_codes::INVALID_PARAMS,
                    format!("unsupported ABI `{}`", p.abi),
                ));
            }
            let target_gen = p.generation.max(frame_gen);
            handler.on_hello(p).await?;
            active_gen.store(target_gen, Ordering::SeqCst);
            let tools = handler.tools();
            let catalog_sha256 = compute_catalog_sha256(&tools);
            let res = HelloResult {
                abi: MOUNT_ABI_VERSION.into(),
                mount_id: handler.mount_id().to_string(),
                generation: target_gen,
                capabilities: handler.capabilities(),
                catalog_sha256,
                policy_sha256: handler.policy_sha256(),
            };
            Ok(serde_json::to_value(res).expect("HelloResult serializes"))
        }
        "health" => {
            let res = HealthResult {
                ok: true,
                generation: active_gen.load(Ordering::SeqCst),
                inflight,
                detail: None,
            };
            Ok(serde_json::to_value(res).expect("HealthResult serializes"))
        }
        "tools.list" => {
            let tools = handler.tools();
            let catalog_sha256 = compute_catalog_sha256(&tools);
            let res = ToolsListResult {
                catalog_sha256,
                tools,
            };
            Ok(serde_json::to_value(res).expect("ToolsListResult serializes"))
        }
        "tools.invoke" => {
            let p: ToolInvokeParams = serde_json::from_value(params)
                .map_err(|e| RpcError::new(error_codes::INVALID_PARAMS, e.to_string()))?;
            let res = handler.invoke_tool(p).await?;
            Ok(serde_json::to_value(res).expect("ToolInvokeResult serializes"))
        }
        "egress.authorize" | "egress.check" => {
            let p: EgressAuthorizeParams = serde_json::from_value(params)
                .map_err(|e| RpcError::new(error_codes::INVALID_PARAMS, e.to_string()))?;
            let res = handler.authorize_egress(p).await?;
            Ok(serde_json::to_value(res).expect("EgressDecision serializes"))
        }
        "logical.handle" => {
            let p: LogicalRequest = serde_json::from_value(params)
                .map_err(|e| RpcError::new(error_codes::INVALID_PARAMS, e.to_string()))?;
            let res = handler.handle_logical(p).await?;
            Ok(serde_json::to_value(res).expect("LogicalResponse serializes"))
        }
        "route.handle" | "webhook.receive" => {
            let p: WebhookRequest = serde_json::from_value(params)
                .map_err(|e| RpcError::new(error_codes::INVALID_PARAMS, e.to_string()))?;
            let res = handler.handle_webhook(p).await?;
            Ok(serde_json::to_value(res).expect("WebhookResponse serializes"))
        }
        "stimulus.deliver" | "ingress.deliver" => {
            let p: StimulusDeliverParams = serde_json::from_value(params)
                .map_err(|e| RpcError::new(error_codes::INVALID_PARAMS, e.to_string()))?;
            let res = handler.deliver_stimulus(p).await?;
            Ok(serde_json::to_value(res).expect("StimulusDeliverResult serializes"))
        }
        "worker.start" => {
            let p: WorkerControlParams = serde_json::from_value(params)
                .map_err(|e| RpcError::new(error_codes::INVALID_PARAMS, e.to_string()))?;
            let res = handler.worker_start(p).await?;
            Ok(serde_json::to_value(res).expect("WorkerTickResult serializes"))
        }
        "worker.tick" => {
            let p: WorkerControlParams = serde_json::from_value(params)
                .map_err(|e| RpcError::new(error_codes::INVALID_PARAMS, e.to_string()))?;
            let res = handler.worker_tick(p).await?;
            Ok(serde_json::to_value(res).expect("WorkerTickResult serializes"))
        }
        "worker.drain" => {
            let p: WorkerControlParams = serde_json::from_value(params)
                .map_err(|e| RpcError::new(error_codes::INVALID_PARAMS, e.to_string()))?;
            let res = handler.worker_drain(p).await?;
            Ok(serde_json::to_value(res).expect("WorkerTickResult serializes"))
        }
        "worker.stop" => {
            let p: WorkerControlParams = serde_json::from_value(params)
                .map_err(|e| RpcError::new(error_codes::INVALID_PARAMS, e.to_string()))?;
            let res = handler.worker_stop(p).await?;
            Ok(serde_json::to_value(res).expect("WorkerTickResult serializes"))
        }
        other => Err(RpcError::new(
            error_codes::METHOD_NOT_FOUND,
            format!("unknown alex.organ.rpc.v1 method `{other}`"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::RpcId;
    use crate::manifest::{
        MOUNT_ABI_VERSION, MountGrants, MountSpec, MountsFile, NativeToolAttestFlags,
        NativeToolAttestPayload, compute_grants_sha256, compute_tool_schema_sha256,
        sha256_prefixed,
    };

    #[test]
    fn rejects_remote_json_schema_ref_fail_closed() {
        let remote = json!({
            "type": "object",
            "properties": {
                "x": { "$ref": "https://attacker.example/schema.json" }
            }
        });
        assert!(validate_json_schema_definition(&remote).is_err());

        let local = json!({
            "$defs": { "id": { "type": "string", "minLength": 2 } },
            "type": "object",
            "required": ["id"],
            "additionalProperties": false,
            "properties": {
                "id": { "$ref": "#/$defs/id" }
            }
        });
        assert!(validate_json_against_schema(&local, &json!({ "id": "ok" })).is_ok());
        assert!(validate_json_against_schema(&local, &json!({ "id": "x" })).is_err());
        assert!(validate_json_against_schema(&local, &json!({ "id": "ok", "extra": 1 })).is_err());
    }

    #[test]
    fn native_tool_attest_v1_canonical_jcs_and_domain_separation() {
        let grants = MountGrants {
            egress_hosts: vec!["api.example.com".into()],
            allow_http_write: true,
            secrets: vec!["API_TOKEN".into()],
            logical_destinations: vec![],
            require_egress_guard: true,
            allow_pii_unscrub: false,
        };
        let input = json!({ "type": "object", "required": ["x"], "properties": { "x": { "type": "string" } } });
        let output = json!({ "type": "object", "properties": { "ok": { "type": "boolean" } } });
        let schema_sha = compute_tool_schema_sha256(&input, &output).unwrap();
        let payload = NativeToolAttestPayload {
            tenant: "abcd2345".into(),
            service: "sample-svc".into(),
            organ_id: "sample-organ".into(),
            plugin_id: "sample-plugin".into(),
            tool: "sample_write".into(),
            handler: "handle_sample_write".into(),
            artifact_sha256: sha256_prefixed(b"binary-bytes"),
            policy_sha256: sha256_prefixed(b"policy-bytes"),
            schema_sha256: schema_sha,
            prompt_abi: 1,
            flags: NativeToolAttestFlags {
                allow_pii_unscrub: false,
                egress_hosts: vec!["b.example.com".into(), "a.example.com".into()],
                http_write: true,
                mutating: true,
                secrets: vec!["Z_KEY".into(), "A_KEY".into()],
            },
            grants_sha256: compute_grants_sha256(&grants),
        };
        let canon = payload.canonical_json();
        assert!(canon.contains(r#""egress_hosts":["a.example.com","b.example.com"]"#));
        assert!(canon.contains(r#""secrets":["A_KEY","Z_KEY"]"#));
        assert!(payload.signing_bytes().starts_with(b"alex.native_tool_attest.v1\0"));
        assert!(payload.args_digest().starts_with("sha256:"));
    }

    #[test]
    fn rpc_id_and_mounts_file_validation() {
        assert_eq!(RpcId::parse("h:42").unwrap(), RpcId::host(42));
        assert_eq!(RpcId::parse("p:7").unwrap(), RpcId::plugin(7));
        assert!(RpcId::parse("x:1").is_err());

        let tool = NativeToolDescriptor {
            name: "ping_native".into(),
            handler: "ping_handler".into(),
            description: "Echo ping".into(),
            input_schema: json!({ "type": "object", "properties": { "msg": { "type": "string" } }, "additionalProperties": false }),
            output_schema: json!({ "type": "object", "properties": { "reply": { "type": "string" } }, "required": ["reply"] }),
            mutating: false,
            requires_attestation: false,
            timeout_ms: 5_000,
            egress_hosts: vec![],
            secrets: vec![],
            allow_pii_unscrub: false,
            prompt_abi: 1,
        };
        let catalog = compute_catalog_sha256(std::slice::from_ref(&tool));
        let mf = MountsFile {
            schema: MOUNT_ABI_VERSION.into(),
            organ_id: "sample-organ".into(),
            publisher: "sample-pub".into(),
            release_sequence: 1,
            mounts: vec![MountSpec {
                id: "sample-plugin".into(),
                binary_path: "bin/sample-plugin".into(),
                artifact_sha256: sha256_prefixed(b"bin"),
                manifest_sha256: sha256_prefixed(b"manifest"),
                policy_path: None,
                policy_sha256: sha256_prefixed(b"policy"),
                catalog_sha256: catalog,
                capabilities: vec![MountCapability::Tools],
                grants: MountGrants::default(),
                routes: vec![],
                subjects: vec![],
                workers: vec![],
                tools: vec![tool],
                attestation_refs: BTreeMap::new(),
            }],
        };
        assert!(mf.validate().is_ok());
    }

    struct EchoPlugin;
    impl MountPluginHandler for EchoPlugin {
        fn mount_id(&self) -> &str {
            "echo-plugin"
        }
        fn capabilities(&self) -> Vec<MountCapability> {
            vec![MountCapability::Tools]
        }
        fn tools(&self) -> Vec<NativeToolDescriptor> {
            vec![NativeToolDescriptor {
                name: "echo_tool".into(),
                handler: "echo".into(),
                description: "Echo input".into(),
                input_schema: json!({ "type": "object", "properties": { "text": { "type": "string" } }, "required": ["text"] }),
                output_schema: json!({ "type": "object", "properties": { "echoed": { "type": "string" } }, "required": ["echoed"] }),
                mutating: false,
                requires_attestation: false,
                timeout_ms: 5_000,
                egress_hosts: vec![],
                secrets: vec![],
                allow_pii_unscrub: false,
                prompt_abi: 1,
            }]
        }
        fn invoke_tool<'a>(
            &'a self,
            params: ToolInvokeParams,
        ) -> BoxFuture<'a, Result<ToolInvokeResult, RpcError>> {
            Box::pin(async move {
                let text = params
                    .args
                    .get("text")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                Ok(ToolInvokeResult {
                    ok: true,
                    output: json!({ "echoed": text }),
                    error_code: None,
                    error_message: None,
                    blobs: vec![],
                })
            })
        }
    }

    #[tokio::test]
    async fn serve_rpc_streams_handles_hello_tools_and_stale_generation_fence() {
        let (host_w, plugin_r) = tokio::io::duplex(64 * 1024);
        let (plugin_w, host_r) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            serve_rpc_streams(Arc::new(EchoPlugin), BufReader::new(plugin_r), plugin_w, 8).await
        });

        let mut host_w = host_w;
        let mut host_r = BufReader::new(host_r);
        let mut buf = Vec::new();

        // 1. hello generation 5
        write_rpc_frame(
            &mut host_w,
            &RpcEnvelope::request(
                RpcId::host(1),
                5,
                None,
                "hello",
                serde_json::to_value(HelloParams {
                    abi: MOUNT_ABI_VERSION.into(),
                    mount_id: "echo-plugin".into(),
                    generation: 5,
                    shadow_mode: false,
                })
                .unwrap(),
            ),
        )
        .await
        .unwrap();
        let resp = read_rpc_frame(&mut host_r, &mut buf).await.unwrap().unwrap();
        assert!(resp.error.is_none());
        assert_eq!(resp.generation, 5);

        // 2. stale generation 4 must be rejected with STALE_GENERATION
        write_rpc_frame(
            &mut host_w,
            &RpcEnvelope::request(RpcId::host(2), 4, None, "tools.list", json!({})),
        )
        .await
        .unwrap();
        let stale = read_rpc_frame(&mut host_r, &mut buf).await.unwrap().unwrap();
        assert_eq!(stale.error.unwrap().code, error_codes::STALE_GENERATION);

        // 3. valid generation 5 tools.invoke succeeds
        write_rpc_frame(
            &mut host_w,
            &RpcEnvelope::request(
                RpcId::host(3),
                5,
                None,
                "tools.invoke",
                serde_json::to_value(ToolInvokeParams {
                    tool: "echo_tool".into(),
                    handler: "echo".into(),
                    generation: 5,
                    turn_id: Some("turn-1".into()),
                    identity: HostIdentity::default(),
                    args: json!({ "text": "hello-abi" }),
                    idempotency_key: None,
                    deadline_ms: None,
                })
                .unwrap(),
            ),
        )
        .await
        .unwrap();
        let inv = read_rpc_frame(&mut host_r, &mut buf).await.unwrap().unwrap();
        assert_eq!(inv.result.unwrap()["output"]["echoed"], "hello-abi");

        // 4. shutdown cleanly
        write_rpc_frame(
            &mut host_w,
            &RpcEnvelope::request(RpcId::host(4), 5, None, "shutdown", json!({ "drain_ms": 500 })),
        )
        .await
        .unwrap();
        let done = read_rpc_frame(&mut host_r, &mut buf).await.unwrap().unwrap();
        assert_eq!(done.result.unwrap()["ok"], true);
        server.await.unwrap().unwrap();
    }
}
