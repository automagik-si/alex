//! Generic Plugin HTTP Ingress (`/_alex/p/<plugin_id>/*`) backed by the merged QuickJS
//! runtime (`alex.js.abi.v1`) and atomic [`PluginHost`] generations.
//!
//! Security & Isolation Guarantees:
//! 1. **Fail-closed route & auth checks BEFORE invoking JS:** validates plugin ID, path hygiene,
//!    manifest route declaration, HTTP method, and visibility policy (`owner` | `link` | `public`).
//!    Unauthorized callers are rejected with `401`/`403` without ever instantiating QuickJS.
//! 2. **Strict request header allowlist / credential redaction:** `Cookie`, `Authorization`,
//!    `Proxy-Authorization`, `X-Api-Key`, `X-Alex-Token`, etc. NEVER enter QuickJS.
//! 3. **Safe response header allowlist + host-owned CSP:** plugins can NEVER set `Set-Cookie`,
//!    `Location`, `Access-Control-*`, or override `Content-Security-Policy`. The host always
//!    injects baseline `Content-Security-Policy`, `X-Content-Type-Options: nosniff`,
//!    `Referrer-Policy: no-referrer`, `X-Alex-Plugin`, and `X-Alex-Generation`.
//! 4. **Scoped `ctx.kv` & host-owned grants:** every JS handler runs under the plugin's
//!    authoritative `plugin_id` namespace and effective host grants from `$ALEX_DIR/runtime/grants.json`
//!    with `editable_repo_plugin = true` (ambient env-secret fallback disabled).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use alex_tools_js::contract::{HostSessionContext, ToolMeta};
use alex_tools_js::host_abi::{
    JsExecutionBudget, JsExecutionConfig, JsHostBridge, execute_merged_js,
};
use alex_tools_js::runtime::ToolExecutionOutcome;
use alex_tools_js::transport::HttpTransport;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::plugin_host::{
    LoadedPlugin, PluginHost, PluginHttpEndpointSpec, PluginHttpMount, PluginHttpVisibility,
    is_valid_plugin_id,
};

pub const PLUGIN_INGRESS_PREFIX: &str = "/_alex/p/";
pub const MAX_INGRESS_REQUEST_BODY_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_INGRESS_RESPONSE_BODY_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_INGRESS_CSP: &str = "default-src 'none'; frame-ancestors 'none'; sandbox";
pub const DEFAULT_INGRESS_WALL_TTL_SECS: u64 = 30;
pub const DEFAULT_INGRESS_CPU_TICKS: u64 = 2_000;

/// Safe request headers allowed to cross into a plugin's QuickJS HTTP handler.
const ALLOWED_REQUEST_HEADERS: &[&str] = &[
    "accept",
    "accept-language",
    "content-length",
    "content-type",
    "if-modified-since",
    "if-none-match",
    "user-agent",
    "x-idempotency-key",
    "x-request-id",
];

/// Safe response headers a plugin's QuickJS HTTP handler is permitted to set.
const ALLOWED_RESPONSE_HEADERS: &[&str] = &[
    "cache-control",
    "content-disposition",
    "content-type",
    "etag",
    "last-modified",
    "vary",
    "x-request-id",
];

/// Authenticated caller identity established by the HTTP transport layer BEFORE ingress.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IngressCaller {
    Owner {
        principal: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
    },
    Link {
        token_id: String,
        /// Plugin ID to which this capability link token is strictly scoped.
        plugin_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        principal: Option<String>,
    },
    Anonymous,
}

impl IngressCaller {
    fn to_js_principal(&self) -> Value {
        match self {
            Self::Owner {
                principal,
                session_id,
            } => json!({
                "kind": "owner",
                "id": principal,
                "sessionId": session_id,
            }),
            Self::Link {
                token_id,
                plugin_id,
                principal,
            } => json!({
                "kind": "link",
                "id": principal.as_deref().unwrap_or(token_id.as_str()),
                "tokenId": token_id,
                "pluginId": plugin_id,
            }),
            Self::Anonymous => json!({
                "kind": "anonymous",
                "id": null,
            }),
        }
    }

    fn to_host_session_context(&self) -> HostSessionContext {
        match self {
            Self::Owner {
                principal,
                session_id,
            } => HostSessionContext {
                session_id: session_id.clone(),
                principal: Some(principal.clone()),
                channel: Some("plugin_ingress".into()),
                session_phone: None,
            },
            Self::Link {
                token_id,
                principal,
                ..
            } => HostSessionContext {
                session_id: Some(format!("link:{token_id}")),
                principal: principal.clone().or_else(|| Some(format!("link:{token_id}"))),
                channel: Some("plugin_ingress_link".into()),
                session_phone: None,
            },
            Self::Anonymous => HostSessionContext {
                session_id: None,
                principal: None,
                channel: Some("plugin_ingress_public".into()),
                session_phone: None,
            },
        }
    }
}

/// Incoming HTTP request targeting `/_alex/p/<plugin_id>/*`.
#[derive(Debug, Clone)]
pub struct PluginHttpRequest {
    pub method: String,
    /// Full request path + optional `?query` (e.g. `/_alex/p/boletim/summary?limit=10`).
    pub raw_path: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
    pub caller: IngressCaller,
}

/// HTTP response emitted back to the caller after host security header enforcement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginHttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl PluginHttpResponse {
    pub fn body_json(&self) -> Option<Value> {
        serde_json::from_slice(&self.body).ok()
    }

    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// Parsed components of `/_alex/p/<plugin_id>/<subpath>?<query>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedIngressPath {
    pub plugin_id: String,
    pub subpath: String,
    pub query: BTreeMap<String, String>,
}

/// Parse and validate `/_alex/p/<plugin_id>/<subpath>?<query>` fail-closed.
pub fn parse_plugin_ingress_path(raw_target: &str) -> Result<ParsedIngressPath, (u16, String)> {
    let trimmed = raw_target.trim();
    let (path_part, query_part) = match trimmed.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (trimmed, None),
    };
    let Some(rest) = path_part.strip_prefix(PLUGIN_INGRESS_PREFIX) else {
        return Err((
            404,
            format!("path must start with `{PLUGIN_INGRESS_PREFIX}`"),
        ));
    };
    if rest.is_empty() || rest.contains('\0') || rest.contains('\\') {
        return Err((400, "malformed plugin ingress path".into()));
    }
    let (plugin_id, raw_subpath) = match rest.split_once('/') {
        Some((pid, sub)) => (pid, sub),
        None => (rest, ""),
    };
    if !is_valid_plugin_id(plugin_id) {
        return Err((400, format!("invalid plugin id `{plugin_id}`")));
    }

    let decoded_subpath = percent_decode_lossy(raw_subpath);
    if decoded_subpath.contains('\0') || decoded_subpath.contains('\\') {
        return Err((400, "invalid characters in plugin subpath".into()));
    }
    let mut clean_segments = Vec::new();
    for seg in decoded_subpath.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return Err((400, "path traversal forbidden in plugin subpath".into()));
        }
        clean_segments.push(seg);
    }
    let subpath = if clean_segments.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", clean_segments.join("/"))
    };

    let mut query = BTreeMap::new();
    if let Some(q) = query_part {
        for pair in q.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = match pair.split_once('=') {
                Some((k, v)) => (k, v),
                None => (pair, ""),
            };
            let dk = percent_decode_lossy(&k.replace('+', " "));
            let dv = percent_decode_lossy(&v.replace('+', " "));
            if !dk.is_empty() {
                query.insert(dk, dv);
            }
        }
    }

    Ok(ParsedIngressPath {
        plugin_id: plugin_id.to_string(),
        subpath,
        query,
    })
}

fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push(((hi << 4) | lo) as u8);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Match a normalized request subpath (e.g. `/summary`, `/items/42`) against a manifest route
/// pattern (`"/summary"`, `"/items/*"`, `"/*"`, or `"*"`).
pub fn route_pattern_matches(pattern: &str, subpath: &str) -> bool {
    let p = pattern.trim();
    if p == "*" || p == "/*" {
        return true;
    }
    if let Some(prefix) = p.strip_suffix("/*") {
        let norm_prefix = if prefix.starts_with('/') {
            prefix.to_string()
        } else {
            format!("/{prefix}")
        };
        return subpath == norm_prefix
            || subpath
                .strip_prefix(&norm_prefix)
                .is_some_and(|rest| rest.starts_with('/'));
    }
    let norm = if p.starts_with('/') {
        p.to_string()
    } else {
        format!("/{p}")
    };
    subpath == norm
}

struct MatchedRoute {
    visibility: PluginHttpVisibility,
}

fn match_manifest_route(
    mount: &PluginHttpMount,
    method: &str,
    subpath: &str,
) -> Result<MatchedRoute, (u16, String)> {
    // 1. Check explicit `[[http.endpoints]]` first (supports per-route methods & visibility overrides).
    let mut matched_path_endpoints: Vec<&PluginHttpEndpointSpec> = mount
        .endpoints
        .iter()
        .filter(|ep| route_pattern_matches(&ep.path, subpath))
        .collect();
    if !matched_path_endpoints.is_empty() {
        if let Some(ep) = matched_path_endpoints.iter().find(|ep| {
            ep.methods.is_empty()
                || ep
                    .methods
                    .iter()
                    .any(|m| m.trim().eq_ignore_ascii_case(method))
        }) {
            return Ok(MatchedRoute {
                visibility: ep.visibility.unwrap_or(mount.visibility),
            });
        }
        matched_path_endpoints.clear();
        return Err((
            405,
            format!("method `{method}` not allowed on plugin route `{subpath}`"),
        ));
    }

    // 2. Fallback to `[http].routes` list (fail closed if undeclared!).
    if mount
        .routes
        .iter()
        .any(|pat| route_pattern_matches(pat, subpath))
    {
        return Ok(MatchedRoute {
            visibility: mount.visibility,
        });
    }

    Err((
        404,
        format!("route `{subpath}` is not declared in plugin manifest"),
    ))
}

fn check_visibility_policy(
    visibility: PluginHttpVisibility,
    target_plugin_id: &str,
    caller: &IngressCaller,
) -> Result<(), (u16, String)> {
    match visibility {
        PluginHttpVisibility::Owner => match caller {
            IngressCaller::Owner { .. } => Ok(()),
            IngressCaller::Link { .. } => Err((
                403,
                format!("plugin `{target_plugin_id}` route requires owner authentication"),
            )),
            IngressCaller::Anonymous => Err((
                401,
                format!("plugin `{target_plugin_id}` route requires authentication"),
            )),
        },
        PluginHttpVisibility::Link => match caller {
            IngressCaller::Owner { .. } => Ok(()),
            IngressCaller::Link { plugin_id, .. } if plugin_id == target_plugin_id => Ok(()),
            IngressCaller::Link { .. } => Err((
                403,
                format!("link token is not scoped to plugin `{target_plugin_id}`"),
            )),
            IngressCaller::Anonymous => Err((
                401,
                format!("plugin `{target_plugin_id}` route requires owner or link authentication"),
            )),
        },
        PluginHttpVisibility::Public => Ok(()),
    }
}

fn filter_request_headers(raw: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in raw {
        let lower = k.trim().to_ascii_lowercase();
        if ALLOWED_REQUEST_HEADERS.contains(&lower.as_str())
            && !v.contains('\r')
            && !v.contains('\n')
        {
            out.insert(lower, v.clone());
        }
    }
    out
}

fn apply_host_security_headers(
    headers: &mut BTreeMap<String, String>,
    plugin_id: Option<&str>,
    generation_id: u64,
) {
    headers.insert(
        "content-security-policy".into(),
        DEFAULT_INGRESS_CSP.to_string(),
    );
    headers.insert("x-content-type-options".into(), "nosniff".into());
    headers.insert("referrer-policy".into(), "no-referrer".into());
    if let Some(pid) = plugin_id {
        headers.insert("x-alex-plugin".into(), pid.to_string());
    }
    headers.insert("x-alex-generation".into(), generation_id.to_string());
}

fn json_error_response(
    status: u16,
    code: &str,
    message: impl Into<String>,
    plugin_id: Option<&str>,
    generation_id: u64,
) -> PluginHttpResponse {
    let mut headers = BTreeMap::new();
    headers.insert(
        "content-type".into(),
        "application/json; charset=utf-8".into(),
    );
    apply_host_security_headers(&mut headers, plugin_id, generation_id);
    let body = serde_json::to_vec(&json!({
        "error": {
            "code": code,
            "message": message.into(),
        }
    }))
    .unwrap_or_default();
    PluginHttpResponse {
        status,
        headers,
        body,
    }
}

/// Generic HTTP ingress router dispatching `/_alex/p/<plugin_id>/*` to active QuickJS plugins.
pub struct PluginIngress {
    host: Arc<PluginHost>,
    bridge: Arc<dyn JsHostBridge>,
    http_transport: Option<Arc<dyn HttpTransport>>,
    arca_available: bool,
    budget: JsExecutionBudget,
}

impl PluginIngress {
    pub fn new(host: Arc<PluginHost>, bridge: Arc<dyn JsHostBridge>) -> Self {
        Self {
            host,
            bridge,
            http_transport: None,
            arca_available: false,
            budget: JsExecutionBudget {
                max_cpu_ticks: DEFAULT_INGRESS_CPU_TICKS,
                wall_ttl: Duration::from_secs(DEFAULT_INGRESS_WALL_TTL_SECS),
                ..JsExecutionBudget::default()
            },
        }
    }

    pub fn with_http_transport(mut self, transport: Arc<dyn HttpTransport>) -> Self {
        self.http_transport = Some(transport);
        self
    }

    pub fn with_arca_available(mut self, available: bool) -> Self {
        self.arca_available = available;
        self
    }

    pub fn with_budget(mut self, budget: JsExecutionBudget) -> Self {
        self.budget = budget;
        self
    }

    /// Dispatch a single `/_alex/p/<plugin_id>/*` HTTP request against the active atomic
    /// [`PluginGeneration`] snapshot.
    pub async fn handle(&self, req: PluginHttpRequest) -> PluginHttpResponse {
        let generation = self.host.active_generation();
        let gen_id = generation.generation_id;

        // 1. Parse & validate `/_alex/p/<plugin_id>/<subpath>`
        let parsed = match parse_plugin_ingress_path(&req.raw_path) {
            Ok(p) => p,
            Err((status, msg)) => {
                return json_error_response(status, "INVALID_PLUGIN_PATH", msg, None, gen_id);
            }
        };

        let method = req.method.trim().to_ascii_uppercase();
        if !matches!(
            method.as_str(),
            "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
        ) {
            return json_error_response(
                405,
                "METHOD_NOT_ALLOWED",
                format!("unsupported HTTP method `{method}`"),
                Some(&parsed.plugin_id),
                gen_id,
            );
        }

        // 2. Enforce body size cap BEFORE touching QuickJS
        if req.body.len() > MAX_INGRESS_REQUEST_BODY_BYTES {
            return json_error_response(
                413,
                "PAYLOAD_TOO_LARGE",
                format!(
                    "request body exceeded {} bytes limit",
                    MAX_INGRESS_REQUEST_BODY_BYTES
                ),
                Some(&parsed.plugin_id),
                gen_id,
            );
        }

        // 3. Look up plugin & `[http]` mount in atomic generation snapshot
        let Some(loaded) = generation.get_plugin(&parsed.plugin_id) else {
            return json_error_response(
                404,
                "PLUGIN_NOT_FOUND",
                format!("plugin `{}` is not active", parsed.plugin_id),
                Some(&parsed.plugin_id),
                gen_id,
            );
        };
        let Some(mount) = &loaded.http_mount else {
            return json_error_response(
                404,
                "PLUGIN_HTTP_NOT_CONFIGURED",
                format!("plugin `{}` does not declare an [http] mount", parsed.plugin_id),
                Some(&parsed.plugin_id),
                gen_id,
            );
        };

        // 4. Match declared manifest route + HTTP method BEFORE invoking JS
        let matched = match match_manifest_route(mount, &method, &parsed.subpath) {
            Ok(m) => m,
            Err((status, msg)) => {
                let code = if status == 405 {
                    "METHOD_NOT_ALLOWED"
                } else {
                    "ROUTE_NOT_DECLARED"
                };
                return json_error_response(status, code, msg, Some(&parsed.plugin_id), gen_id);
            }
        };

        // 5. Enforce visibility/auth policy BEFORE invoking JS
        if let Err((status, msg)) =
            check_visibility_policy(matched.visibility, &parsed.plugin_id, &req.caller)
        {
            let code = if status == 401 {
                "UNAUTHORIZED"
            } else {
                "FORBIDDEN"
            };
            return json_error_response(status, code, msg, Some(&parsed.plugin_id), gen_id);
        }

        // 6. Sanitize headers & map request into frozen JS `req` object
        let safe_headers = filter_request_headers(&req.headers);
        let body_text = String::from_utf8_lossy(&req.body).into_owned();
        let is_json_ct = safe_headers
            .get("content-type")
            .is_some_and(|ct| ct.to_ascii_lowercase().contains("application/json"));
        let parsed_body = if req.body.is_empty() {
            Value::Null
        } else if is_json_ct {
            match serde_json::from_slice::<Value>(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return json_error_response(
                        400,
                        "INVALID_JSON_BODY",
                        format!("malformed JSON request body: {e}"),
                        Some(&parsed.plugin_id),
                        gen_id,
                    );
                }
            }
        } else {
            Value::String(body_text.clone())
        };

        let js_req = json!({
            "method": method,
            "path": parsed.subpath,
            "rawPath": req.raw_path,
            "query": parsed.query,
            "headers": safe_headers,
            "body": parsed_body,
            "bodyText": body_text,
            "principal": req.caller.to_js_principal(),
        });

        // 7. Build host-enforced JsExecutionConfig for this plugin
        let exec_cfg = build_execution_config(
            loaded,
            req.caller.to_host_session_context(),
            self.arca_available,
            self.budget.clone(),
        );

        let report = match execute_merged_js(
            &mount.handler_source,
            js_req,
            &exec_cfg,
            Arc::clone(&self.bridge),
            self.http_transport.clone(),
        )
        .await
        {
            Ok(r) => r,
            Err(e) => {
                return json_error_response(
                    500,
                    "PLUGIN_RUNTIME_ERROR",
                    format!("{e:#}"),
                    Some(&parsed.plugin_id),
                    gen_id,
                );
            }
        };

        // 8. Map QuickJS outcome back to HTTP response with safe header allowlist + host CSP
        match report.outcome {
            ToolExecutionOutcome::Ok { output } => {
                map_js_output_to_response(output, &parsed.plugin_id, gen_id)
            }
            ToolExecutionOutcome::Failed { code, message } => {
                let status = match code.as_str() {
                    "CAPABILITY_DENIED" | "ARCA_UNAVAILABLE" => 403,
                    "BAD_REQUEST" | "VALIDATION_ERROR" => 400,
                    "NOT_FOUND" => 404,
                    "CONFLICT" => 409,
                    "WORKFLOW_TTL_EXCEEDED" => 504,
                    "JS_CPU_BUDGET_EXCEEDED" => 503,
                    _ => 500,
                };
                json_error_response(status, &code, message, Some(&parsed.plugin_id), gen_id)
            }
        }
    }
}

fn build_execution_config(
    loaded: &LoadedPlugin,
    session: HostSessionContext,
    arca_available: bool,
    budget: JsExecutionBudget,
) -> JsExecutionConfig {
    let http_meta = if !loaded.manifest.permissions.egress_hosts.is_empty() {
        Some(ToolMeta {
            name: format!("plugin_{}", loaded.id.replace('-', "_")),
            description: format!("HTTP ingress handler for plugin {}", loaded.id),
            parameters: json!({ "type": "object", "properties": {} }),
            egress_hosts: loaded.manifest.permissions.egress_hosts.clone(),
            secrets: loaded.manifest.permissions.secrets.clone(),
            http_write: loaded.manifest.permissions.http_write,
            allow_pii_unscrub: false,
        })
    } else {
        None
    };

    JsExecutionConfig {
        plugin_id: loaded.id.clone(),
        parent_task_id: None,
        revision: Some(loaded.bundle_digest.clone()),
        session,
        granted_capabilities: loaded.effective_grants.clone(),
        arca_available,
        editable_repo_plugin: true,
        budget,
        http_meta,
    }
}

fn map_js_output_to_response(
    output: Value,
    plugin_id: &str,
    generation_id: u64,
) -> PluginHttpResponse {
    let mut status: u16 = 200;
    let mut out_headers: BTreeMap<String, String> = BTreeMap::new();
    let body_val: Value;

    if let Some(obj) = output.as_object()
        && (obj.contains_key("status") || obj.contains_key("body") || obj.contains_key("headers"))
    {
        if let Some(s) = obj.get("status") {
            let Some(code_u64) = s.as_u64() else {
                return json_error_response(
                    502,
                    "INVALID_PLUGIN_RESPONSE",
                    "plugin response `status` must be an integer 100..=599",
                    Some(plugin_id),
                    generation_id,
                );
            };
            if !(100..=599).contains(&code_u64) {
                return json_error_response(
                    502,
                    "INVALID_PLUGIN_RESPONSE",
                    format!("plugin response status `{code_u64}` out of range 100..=599"),
                    Some(plugin_id),
                    generation_id,
                );
            }
            status = code_u64 as u16;
        }

        if let Some(hdrs) = obj.get("headers").and_then(Value::as_object) {
            for (k, v) in hdrs {
                let lower = k.trim().to_ascii_lowercase();
                if !ALLOWED_RESPONSE_HEADERS.contains(&lower.as_str()) {
                    continue;
                }
                if let Some(val_str) = v.as_str()
                    && !val_str.contains('\r')
                    && !val_str.contains('\n')
                {
                    out_headers.insert(lower, val_str.to_string());
                }
            }
        }

        body_val = obj.get("body").cloned().unwrap_or(Value::Null);
    } else {
        body_val = output;
    }

    let body_bytes = match body_val {
        Value::Null => Vec::new(),
        Value::String(s) => {
            out_headers
                .entry("content-type".into())
                .or_insert_with(|| "text/plain; charset=utf-8".into());
            s.into_bytes()
        }
        other => {
            out_headers
                .entry("content-type".into())
                .or_insert_with(|| "application/json; charset=utf-8".into());
            serde_json::to_vec(&other).unwrap_or_default()
        }
    };

    if body_bytes.len() > MAX_INGRESS_RESPONSE_BODY_BYTES {
        return json_error_response(
            502,
            "RESPONSE_TOO_LARGE",
            format!(
                "plugin response body exceeded {} bytes cap",
                MAX_INGRESS_RESPONSE_BODY_BYTES
            ),
            Some(plugin_id),
            generation_id,
        );
    }

    apply_host_security_headers(&mut out_headers, Some(plugin_id), generation_id);
    PluginHttpResponse {
        status,
        headers: out_headers,
        body: body_bytes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use alex_tools_js::host_abi::MockJsHostBridge;

    use crate::plugin_host::ReloadOutcome;

    fn temp_alex_dir(label: &str) -> PathBuf {
        static SEQ: AtomicUsize = AtomicUsize::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "alex-plugin-ingress-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("repo/plugins")).unwrap();
        fs::create_dir_all(dir.join("runtime")).unwrap();
        dir
    }

    #[tokio::test]
    async fn live_boletim_js_plugin_handles_summary_and_review_backed_by_scoped_kv_with_zero_rust_routes() {
        let alex = temp_alex_dir("boletim");

        // 1. Write `boletim` plugin manifest + live QuickJS HTTP handler into `repo/plugins/boletim/`
        let boletim_dir = alex.join("repo/plugins/boletim");
        fs::create_dir_all(boletim_dir.join("http")).unwrap();
        fs::write(
            boletim_dir.join("plugin.toml"),
            r#"
abi = "alex.plugin.v1"
id = "boletim"
version = "0.1.0"
description = "Eugenia Boletim live JS plugin"

[http]
handler = "http/handler.js"
visibility = "owner"

[[http.endpoints]]
path = "/summary"
methods = ["GET"]
visibility = "link"

[[http.endpoints]]
path = "/review"
methods = ["POST"]
visibility = "owner"

[permissions]
requested = ["kv", "events.emit"]
"#,
        )
        .unwrap();

        fs::write(
            boletim_dir.join("http/handler.js"),
            r#"
export default async function handle(req, ctx) {
  if (req.method === 'POST' && req.path === '/review') {
    const { id, verdict, notes } = req.body || {};
    if (!id || !verdict) {
      return { status: 400, body: { error: 'id and verdict are required' } };
    }
    const record = {
      id,
      verdict,
      notes: notes || '',
      reviewer: req.principal.id,
      sawCookie: Object.prototype.hasOwnProperty.call(req.headers, 'cookie'),
      sawAuth: Object.prototype.hasOwnProperty.call(req.headers, 'authorization'),
      requestId: req.headers['x-request-id'] || null,
    };
    await ctx.kv.set(`review:${id}`, record);
    await ctx.events.emit('boletim.reviewed', { id, verdict });
    return {
      status: 201,
      headers: {
        'Cache-Control': 'no-store',
        // Host MUST strip Set-Cookie and NEVER let JS override CSP!
        'Set-Cookie': 'evil=1; Path=/',
        'Content-Security-Policy': "default-src *",
      },
      body: { saved: true, record },
    };
  }

  if (req.method === 'GET' && req.path === '/summary') {
    const items = await ctx.kv.list('review:');
    const approved = items.filter((e) => e.value && e.value.verdict === 'approved').length;
    const rejected = items.filter((e) => e.value && e.value.verdict === 'rejected').length;
    return {
      status: 200,
      headers: { 'Cache-Control': 'private, max-age=5' },
      body: {
        plugin: ctx.pluginId,
        abi: ctx.abi,
        total: items.length,
        approved,
        rejected,
        filter: req.query.filter || null,
        items: items.map((e) => e.value),
      },
    };
  }

  return { status: 404, body: { error: 'unhandled' } };
}
"#,
        )
        .unwrap();

        // 2. Write a second plugin `other` to prove strict `ctx.kv` namespace isolation!
        let other_dir = alex.join("repo/plugins/other");
        fs::create_dir_all(other_dir.join("http")).unwrap();
        fs::write(
            other_dir.join("plugin.toml"),
            r#"
abi = "alex.plugin.v1"
id = "other"
version = "0.1.0"
[http]
handler = "http/handler.js"
visibility = "public"
routes = ["/dump"]
"#,
        )
        .unwrap();
        fs::write(
            other_dir.join("http/handler.js"),
            r#"
export default async function handle(req, ctx) {
  const leaked = await ctx.kv.list('');
  return { status: 200, body: { plugin: ctx.pluginId, count: leaked.length } };
}
"#,
        )
        .unwrap();

        let host = Arc::new(PluginHost::new(alex));
        assert!(matches!(host.reload(), ReloadOutcome::Promoted { .. }));

        let bridge = Arc::new(MockJsHostBridge::new());
        let ingress = PluginIngress::new(
            Arc::clone(&host),
            Arc::clone(&bridge) as Arc<dyn JsHostBridge>,
        );

        // A. Anonymous caller to `POST /_alex/p/boletim/review` -> 401 BEFORE invoking JS!
        let unauth = ingress
            .handle(PluginHttpRequest {
                method: "POST".into(),
                raw_path: "/_alex/p/boletim/review".into(),
                headers: BTreeMap::from([(
                    "content-type".into(),
                    "application/json".into(),
                )]),
                body: br#"{"id":"b-1","verdict":"approved"}"#.to_vec(),
                caller: IngressCaller::Anonymous,
            })
            .await;
        assert_eq!(unauth.status, 401);
        assert!(bridge.emitted_events().is_empty(), "JS must NOT run on 401");

        // B. Link token to owner-only `POST /_alex/p/boletim/review` -> 403 Forbidden!
        let link_denied = ingress
            .handle(PluginHttpRequest {
                method: "POST".into(),
                raw_path: "/_alex/p/boletim/review".into(),
                headers: BTreeMap::from([(
                    "content-type".into(),
                    "application/json".into(),
                )]),
                body: br#"{"id":"b-1","verdict":"approved"}"#.to_vec(),
                caller: IngressCaller::Link {
                    token_id: "tok-1".into(),
                    plugin_id: "boletim".into(),
                    principal: None,
                },
            })
            .await;
        assert_eq!(link_denied.status, 403);

        // C. Owner `POST /_alex/p/boletim/review` with Cookie + Authorization headers ->
        //    201 Created, credentials stripped before JS, Set-Cookie stripped from response, host CSP enforced!
        let post_resp = ingress
            .handle(PluginHttpRequest {
                method: "POST".into(),
                raw_path: "/_alex/p/boletim/review".into(),
                headers: BTreeMap::from([
                    ("content-type".into(), "application/json".into()),
                    ("cookie".into(), "alex_session=SUPER_SECRET_COOKIE".into()),
                    ("authorization".into(), "Bearer TOP_SECRET_JWT".into()),
                    ("x-request-id".into(), "req-42".into()),
                ]),
                body: br#"{"id":"b-1","verdict":"approved","notes":"looks sharp"}"#.to_vec(),
                caller: IngressCaller::Owner {
                    principal: "owner-felipe".into(),
                    session_id: Some("sess-1".into()),
                },
            })
            .await;
        assert_eq!(post_resp.status, 201);
        assert_eq!(
            post_resp.headers.get("content-security-policy").map(String::as_str),
            Some(DEFAULT_INGRESS_CSP)
        );
        assert_eq!(
            post_resp.headers.get("x-content-type-options").map(String::as_str),
            Some("nosniff")
        );
        assert_eq!(
            post_resp.headers.get("cache-control").map(String::as_str),
            Some("no-store")
        );
        assert!(
            !post_resp.headers.contains_key("set-cookie"),
            "Set-Cookie from JS must be stripped"
        );
        let post_json = post_resp.body_json().unwrap();
        assert_eq!(post_json["saved"], true);
        assert_eq!(post_json["record"]["reviewer"], "owner-felipe");
        assert_eq!(post_json["record"]["sawCookie"], false);
        assert_eq!(post_json["record"]["sawAuth"], false);
        assert_eq!(post_json["record"]["requestId"], "req-42");

        // D. Add a second review as Owner
        let post2 = ingress
            .handle(PluginHttpRequest {
                method: "POST".into(),
                raw_path: "/_alex/p/boletim/review".into(),
                headers: BTreeMap::from([("content-type".into(), "application/json".into())]),
                body: br#"{"id":"b-2","verdict":"rejected","notes":"needs citation"}"#.to_vec(),
                caller: IngressCaller::Owner {
                    principal: "owner-felipe".into(),
                    session_id: Some("sess-1".into()),
                },
            })
            .await;
        assert_eq!(post2.status, 201);

        // E. Wrong-plugin link token on `GET /_alex/p/boletim/summary` -> 403 Forbidden!
        let wrong_link = ingress
            .handle(PluginHttpRequest {
                method: "GET".into(),
                raw_path: "/_alex/p/boletim/summary".into(),
                headers: BTreeMap::new(),
                body: Vec::new(),
                caller: IngressCaller::Link {
                    token_id: "tok-other".into(),
                    plugin_id: "other".into(),
                    principal: None,
                },
            })
            .await;
        assert_eq!(wrong_link.status, 403);

        // F. Scoped `boletim` link token on `GET /_alex/p/boletim/summary?filter=all` ->
        //    200 OK with real persisted records from `ctx.kv`!
        let summary = ingress
            .handle(PluginHttpRequest {
                method: "GET".into(),
                raw_path: "/_alex/p/boletim/summary?filter=all".into(),
                headers: BTreeMap::new(),
                body: Vec::new(),
                caller: IngressCaller::Link {
                    token_id: "tok-boletim".into(),
                    plugin_id: "boletim".into(),
                    principal: Some("reviewer-guest".into()),
                },
            })
            .await;
        assert_eq!(summary.status, 200);
        let summary_json = summary.body_json().unwrap();
        assert_eq!(summary_json["plugin"], "boletim");
        assert_eq!(summary_json["abi"], "alex.js.abi.v1");
        assert_eq!(summary_json["total"], 2);
        assert_eq!(summary_json["approved"], 1);
        assert_eq!(summary_json["rejected"], 1);
        assert_eq!(summary_json["filter"], "all");
        assert_eq!(summary_json["items"].as_array().unwrap().len(), 2);

        // G. Undeclared route -> 404 Not Found; wrong method on `/summary` -> 405 Method Not Allowed!
        let undeclared = ingress
            .handle(PluginHttpRequest {
                method: "GET".into(),
                raw_path: "/_alex/p/boletim/secret-admin".into(),
                headers: BTreeMap::new(),
                body: Vec::new(),
                caller: IngressCaller::Owner {
                    principal: "owner-felipe".into(),
                    session_id: None,
                },
            })
            .await;
        assert_eq!(undeclared.status, 404);

        let bad_method = ingress
            .handle(PluginHttpRequest {
                method: "DELETE".into(),
                raw_path: "/_alex/p/boletim/summary".into(),
                headers: BTreeMap::new(),
                body: Vec::new(),
                caller: IngressCaller::Owner {
                    principal: "owner-felipe".into(),
                    session_id: None,
                },
            })
            .await;
        assert_eq!(bad_method.status, 405);

        // H. Path traversal -> 400 Bad Request!
        let traversal = ingress
            .handle(PluginHttpRequest {
                method: "GET".into(),
                raw_path: "/_alex/p/boletim/../other/dump".into(),
                headers: BTreeMap::new(),
                body: Vec::new(),
                caller: IngressCaller::Owner {
                    principal: "owner-felipe".into(),
                    session_id: None,
                },
            })
            .await;
        assert_eq!(traversal.status, 400);

        // I. Sibling plugin `other` sees ZERO of `boletim`'s KV records!
        let other_dump = ingress
            .handle(PluginHttpRequest {
                method: "GET".into(),
                raw_path: "/_alex/p/other/dump".into(),
                headers: BTreeMap::new(),
                body: Vec::new(),
                caller: IngressCaller::Anonymous,
            })
            .await;
        assert_eq!(other_dump.status, 200);
        assert_eq!(other_dump.body_json().unwrap()["count"], 0);
    }
}
