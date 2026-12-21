//! Lean MCP client supporting all three MCP transports:
//! - Stdio child processes (`rmcp 3.12` `TokioChildProcess` with process-group teardown on cancel/drop)
//! - Streamable HTTP (`rmcp 3.12` `StreamableHttpClientTransport` with bundled WebPKI roots,
//!   SEP-2575 stateless discovery, SEP-2243 routing headers, and SEP-2549 cache hints)
//! - Legacy HTTP+SSE (`MCP 2024-11-05`: `GET /sse` -> `event: endpoint` -> `POST <endpoint>` +
//!   SSE `event: message` JSON-RPC responses), with automatic HTTP 405 cross-fallback between
//!   legacy SSE and Streamable HTTP.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alex_agentd::alex_llm::build_alex_http_client;
use anyhow::{Context, Result, anyhow, bail};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, JsonObject};
use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;
use rmcp::transport::{StreamableHttpClientTransport, TokioChildProcess};
use serde_json::{Value, json};
use tokio::process::Command;
use tokio::sync::{Mutex as AsyncMutex, oneshot};
use tokio::task::JoinHandle;

use crate::registry::{
    PairedServer, TransportConfig, resolve_bearer_token, resolve_http_headers,
};
use crate::search::{CachedServer, CachedTool, normalize_rmcp_tool, normalize_tool_fields};

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn build_http_transport(
    url: &str,
    allow_stateless: bool,
    auth_env: Option<&str>,
    arca_secret: Option<&str>,
    headers: &BTreeMap<String, String>,
    env_headers: &BTreeMap<String, String>,
) -> Result<StreamableHttpClientTransport<reqwest::Client>> {
    let http = build_alex_http_client(Duration::from_secs(10), Duration::from_secs(60))?;
    let mut cfg = StreamableHttpClientTransportConfig::with_uri(url.to_string());
    cfg.allow_stateless = allow_stateless;

    let merged_headers = resolve_http_headers(headers, env_headers)?;
    let has_explicit_auth = merged_headers
        .keys()
        .any(|k| k.eq_ignore_ascii_case("authorization"));
    if !has_explicit_auth
        && let Some(tok) = resolve_bearer_token(auth_env, arca_secret)
    {
        cfg.auth_header = Some(tok);
    }
    for (k, v) in &merged_headers {
        let name = k
            .parse()
            .with_context(|| format!("invalid HTTP header name `{k}`"))?;
        let val = v
            .parse()
            .with_context(|| format!("invalid HTTP header value for `{k}`"))?;
        cfg.custom_headers.insert(name, val);
    }
    Ok(StreamableHttpClientTransport::with_client(http, cfg))
}

fn build_stdio_transport(
    command: &str,
    args: &[String],
    env: &BTreeMap<String, String>,
) -> Result<TokioChildProcess> {
    let mut cmd = Command::new(command);
    cmd.args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    TokioChildProcess::new(cmd).with_context(|| format!("spawning stdio MCP server `{command}`"))
}

fn build_sse_base_headers(
    auth_env: Option<&str>,
    arca_secret: Option<&str>,
    headers: &BTreeMap<String, String>,
    env_headers: &BTreeMap<String, String>,
) -> Result<HeaderMap> {
    let mut map = HeaderMap::new();
    let merged = resolve_http_headers(headers, env_headers)?;
    let mut has_auth = false;
    for (k, v) in &merged {
        if k.eq_ignore_ascii_case("authorization") {
            has_auth = true;
        }
        let name = HeaderName::from_bytes(k.as_bytes())
            .with_context(|| format!("invalid HTTP header name `{k}`"))?;
        let val = HeaderValue::from_str(v)
            .with_context(|| format!("invalid HTTP header value for `{k}`"))?;
        map.insert(name, val);
    }
    if !has_auth
        && let Some(tok) = resolve_bearer_token(auth_env, arca_secret)
    {
        let val = HeaderValue::from_str(&format!("Bearer {tok}"))
            .context("invalid Bearer token header value")?;
        map.insert(AUTHORIZATION, val);
    }
    Ok(map)
}

enum SseConnectOutcome {
    Connected(SseSession),
    MethodNotAllowed,
}

struct SseSession {
    http: reqwest::Client,
    post_url: String,
    base_headers: HeaderMap,
    next_id: AtomicU64,
    pending: Arc<AsyncMutex<HashMap<u64, oneshot::Sender<Value>>>>,
    reader_task: JoinHandle<()>,
}

impl Drop for SseSession {
    fn drop(&mut self) {
        self.reader_task.abort();
    }
}

impl SseSession {
    async fn connect(
        url: &str,
        auth_env: Option<&str>,
        arca_secret: Option<&str>,
        headers: &BTreeMap<String, String>,
        env_headers: &BTreeMap<String, String>,
    ) -> Result<SseConnectOutcome> {
        let http = build_alex_http_client(Duration::from_secs(10), Duration::from_secs(120))?;
        let base_headers = build_sse_base_headers(auth_env, arca_secret, headers, env_headers)?;

        let mut req_headers = base_headers.clone();
        req_headers.insert(ACCEPT, HeaderValue::from_static("text/event-stream"));

        let resp = http
            .get(url)
            .headers(req_headers)
            .send()
            .await
            .with_context(|| format!("GET SSE stream {url}"))?;
        let status = resp.status();
        if status == reqwest::StatusCode::METHOD_NOT_ALLOWED {
            return Ok(SseConnectOutcome::MethodNotAllowed);
        }
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            let preview: String = body.chars().take(300).collect();
            bail!("MCP SSE GET `{url}` failed with HTTP {status}: {preview}");
        }

        let base_url = reqwest::Url::parse(url)
            .with_context(|| format!("parsing MCP SSE URL `{url}`"))?;
        let pending: Arc<AsyncMutex<HashMap<u64, oneshot::Sender<Value>>>> =
            Arc::new(AsyncMutex::new(HashMap::new()));
        let (endpoint_tx, endpoint_rx) = oneshot::channel::<Result<String>>();

        let pending_reader = Arc::clone(&pending);
        let reader_task = tokio::spawn(async move {
            sse_reader_loop(resp, base_url, endpoint_tx, pending_reader).await;
        });

        let post_url = tokio::time::timeout(Duration::from_secs(15), endpoint_rx)
            .await
            .map_err(|_| {
                reader_task.abort();
                anyhow!("timed out waiting for MCP SSE `event: endpoint` from `{url}`")
            })?
            .map_err(|_| {
                reader_task.abort();
                anyhow!("MCP SSE stream `{url}` closed before sending `event: endpoint`")
            })??;

        let session = Self {
            http,
            post_url,
            base_headers,
            next_id: AtomicU64::new(1),
            pending,
            reader_task,
        };

        let _init = session
            .request(
                "initialize",
                json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {
                        "name": "alex-mcp",
                        "version": env!("CARGO_PKG_VERSION"),
                    }
                }),
            )
            .await
            .context("MCP SSE initialize handshake")?;
        session.notify("notifications/initialized", None).await?;
        Ok(SseConnectOutcome::Connected(session))
    }

    async fn notify(&self, method: &str, params: Option<Value>) -> Result<()> {
        let mut payload = json!({
            "jsonrpc": "2.0",
            "method": method,
        });
        if let Some(p) = params {
            payload["params"] = p;
        }
        let mut req_headers = self.base_headers.clone();
        req_headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        req_headers.insert(
            ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );

        let resp = self
            .http
            .post(&self.post_url)
            .headers(req_headers)
            .json(&payload)
            .send()
            .await
            .with_context(|| format!("POST MCP SSE notification `{method}`"))?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            let preview: String = body.chars().take(300).collect();
            bail!("MCP SSE notification `{method}` failed (HTTP {status}): {preview}");
        }
        Ok(())
    }

    async fn request(&self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel::<Value>();
        self.pending.lock().await.insert(id, tx);

        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let mut req_headers = self.base_headers.clone();
        req_headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        req_headers.insert(
            ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );

        let resp = match self
            .http
            .post(&self.post_url)
            .headers(req_headers)
            .json(&payload)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                self.pending.lock().await.remove(&id);
                return Err(e).with_context(|| format!("POST MCP SSE request `{method}`"));
            }
        };

        let status = resp.status();
        let is_json_ct = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.to_ascii_lowercase().contains("application/json"));

        if !status.is_success() {
            self.pending.lock().await.remove(&id);
            let body = resp.text().await.unwrap_or_default();
            let preview: String = body.chars().take(300).collect();
            bail!("MCP SSE request `{method}` failed (HTTP {status}): {preview}");
        }

        // Some hybrid servers reply directly with JSON-RPC in the POST 200 body instead of SSE.
        if is_json_ct {
            let body = resp.text().await.unwrap_or_default();
            if let Ok(msg) = serde_json::from_str::<Value>(&body)
                && (msg.get("result").is_some() || msg.get("error").is_some())
            {
                self.pending.lock().await.remove(&id);
                return unwrap_jsonrpc_response(method, msg);
            }
        }

        let msg = match tokio::time::timeout(Duration::from_secs(60), rx).await {
            Ok(Ok(m)) => m,
            Ok(Err(_)) => {
                self.pending.lock().await.remove(&id);
                bail!("MCP SSE stream closed before response to `{method}` (id={id})");
            }
            Err(_) => {
                self.pending.lock().await.remove(&id);
                bail!("timed out waiting for MCP SSE response to `{method}` (id={id})");
            }
        };
        unwrap_jsonrpc_response(method, msg)
    }

    async fn list_all_tools(&self, server_name: &str) -> Result<Vec<CachedTool>> {
        let mut tools = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..64 {
            let params = match &cursor {
                Some(c) => json!({ "cursor": c }),
                None => json!({}),
            };
            let result = self.request("tools/list", params).await.context("MCP SSE tools/list")?;
            if let Some(arr) = result.get("tools").and_then(Value::as_array) {
                for item in arr {
                    let Some(name) = item.get("name").and_then(Value::as_str) else {
                        continue;
                    };
                    let desc = item.get("description").and_then(Value::as_str).unwrap_or("");
                    let schema = item
                        .get("inputSchema")
                        .cloned()
                        .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
                    tools.push(normalize_tool_fields(server_name, name.to_string(), desc, schema));
                }
            }
            match result.get("nextCursor").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                Some(next) => cursor = Some(next.to_string()),
                None => break,
            }
        }
        Ok(tools)
    }

    async fn call_tool(&self, tool_name: &str, arguments: Value) -> Result<Value> {
        let result = self
            .request(
                "tools/call",
                json!({
                    "name": tool_name,
                    "arguments": arguments,
                }),
            )
            .await
            .map_err(|e| anyhow!("MCP tools/call `{tool_name}` failed: {e}"))?;
        let is_error = result.get("isError").and_then(Value::as_bool).unwrap_or(false);
        let content = result.get("content").cloned().unwrap_or_else(|| json!([]));
        let structured = result
            .get("structuredContent")
            .cloned()
            .unwrap_or(Value::Null);
        Ok(json!({
            "ok": !is_error,
            "result_type": "complete",
            "is_error": is_error,
            "content": content,
            "structured_content": structured,
        }))
    }
}

fn unwrap_jsonrpc_response(method: &str, msg: Value) -> Result<Value> {
    if let Some(err) = msg.get("error")
        && !err.is_null()
    {
        let code = err.get("code").and_then(Value::as_i64).unwrap_or(-1);
        let message = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unknown JSON-RPC error");
        bail!("MCP `{method}` JSON-RPC error {code}: {message}");
    }
    Ok(msg.get("result").cloned().unwrap_or(Value::Null))
}

async fn sse_reader_loop(
    mut resp: reqwest::Response,
    base_url: reqwest::Url,
    endpoint_tx: oneshot::Sender<Result<String>>,
    pending: Arc<AsyncMutex<HashMap<u64, oneshot::Sender<Value>>>>,
) {
    let mut endpoint_tx = Some(endpoint_tx);
    let mut buf = String::new();
    let mut carry: Vec<u8> = Vec::new();

    while let Ok(Some(chunk)) = resp.chunk().await {
        carry.extend_from_slice(&chunk);
        // Decode valid UTF-8 prefix; preserve trailing split multi-byte sequence across chunks.
        let valid_len = match std::str::from_utf8(&carry) {
            Ok(_) => carry.len(),
            Err(e) => e.valid_up_to(),
        };
        if valid_len > 0 {
            let piece = std::str::from_utf8(&carry[..valid_len]).unwrap_or_default();
            buf.push_str(&piece.replace("\r\n", "\n").replace('\r', "\n"));
            carry.drain(..valid_len);
        }

        while let Some(sep) = buf.find("\n\n") {
            let frame = buf[..sep].to_string();
            buf.drain(..sep + 2);
            dispatch_sse_frame(&frame, &base_url, &mut endpoint_tx, &pending).await;
        }
    }

    if !buf.trim().is_empty() {
        dispatch_sse_frame(&buf, &base_url, &mut endpoint_tx, &pending).await;
    }
}

async fn dispatch_sse_frame(
    frame: &str,
    base_url: &reqwest::Url,
    endpoint_tx: &mut Option<oneshot::Sender<Result<String>>>,
    pending: &Arc<AsyncMutex<HashMap<u64, oneshot::Sender<Value>>>>,
) {
    let mut event_name = String::new();
    let mut data_lines: Vec<&str> = Vec::new();

    for line in frame.lines() {
        if line.is_empty() || line.starts_with(':') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("event:") {
            event_name = rest.trim().to_string();
        } else if let Some(rest) = line.strip_prefix("data:") {
            data_lines.push(rest.strip_prefix(' ').unwrap_or(rest));
        }
    }

    if data_lines.is_empty() {
        return;
    }
    let data = data_lines.join("\n");

    if event_name == "endpoint" {
        if let Some(tx) = endpoint_tx.take() {
            let resolved = resolve_sse_endpoint_url(base_url, data.trim());
            let _ = tx.send(resolved);
        }
        return;
    }

    if (event_name.is_empty() || event_name == "message")
        && let Ok(msg) = serde_json::from_str::<Value>(&data)
        && let Some(id) = jsonrpc_id_u64(msg.get("id"))
        && let Some(tx) = pending.lock().await.remove(&id)
    {
        let _ = tx.send(msg);
    }
}

fn jsonrpc_id_u64(id: Option<&Value>) -> Option<u64> {
    match id? {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.parse::<u64>().ok(),
        _ => None,
    }
}

fn resolve_sse_endpoint_url(base_url: &reqwest::Url, endpoint: &str) -> Result<String> {
    if endpoint.is_empty() {
        bail!("MCP SSE server emitted empty `event: endpoint`");
    }
    let resolved = base_url
        .join(endpoint)
        .with_context(|| format!("resolving MCP SSE endpoint `{endpoint}` against `{base_url}`"))?;
    Ok(resolved.to_string())
}

fn looks_like_http_405(err: &anyhow::Error) -> bool {
    let msg = format!("{err:#}").to_ascii_lowercase();
    msg.contains("405") || msg.contains("method not allowed")
}

#[allow(clippy::too_many_arguments)]
async fn fetch_streamable_http_catalog(
    server_name: &str,
    description: &str,
    url: &str,
    allow_stateless: bool,
    auth_env: Option<&str>,
    arca_secret: Option<&str>,
    headers: &BTreeMap<String, String>,
    env_headers: &BTreeMap<String, String>,
) -> Result<CachedServer> {
    let transport =
        build_http_transport(url, allow_stateless, auth_env, arca_secret, headers, env_headers)?;
    let svc = ().serve(transport).await.context("MCP HTTP initialize handshake")?;
    let merged = svc
        .list_all_tools_with_cache_hint()
        .await
        .context("MCP tools/list")?;
    let _ = svc.cancel().await;
    let tools = merged
        .items
        .iter()
        .map(|t| normalize_rmcp_tool(server_name, t))
        .collect();
    Ok(CachedServer {
        description: description.to_string(),
        cached_at_unix_ms: now_unix_ms(),
        ttl_ms: merged.ttl_ms,
        tools,
    })
}

#[allow(clippy::too_many_arguments)]
async fn call_streamable_http_tool(
    url: &str,
    allow_stateless: bool,
    auth_env: Option<&str>,
    arca_secret: Option<&str>,
    headers: &BTreeMap<String, String>,
    env_headers: &BTreeMap<String, String>,
    tool_name: &str,
    args_obj: JsonObject,
) -> Result<Value> {
    let params = CallToolRequestParams::new(tool_name.to_string()).with_arguments(args_obj);
    let transport =
        build_http_transport(url, allow_stateless, auth_env, arca_secret, headers, env_headers)?;
    let svc = ().serve(transport).await.context("MCP HTTP initialize handshake")?;
    let res = svc.call_tool(params).await;
    let _ = svc.cancel().await;
    let response = res.map_err(|e| anyhow!("MCP tools/call `{}` failed: {e}", tool_name))?;
    Ok(json!({
        "ok": !response.is_error.unwrap_or(false),
        "result_type": "complete",
        "is_error": response.is_error.unwrap_or(false),
        "content": response.content,
        "structured_content": response.structured_content,
    }))
}

/// Connect lazily, fetch full paginated tool list + SEP-2549 cache TTL, and tear down cleanly.
pub async fn fetch_server_catalog(server: &PairedServer) -> Result<CachedServer> {
    match &server.transport {
        TransportConfig::Stdio { command, args, env } => {
            let transport = build_stdio_transport(command, args, env)?;
            let svc = ().serve(transport).await.context("MCP stdio initialize handshake")?;
            let merged = svc
                .list_all_tools_with_cache_hint()
                .await
                .context("MCP tools/list")?;
            let _ = svc.cancel().await;
            let tools = merged
                .items
                .iter()
                .map(|t| normalize_rmcp_tool(&server.name, t))
                .collect();
            Ok(CachedServer {
                description: server.description.clone(),
                cached_at_unix_ms: now_unix_ms(),
                ttl_ms: merged.ttl_ms,
                tools,
            })
        }
        TransportConfig::StreamableHttp {
            url,
            allow_stateless,
            auth_env,
            arca_secret,
            headers,
            env_headers,
        } => {
            match fetch_streamable_http_catalog(
                &server.name,
                &server.description,
                url,
                *allow_stateless,
                auth_env.as_deref(),
                arca_secret.as_deref(),
                headers,
                env_headers,
            )
            .await
            {
                Ok(cat) => Ok(cat),
                Err(err) if looks_like_http_405(&err) => {
                    if let SseConnectOutcome::Connected(session) = SseSession::connect(
                        url,
                        auth_env.as_deref(),
                        arca_secret.as_deref(),
                        headers,
                        env_headers,
                    )
                    .await?
                    {
                        let tools = session.list_all_tools(&server.name).await?;
                        return Ok(CachedServer {
                            description: server.description.clone(),
                            cached_at_unix_ms: now_unix_ms(),
                            ttl_ms: None,
                            tools,
                        });
                    }
                    Err(err)
                }
                Err(err) => Err(err),
            }
        }
        TransportConfig::Sse {
            url,
            auth_env,
            arca_secret,
            headers,
            env_headers,
        } => match SseSession::connect(
            url,
            auth_env.as_deref(),
            arca_secret.as_deref(),
            headers,
            env_headers,
        )
        .await?
        {
            SseConnectOutcome::Connected(session) => {
                let tools = session.list_all_tools(&server.name).await?;
                Ok(CachedServer {
                    description: server.description.clone(),
                    cached_at_unix_ms: now_unix_ms(),
                    ttl_ms: None,
                    tools,
                })
            }
            SseConnectOutcome::MethodNotAllowed => {
                fetch_streamable_http_catalog(
                    &server.name,
                    &server.description,
                    url,
                    true,
                    auth_env.as_deref(),
                    arca_secret.as_deref(),
                    headers,
                    env_headers,
                )
                .await
            }
        },
    }
}

/// Execute a single MCP tool call with local argument-object validation and clean teardown.
pub async fn call_server_tool(
    server: &PairedServer,
    tool_name: &str,
    arguments: Value,
) -> Result<Value> {
    let args_obj: JsonObject = match arguments {
        Value::Null => JsonObject::new(),
        Value::Object(map) => map,
        other => bail!("tool arguments must be a JSON object, got {other}"),
    };

    match &server.transport {
        TransportConfig::Stdio { command, args, env } => {
            let params = CallToolRequestParams::new(tool_name.to_string()).with_arguments(args_obj);
            let transport = build_stdio_transport(command, args, env)?;
            let svc = ().serve(transport).await.context("MCP stdio initialize handshake")?;
            let res = svc.call_tool(params).await;
            let _ = svc.cancel().await;
            let response = res.map_err(|e| anyhow!("MCP tools/call `{}` failed: {e}", tool_name))?;
            Ok(json!({
                "ok": !response.is_error.unwrap_or(false),
                "result_type": "complete",
                "is_error": response.is_error.unwrap_or(false),
                "content": response.content,
                "structured_content": response.structured_content,
            }))
        }
        TransportConfig::StreamableHttp {
            url,
            allow_stateless,
            auth_env,
            arca_secret,
            headers,
            env_headers,
        } => {
            match call_streamable_http_tool(
                url,
                *allow_stateless,
                auth_env.as_deref(),
                arca_secret.as_deref(),
                headers,
                env_headers,
                tool_name,
                args_obj.clone(),
            )
            .await
            {
                Ok(out) => Ok(out),
                Err(err) if looks_like_http_405(&err) => {
                    if let SseConnectOutcome::Connected(session) = SseSession::connect(
                        url,
                        auth_env.as_deref(),
                        arca_secret.as_deref(),
                        headers,
                        env_headers,
                    )
                    .await?
                    {
                        return session.call_tool(tool_name, Value::Object(args_obj)).await;
                    }
                    Err(err)
                }
                Err(err) => Err(err),
            }
        }
        TransportConfig::Sse {
            url,
            auth_env,
            arca_secret,
            headers,
            env_headers,
        } => match SseSession::connect(
            url,
            auth_env.as_deref(),
            arca_secret.as_deref(),
            headers,
            env_headers,
        )
        .await?
        {
            SseConnectOutcome::Connected(session) => {
                session.call_tool(tool_name, Value::Object(args_obj)).await
            }
            SseConnectOutcome::MethodNotAllowed => {
                call_streamable_http_tool(
                    url,
                    true,
                    auth_env.as_deref(),
                    arca_secret.as_deref(),
                    headers,
                    env_headers,
                    tool_name,
                    args_obj,
                )
                .await
            }
        },
    }
}
