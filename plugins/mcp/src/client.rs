//! Lean `rmcp 3.12` client supporting both:
//! - Stdio child processes (`TokioChildProcess` with `process-wrap` group teardown on cancel/drop)
//! - Streamable HTTP (`StreamableHttpClientTransport` with bundled WebPKI roots, SEP-2575 stateless
//!   discovery, SEP-2243 routing headers, and SEP-2549 cache hints).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alex_agentd::alex_llm::build_alex_http_client;
use anyhow::{Context, Result, anyhow, bail};
use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, JsonObject};
use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;
use rmcp::transport::{StreamableHttpClientTransport, TokioChildProcess};
use serde_json::{Value, json};
use tokio::process::Command;

use crate::registry::{PairedServer, TransportConfig, resolve_bearer_token};
use crate::search::{CachedServer, normalize_rmcp_tool};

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
    headers: &std::collections::BTreeMap<String, String>,
) -> Result<StreamableHttpClientTransport<reqwest::Client>> {
    let http = build_alex_http_client(Duration::from_secs(10), Duration::from_secs(60))?;
    let mut cfg = StreamableHttpClientTransportConfig::with_uri(url.to_string());
    cfg.allow_stateless = allow_stateless;
    if let Some(tok) = resolve_bearer_token(auth_env, arca_secret) {
        cfg.auth_header = Some(tok);
    }
    for (k, v) in headers {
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
    env: &std::collections::BTreeMap<String, String>,
) -> Result<TokioChildProcess> {
    let mut cmd = Command::new(command);
    cmd.args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    TokioChildProcess::new(cmd).with_context(|| format!("spawning stdio MCP server `{command}`"))
}

/// Connect lazily, fetch full paginated tool list + SEP-2549 cache TTL, and tear down cleanly.
pub async fn fetch_server_catalog(server: &PairedServer) -> Result<CachedServer> {
    let merged = match &server.transport {
        TransportConfig::Stdio { command, args, env } => {
            let transport = build_stdio_transport(command, args, env)?;
            let svc = ().serve(transport).await.context("MCP stdio initialize handshake")?;
            let list = svc
                .list_all_tools_with_cache_hint()
                .await
                .context("MCP tools/list")?;
            let _ = svc.cancel().await;
            list
        }
        TransportConfig::StreamableHttp {
            url,
            allow_stateless,
            auth_env,
            arca_secret,
            headers,
        } => {
            let transport = build_http_transport(
                url,
                *allow_stateless,
                auth_env.as_deref(),
                arca_secret.as_deref(),
                headers,
            )?;
            let svc = ().serve(transport).await.context("MCP HTTP initialize handshake")?;
            let list = svc
                .list_all_tools_with_cache_hint()
                .await
                .context("MCP tools/list")?;
            let _ = svc.cancel().await;
            list
        }
    };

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
    let params = CallToolRequestParams::new(tool_name.to_string()).with_arguments(args_obj);

    let response = match &server.transport {
        TransportConfig::Stdio { command, args, env } => {
            let transport = build_stdio_transport(command, args, env)?;
            let svc = ().serve(transport).await.context("MCP stdio initialize handshake")?;
            let res = svc.call_tool(params).await;
            let _ = svc.cancel().await;
            res.map_err(|e| anyhow!("MCP tools/call `{}` failed: {e}", tool_name))?
        }
        TransportConfig::StreamableHttp {
            url,
            allow_stateless,
            auth_env,
            arca_secret,
            headers,
        } => {
            let transport = build_http_transport(
                url,
                *allow_stateless,
                auth_env.as_deref(),
                arca_secret.as_deref(),
                headers,
            )?;
            let svc = ().serve(transport).await.context("MCP HTTP initialize handshake")?;
            let res = svc.call_tool(params).await;
            let _ = svc.cancel().await;
            res.map_err(|e| anyhow!("MCP tools/call `{}` failed: {e}", tool_name))?
        }
    };

    Ok(json!({
        "ok": !response.is_error.unwrap_or(false),
        "result_type": "complete",
        "is_error": response.is_error.unwrap_or(false),
        "content": response.content,
        "structured_content": response.structured_content,
    }))
}
