//! Read-only stdio MCP server (`alex-mcp serve`) for Escape Velocity Track 5.
//!
//! Speaks standard MCP JSON-RPC 2.0 over stdio (`initialize`, `notifications/initialized`,
//! `ping`, `tools/list`, `tools/call`) and adapts requests to `alex-serve`'s plain JSON
//! `/_alex/inspect/*` routes over EITHER:
//! - Local Unix domain sockets (`unix:///.../control.sock` or raw socket path), OR
//! - Remote Arca HTTP/HTTPS URLs (`http://alex-hands.localhost:18088`, `https://...`)
//!
//! Authentication uses the exact same scoped `Authorization: Bearer <inspect_token>` header
//! on both transports. Exposes **exactly 5 read-only tools** with zero mutation authority:
//! 1. `alex_status`
//! 2. `repo_inspect`
//! 3. `task_inspect`
//! 4. `trace_query`
//! 5. `trace_episode`

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use alex_agentd::alex_llm::build_alex_http_client;
use anyhow::{Context, Result, anyhow, bail};
use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderMap, HeaderValue};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

const DEFAULT_PROTOCOL_VERSION: &str = "2025-11-25";
const MAX_UDS_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Names of the exact 5 read-only tools exposed by `alex-mcp serve`.
pub const INSPECT_TOOL_NAMES: [&str; 5] = [
    "alex_status",
    "repo_inspect",
    "task_inspect",
    "trace_query",
    "trace_episode",
];

/// Parsed backend target for `alex-mcp serve`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectTarget {
    Http(String),
    Unix(PathBuf),
}

impl InspectTarget {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!("--target must not be empty");
        }
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            let normalized = trimmed.trim_end_matches('/').to_string();
            return Ok(Self::Http(normalized));
        }
        if let Some(rest) = trimmed.strip_prefix("unix://") {
            if rest.is_empty() {
                bail!("--target `unix://` is missing a socket path");
            }
            return Ok(Self::Unix(PathBuf::from(rest)));
        }
        if trimmed.contains("://") {
            bail!("unsupported --target scheme `{trimmed}` (expected http://, https://, unix://, or socket path)");
        }
        Ok(Self::Unix(PathBuf::from(trimmed)))
    }
}

/// CLI options for `alex-mcp serve`.
#[derive(Debug, Clone)]
pub struct ServeOptions {
    pub target: InspectTarget,
    pub bearer_token: Option<String>,
}

pub fn parse_serve_args(args: &[String]) -> Result<ServeOptions> {
    let mut target_raw: Option<String> = None;
    let mut token_env: Option<String> = None;
    let mut token_file: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let next = |idx: &mut usize, f: &str| -> Result<String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .with_context(|| format!("{f} requires a value"))
        };
        match flag {
            "--target" => target_raw = Some(next(&mut i, flag)?),
            "--token-env" => token_env = Some(next(&mut i, flag)?),
            "--token-file" => token_file = Some(PathBuf::from(next(&mut i, flag)?)),
            "--stdio" => {} // accepted as explicit no-op since stdio is the default transport
            other if other.starts_with("--") => {
                bail!("unknown flag `{other}` for `alex-mcp serve`");
            }
            other => {
                if target_raw.is_none() {
                    target_raw = Some(other.to_string());
                } else {
                    bail!("unexpected positional argument `{other}` for `alex-mcp serve`");
                }
            }
        }
        i += 1;
    }

    if token_env.is_some() && token_file.is_some() {
        bail!("--token-env and --token-file are mutually exclusive");
    }

    let target = InspectTarget::parse(
        target_raw
            .as_deref()
            .ok_or_else(|| {
                anyhow!(
                    "usage: alex-mcp serve --target <unix-sock | http(s)-url> [--token-env VAR | --token-file PATH]"
                )
            })?,
    )?;

    let bearer_token = resolve_inspect_token(token_env.as_deref(), token_file.as_deref())?;

    Ok(ServeOptions {
        target,
        bearer_token,
    })
}

pub fn resolve_inspect_token(
    token_env: Option<&str>,
    token_file: Option<&Path>,
) -> Result<Option<String>> {
    if let Some(var) = token_env {
        let val = std::env::var(var)
            .with_context(|| format!("inspect token env var `{var}` is not set"))?;
        let trimmed = val.trim().to_string();
        if trimmed.is_empty() {
            bail!("inspect token env var `{var}` is empty");
        }
        return Ok(Some(trimmed));
    }
    if let Some(path) = token_file {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("reading inspect token file `{}`", path.display()))?;
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            bail!("inspect token file `{}` is empty", path.display());
        }
        return Ok(Some(trimmed));
    }
    // Optional ambient fallback if neither flag was explicitly supplied.
    if let Ok(val) = std::env::var("ALEX_INSPECT_TOKEN") {
        let trimmed = val.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(Some(trimmed));
        }
    }
    Ok(None)
}

/// Read-only HTTP/UDS client talking to `alex-serve`'s `/_alex/inspect/*` endpoints.
#[derive(Clone)]
pub struct InspectClient {
    target: InspectTarget,
    bearer_token: Option<String>,
    http: Option<reqwest::Client>,
}

impl InspectClient {
    pub fn new(target: InspectTarget, bearer_token: Option<String>) -> Result<Self> {
        let http = match &target {
            InspectTarget::Http(_) => {
                Some(build_alex_http_client(HTTP_CONNECT_TIMEOUT, HTTP_REQUEST_TIMEOUT)?)
            }
            InspectTarget::Unix(_) => None,
        };
        Ok(Self {
            target,
            bearer_token,
            http,
        })
    }

    /// Perform a read-only `GET` request against `<path_and_query>`, returning `(http_status, json_body)`.
    pub async fn get_json(&self, path_and_query: &str) -> Result<(u16, Value)> {
        if !path_and_query.starts_with('/') {
            bail!("inspect request path must start with `/`, got `{path_and_query}`");
        }
        match &self.target {
            InspectTarget::Http(base) => self.get_json_http(base, path_and_query).await,
            InspectTarget::Unix(sock) => self.get_json_unix(sock, path_and_query).await,
        }
    }

    async fn get_json_http(&self, base_url: &str, path_and_query: &str) -> Result<(u16, Value)> {
        let http = self
            .http
            .as_ref()
            .ok_or_else(|| anyhow!("HTTP client not initialized"))?;
        let url = format!("{base_url}{path_and_query}");
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        if let Some(tok) = &self.bearer_token {
            let val = HeaderValue::from_str(&format!("Bearer {tok}"))
                .context("encoding inspect Bearer token header")?;
            headers.insert(AUTHORIZATION, val);
        }
        let resp = http
            .get(&url)
            .headers(headers)
            .send()
            .await
            .with_context(|| format!("GET {url}"))?;
        let status = resp.status().as_u16();
        let text = resp
            .text()
            .await
            .with_context(|| format!("reading response body from {url}"))?;
        let body = serde_json::from_str::<Value>(&text).unwrap_or_else(|_| {
            json!({
                "ok": (200..300).contains(&status),
                "http_status": status,
                "raw": text,
            })
        });
        Ok((status, body))
    }

    #[cfg(unix)]
    async fn get_json_unix(&self, sock_path: &Path, path_and_query: &str) -> Result<(u16, Value)> {
        use tokio::io::AsyncReadExt;
        use tokio::net::UnixStream;

        let mut stream = tokio::time::timeout(HTTP_CONNECT_TIMEOUT, UnixStream::connect(sock_path))
            .await
            .with_context(|| format!("timed out connecting to UDS `{}`", sock_path.display()))?
            .with_context(|| format!("connecting to UDS `{}`", sock_path.display()))?;

        let mut req = format!(
            "GET {path_and_query} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nConnection: close\r\n"
        );
        if let Some(tok) = &self.bearer_token {
            // Reject CR/LF in token to prevent HTTP header injection.
            if tok.contains('\r') || tok.contains('\n') {
                bail!("inspect token contains illegal CR/LF characters");
            }
            let _ = write!(req, "Authorization: Bearer {tok}\r\n");
        }
        req.push_str("\r\n");

        tokio::time::timeout(HTTP_REQUEST_TIMEOUT, stream.write_all(req.as_bytes()))
            .await
            .context("timed out writing UDS HTTP request")?
            .context("writing UDS HTTP request")?;
        let _ = stream.shutdown().await;

        let mut raw = Vec::new();
        let mut buf = [0u8; 8192];
        tokio::time::timeout(HTTP_REQUEST_TIMEOUT, async {
            loop {
                let n = stream
                    .read(&mut buf)
                    .await
                    .context("reading UDS HTTP response")?;
                if n == 0 {
                    break;
                }
                if raw.len().saturating_add(n) > MAX_UDS_RESPONSE_BYTES {
                    bail!("UDS HTTP response exceeded {MAX_UDS_RESPONSE_BYTES} bytes");
                }
                raw.extend_from_slice(&buf[..n]);
            }
            Ok::<(), anyhow::Error>(())
        })
        .await
        .context("timed out reading UDS HTTP response")??;

        parse_raw_http_response(&raw)
    }

    #[cfg(not(unix))]
    async fn get_json_unix(&self, _sock_path: &Path, _path_and_query: &str) -> Result<(u16, Value)> {
        bail!("Unix domain socket targets are only supported on Unix platforms");
    }
}

#[cfg(unix)]
fn parse_raw_http_response(raw: &[u8]) -> Result<(u16, Value)> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("malformed HTTP response over UDS (missing header terminator)"))?;
    let head = std::str::from_utf8(&raw[..header_end])
        .context("non-UTF-8 HTTP response headers over UDS")?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| anyhow!("empty HTTP status line over UDS"))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| anyhow!("missing HTTP status code in `{status_line}`"))?
        .parse()
        .with_context(|| format!("invalid HTTP status code in `{status_line}`"))?;

    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().ok();
            }
        }
    }

    let body_slice = &raw[header_end + 4..];
    let body_bytes = if is_chunked {
        decode_chunked_body(body_slice)?
    } else if let Some(len) = content_length {
        body_slice[..len.min(body_slice.len())].to_vec()
    } else {
        body_slice.to_vec()
    };

    let text = String::from_utf8_lossy(&body_bytes);
    let body = serde_json::from_str::<Value>(&text).unwrap_or_else(|_| {
        json!({
            "ok": (200..300).contains(&status),
            "http_status": status,
            "raw": text.into_owned(),
        })
    });
    Ok((status, body))
}

#[cfg(unix)]
fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(crlf) = input.windows(2).position(|w| w == b"\r\n") {
        let size_str = std::str::from_utf8(&input[..crlf])
            .context("invalid chunked size line")?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .with_context(|| format!("invalid hex chunk size `{size_str}`"))?;
        input = &input[crlf + 2..];
        if size == 0 {
            break;
        }
        if input.len() < size {
            bail!("truncated chunked HTTP body over UDS");
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size..];
        if input.starts_with(b"\r\n") {
            input = &input[2..];
        }
    }
    Ok(out)
}

/// Entrypoint for `alex-mcp serve ...`.
pub async fn run_serve(args: &[String]) -> Result<()> {
    let opts = parse_serve_args(args)?;
    let client = InspectClient::new(opts.target, opts.bearer_token)?;
    let stdin = tokio::io::stdin();
    let stdout = tokio::io::stdout();
    serve_stdio_io(stdin, stdout, &client).await
}

/// Exact 5 read-only MCP tool descriptors returned by `tools/list`.
pub fn inspect_tool_descriptors() -> Value {
    let read_only = json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    });
    json!([
        {
            "name": "alex_status",
            "description": "Read-only instance metadata, active repo/ HEAD SHA, refs/alex/good, model, scoped flight-recorder summary, and plugin status.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": read_only
        },
        {
            "name": "repo_inspect",
            "description": "Safe read-only git inspection of $ALEX_DIR/repo/ (log, show, or diff) with strict path and revision validation.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["log", "show", "diff"],
                        "description": "Read-only git operation: `log`, `show`, or `diff`."
                    },
                    "rev": {
                        "type": "string",
                        "description": "Optional git revision or range (e.g. `HEAD`, `refs/alex/good`, `HEAD~1..HEAD`)."
                    },
                    "path": {
                        "type": "string",
                        "description": "Optional repo-relative file or directory path (e.g. `SOUL.md`)."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 100,
                        "description": "Optional max commit count for `log` (default 20, max 100)."
                    }
                },
                "required": ["action"],
                "additionalProperties": false
            },
            "annotations": read_only
        },
        {
            "name": "task_inspect",
            "description": "Read-only bounded, paginated task and job inspection.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": {
                        "type": "string",
                        "description": "Optional exact task/job ID to fetch."
                    },
                    "state": {
                        "type": "string",
                        "description": "Optional task state filter (`queued`, `waiting`, `running`, `succeeded`, `failed`, `cancelled`, `active`, `terminal`)."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 100,
                        "description": "Optional maximum number of tasks to return (default 20, max 100)."
                    }
                },
                "additionalProperties": false
            },
            "annotations": read_only
        },
        {
            "name": "trace_query",
            "description": "Query agent-readable (`train` / `dev*`) trace episodes with deterministic hash-seeded failure-first sampling.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "harness_commit": {
                        "type": "string",
                        "description": "Filter by repo/ harness commit SHA."
                    },
                    "model": {
                        "type": "string",
                        "description": "Filter by model identifier."
                    },
                    "split": {
                        "type": "string",
                        "description": "Filter by split (only `train` and `dev*` are permitted; protected splits return 403)."
                    },
                    "provenance": {
                        "type": "string",
                        "description": "Filter by provenance (`user`, `trainer`, `benchmark`, `self`)."
                    },
                    "verdict": {
                        "type": "string",
                        "description": "Filter by independent evaluator verdict (`pass`, `fail`, `inconclusive`, `unverified`)."
                    },
                    "seed": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Deterministic sampling seed for reproducible failure-first ordering."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 100,
                        "description": "Maximum episodes to return (default 20, max 100)."
                    }
                },
                "additionalProperties": false
            },
            "annotations": read_only
        },
        {
            "name": "trace_episode",
            "description": "Fetch one redacted agent-readable episode with its ordered trajectory, media references, and independent evaluator outcomes.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "episode_id": {
                        "type": "string",
                        "description": "Opaque episode identifier returned by `trace_query`."
                    }
                },
                "required": ["episode_id"],
                "additionalProperties": false
            },
            "annotations": read_only
        }
    ])
}

/// Run the line-delimited JSON-RPC 2.0 MCP server loop over arbitrary async `reader`/`writer`.
pub async fn serve_stdio_io<R, W>(reader: R, mut writer: W, client: &InspectClient) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut lines = BufReader::new(reader).lines();

    while let Some(line) = lines.next_line().await.context("reading MCP stdin")? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("parse error: {e}") }
                });
                write_rpc_line(&mut writer, &err).await?;
                continue;
            }
        };

        // JSON-RPC notifications have no `id`; handle silently with no response.
        let Some(id) = req.get("id").cloned() else {
            continue;
        };

        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        let resp = match method {
            "initialize" => {
                let proto = params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .filter(|v| !v.trim().is_empty())
                    .unwrap_or(DEFAULT_PROTOCOL_VERSION);
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": proto,
                        "capabilities": {
                            "tools": { "listChanged": false }
                        },
                        "serverInfo": {
                            "name": "alex-mcp",
                            "version": env!("CARGO_PKG_VERSION")
                        },
                        "instructions": "Read-only Alex inspection control plane (5 tools, zero mutation authority)."
                    }
                })
            }
            "ping" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {}
            }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": inspect_tool_descriptors()
                }
            }),
            "tools/call" => handle_tools_call(id, &params, client).await,
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32601,
                    "message": format!("method `{method}` not supported by read-only alex-mcp server")
                }
            }),
        };

        write_rpc_line(&mut writer, &resp).await?;
    }

    Ok(())
}

async fn write_rpc_line<W: AsyncWrite + Unpin>(writer: &mut W, msg: &Value) -> Result<()> {
    let mut bytes = serde_json::to_vec(msg).context("serializing MCP JSON-RPC response")?;
    bytes.push(b'\n');
    writer
        .write_all(&bytes)
        .await
        .context("writing MCP JSON-RPC response")?;
    writer.flush().await.context("flushing MCP stdout")?;
    Ok(())
}

async fn handle_tools_call(id: Value, params: &Value, client: &InspectClient) -> Value {
    let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
        return json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32602, "message": "missing required `params.name`" }
        });
    };
    let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
    if !args.is_object() {
        return json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32602, "message": "`params.arguments` must be a JSON object" }
        });
    }

    let path_and_query = match build_inspect_request_path(tool_name, &args) {
        Ok(p) => p,
        Err(msg) => {
            return json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32602, "message": msg }
            });
        }
    };

    match client.get_json(&path_and_query).await {
        Ok((status, body)) => {
            let is_error = !(200..300).contains(&status);
            let payload = if is_error {
                json!({
                    "ok": false,
                    "http_status": status,
                    "response": body,
                })
            } else {
                body
            };
            let text = serde_json::to_string_pretty(&payload)
                .unwrap_or_else(|_| payload.to_string());
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{ "type": "text", "text": text }],
                    "isError": is_error
                }
            })
        }
        Err(err) => {
            let text = serde_json::to_string_pretty(&json!({
                "ok": false,
                "error": format!("{err:#}")
            }))
            .unwrap_or_else(|_| format!("{err:#}"));
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{ "type": "text", "text": text }],
                    "isError": true
                }
            })
        }
    }
}

fn build_inspect_request_path(tool_name: &str, args: &Value) -> std::result::Result<String, String> {
    let obj = args
        .as_object()
        .ok_or_else(|| "tool arguments must be a JSON object".to_string())?;

    match tool_name {
        "alex_status" => {
            reject_unknown_keys(obj, &[])?;
            Ok("/_alex/inspect/status".to_string())
        }
        "repo_inspect" => {
            reject_unknown_keys(obj, &["action", "rev", "path", "limit"])?;
            let action = obj
                .get("action")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| matches!(*s, "log" | "show" | "diff"))
                .ok_or_else(|| {
                    "`repo_inspect` requires `action` to be one of `log`, `show`, `diff`"
                        .to_string()
                })?;
            let mut qp: Vec<(&str, String)> = vec![("action", action.to_string())];
            push_opt_str(&mut qp, obj, "rev")?;
            push_opt_str(&mut qp, obj, "path")?;
            push_opt_u64(&mut qp, obj, "limit")?;
            Ok(build_query_url("/_alex/inspect/repo", &qp))
        }
        "task_inspect" => {
            reject_unknown_keys(obj, &["id", "state", "limit"])?;
            let mut qp: Vec<(&str, String)> = Vec::new();
            push_opt_str(&mut qp, obj, "id")?;
            push_opt_str(&mut qp, obj, "state")?;
            push_opt_u64(&mut qp, obj, "limit")?;
            Ok(build_query_url("/_alex/inspect/tasks", &qp))
        }
        "trace_query" => {
            reject_unknown_keys(
                obj,
                &[
                    "harness_commit",
                    "model",
                    "split",
                    "provenance",
                    "verdict",
                    "seed",
                    "limit",
                ],
            )?;
            let mut qp: Vec<(&str, String)> = Vec::new();
            push_opt_str(&mut qp, obj, "harness_commit")?;
            push_opt_str(&mut qp, obj, "model")?;
            push_opt_str(&mut qp, obj, "split")?;
            push_opt_str(&mut qp, obj, "provenance")?;
            push_opt_str(&mut qp, obj, "verdict")?;
            push_opt_u64(&mut qp, obj, "seed")?;
            push_opt_u64(&mut qp, obj, "limit")?;
            Ok(build_query_url("/_alex/inspect/traces", &qp))
        }
        "trace_episode" => {
            reject_unknown_keys(obj, &["episode_id"])?;
            let ep_id = obj
                .get("episode_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "`trace_episode` requires non-empty `episode_id`".to_string())?;
            Ok(format!("/_alex/inspect/traces/{}", percent_encode(ep_id)))
        }
        other => Err(format!(
            "unknown tool `{other}` (read-only server exposes only: {})",
            INSPECT_TOOL_NAMES.join(", ")
        )),
    }
}

fn reject_unknown_keys(
    obj: &serde_json::Map<String, Value>,
    allowed: &[&str],
) -> std::result::Result<(), String> {
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(format!("unknown argument `{k}`"));
        }
    }
    Ok(())
}

fn push_opt_str(
    qp: &mut Vec<(&'static str, String)>,
    obj: &serde_json::Map<String, Value>,
    key: &'static str,
) -> std::result::Result<(), String> {
    if let Some(v) = obj.get(key)
        && !v.is_null()
    {
        let s = v
            .as_str()
            .ok_or_else(|| format!("argument `{key}` must be a string"))?;
        if !s.is_empty() {
            qp.push((key, s.to_string()));
        }
    }
    Ok(())
}

fn push_opt_u64(
    qp: &mut Vec<(&'static str, String)>,
    obj: &serde_json::Map<String, Value>,
    key: &'static str,
) -> std::result::Result<(), String> {
    if let Some(v) = obj.get(key)
        && !v.is_null()
    {
        let n = v
            .as_u64()
            .ok_or_else(|| format!("argument `{key}` must be a non-negative integer"))?;
        qp.push((key, n.to_string()));
    }
    Ok(())
}

fn build_query_url(base_path: &str, params: &[(&str, String)]) -> String {
    if params.is_empty() {
        return base_path.to_string();
    }
    let mut out = String::from(base_path);
    out.push('?');
    for (idx, (k, v)) in params.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(&percent_encode(v));
    }
    out
}

fn percent_encode(raw: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio::net::TcpListener;
    use tokio::sync::Mutex as AsyncMutex;

    fn mock_route_response(
        req_line: &str,
        got_auth: &str,
        expected_auth: &str,
    ) -> (u16, Value) {
        if got_auth != expected_auth {
            return (401, json!({ "ok": false, "error": "unauthorized" }));
        }
        let target = req_line.split_whitespace().nth(1).unwrap_or("");
        if target == "/_alex/inspect/status" {
            (
                200,
                json!({
                    "ok": true,
                    "schema": "alex.inspect.v1",
                    "instance_id": "inst-mock",
                    "repo": { "head_sha": "1111111111111111111111111111111111111111" }
                }),
            )
        } else if target.starts_with("/_alex/inspect/repo?") {
            (
                200,
                json!({
                    "ok": true,
                    "action": "show",
                    "query": target,
                    "content": "# Alex\nSOUL content\n"
                }),
            )
        } else if target.starts_with("/_alex/inspect/tasks") {
            (
                200,
                json!({
                    "ok": true,
                    "query": target,
                    "tasks": [{ "id": "job-42", "status": "running" }]
                }),
            )
        } else if target.starts_with("/_alex/inspect/traces?") || target == "/_alex/inspect/traces"
        {
            if target.contains("split=holdout") {
                (
                    403,
                    json!({ "ok": false, "error": "forbidden: holdout split denied" }),
                )
            } else {
                (
                    200,
                    json!({
                        "ok": true,
                        "query": target,
                        "episodes": [{ "episode_id": "ep-dev-1", "split": "dev_v1", "verdict": "fail" }]
                    }),
                )
            }
        } else if target == "/_alex/inspect/traces/ep-dev-1" {
            (
                200,
                json!({
                    "ok": true,
                    "episode_id": "ep-dev-1",
                    "redacted": true,
                    "steps": [{ "seq": 1, "kind": "action" }],
                    "outcomes": [{ "verdict": "fail" }]
                }),
            )
        } else {
            (404, json!({ "ok": false, "error": format!("not found: {target}") }))
        }
    }

    async fn send_and_recv(
        writer: &mut tokio::io::DuplexStream,
        reader: &mut BufReader<tokio::io::DuplexStream>,
        msg: &Value,
    ) -> Value {
        let mut line = serde_json::to_string(msg).unwrap();
        line.push('\n');
        writer.write_all(line.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();
        let mut resp_line = String::new();
        reader.read_line(&mut resp_line).await.unwrap();
        serde_json::from_str(&resp_line).unwrap()
    }

    async fn exercise_all_five_mcp_tools(client: InspectClient) {
        let (mut client_tx, server_rx) = duplex(64 * 1024);
        let (server_tx, client_rx) = duplex(64 * 1024);

        let server_task = tokio::spawn(async move {
            serve_stdio_io(server_rx, server_tx, &client).await.unwrap();
        });

        let mut reader = BufReader::new(client_rx);

        // 1. MCP initialize
        let init_resp = send_and_recv(
            &mut client_tx,
            &mut reader,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": { "name": "test-client", "version": "1.0" }
                }
            }),
        )
        .await;
        assert_eq!(init_resp["id"], json!(1));
        assert_eq!(init_resp["result"]["protocolVersion"], json!("2025-11-25"));
        assert_eq!(init_resp["result"]["serverInfo"]["name"], json!("alex-mcp"));

        // Send notifications/initialized (no response expected).
        client_tx
            .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
            .await
            .unwrap();
        client_tx.flush().await.unwrap();

        // 2. MCP tools/list -> assert EXACTLY 5 read-only tools!
        let list_resp = send_and_recv(
            &mut client_tx,
            &mut reader,
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list",
                "params": {}
            }),
        )
        .await;
        let tools = list_resp["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 5, "must expose exactly 5 read-only tools");
        let names: Vec<&str> = tools
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, INSPECT_TOOL_NAMES);
        for t in tools {
            assert_eq!(t["annotations"]["readOnlyHint"], json!(true));
            assert_eq!(t["annotations"]["destructiveHint"], json!(false));
        }

        // 3. tools/call -> alex_status
        let r_status = send_and_recv(
            &mut client_tx,
            &mut reader,
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "alex_status", "arguments": {} }
            }),
        )
        .await;
        assert_eq!(r_status["result"]["isError"], json!(false));
        let status_body: Value =
            serde_json::from_str(r_status["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(status_body["instance_id"], json!("inst-mock"));

        // 4. tools/call -> repo_inspect
        let r_repo = send_and_recv(
            &mut client_tx,
            &mut reader,
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "repo_inspect",
                    "arguments": { "action": "show", "rev": "HEAD", "path": "SOUL.md" }
                }
            }),
        )
        .await;
        assert_eq!(r_repo["result"]["isError"], json!(false));
        let repo_body: Value =
            serde_json::from_str(r_repo["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert!(repo_body["content"].as_str().unwrap().contains("SOUL content"));

        // 5. tools/call -> task_inspect
        let r_task = send_and_recv(
            &mut client_tx,
            &mut reader,
            &json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "task_inspect",
                    "arguments": { "state": "running", "limit": 5 }
                }
            }),
        )
        .await;
        assert_eq!(r_task["result"]["isError"], json!(false));
        let task_body: Value =
            serde_json::from_str(r_task["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(task_body["tasks"][0]["id"], json!("job-42"));

        // 6. tools/call -> trace_query (allowed split)
        let r_tq = send_and_recv(
            &mut client_tx,
            &mut reader,
            &json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "trace_query",
                    "arguments": {
                        "harness_commit": "abc123",
                        "model": "qwen4",
                        "split": "dev_v1",
                        "provenance": "benchmark",
                        "verdict": "fail",
                        "seed": 7,
                        "limit": 10
                    }
                }
            }),
        )
        .await;
        assert_eq!(r_tq["result"]["isError"], json!(false));
        let tq_body: Value =
            serde_json::from_str(r_tq["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(tq_body["episodes"][0]["episode_id"], json!("ep-dev-1"));

        // 7. tools/call -> trace_episode
        let r_te = send_and_recv(
            &mut client_tx,
            &mut reader,
            &json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "trace_episode",
                    "arguments": { "episode_id": "ep-dev-1" }
                }
            }),
        )
        .await;
        assert_eq!(r_te["result"]["isError"], json!(false));
        let te_body: Value =
            serde_json::from_str(r_te["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(te_body["episode_id"], json!("ep-dev-1"));
        assert_eq!(te_body["redacted"], json!(true));
        assert_eq!(te_body["outcomes"][0]["verdict"], json!("fail"));

        // 8. Forbidden split surfaces cleanly as `isError: true` with HTTP 403.
        let r_403 = send_and_recv(
            &mut client_tx,
            &mut reader,
            &json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {
                    "name": "trace_query",
                    "arguments": { "split": "holdout" }
                }
            }),
        )
        .await;
        assert_eq!(r_403["result"]["isError"], json!(true));
        assert!(
            r_403["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("403")
        );

        // 9. Unknown / mutation tool rejected with JSON-RPC -32602.
        let r_bad = send_and_recv(
            &mut client_tx,
            &mut reader,
            &json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {
                    "name": "repo_commit_edit",
                    "arguments": {}
                }
            }),
        )
        .await;
        assert_eq!(r_bad["error"]["code"], json!(-32602));

        drop(client_tx);
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn stdio_mcp_e2e_over_http_target() {
        let token = format!("alex_ins_{}", "11".repeat(32));
        let expected_auth = format!("Bearer {token}");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_requests: Arc<AsyncMutex<Vec<String>>> = Arc::new(AsyncMutex::new(Vec::new()));
        let seen_clone = Arc::clone(&seen_requests);
        let auth_clone = expected_auth.clone();

        let mock_http = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let seen = Arc::clone(&seen_clone);
                let exp = auth_clone.clone();
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut tmp = [0u8; 4096];
                    loop {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        raw.extend_from_slice(&tmp[..n]);
                        if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let head = String::from_utf8_lossy(&raw).to_string();
                    let mut lines = head.lines();
                    let req_line = lines.next().unwrap_or("").to_string();
                    seen.lock().await.push(req_line.clone());
                    let mut got_auth = String::new();
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':')
                            && k.eq_ignore_ascii_case("authorization")
                        {
                            got_auth = v.trim().to_string();
                        }
                    }
                    let (code, body) = mock_route_response(&req_line, &got_auth, &exp);
                    let body_str = body.to_string();
                    let resp = format!(
                        "HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
                        body_str.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let client = InspectClient::new(
            InspectTarget::parse(&format!("http://{addr}")).unwrap(),
            Some(token.to_string()),
        )
        .unwrap();
        exercise_all_five_mcp_tools(client).await;

        assert!(seen_requests.lock().await.len() >= 6);
        mock_http.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stdio_mcp_e2e_over_unix_socket_target() {
        use tokio::net::UnixListener;

        let token = format!("alex_ins_{}", "22".repeat(32));
        let expected_auth = format!("Bearer {token}");
        let sock_path = PathBuf::from(format!("/tmp/ax-mcp-{}.sock", std::process::id()));
        let _ = fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).unwrap();
        let auth_clone = expected_auth.clone();

        let mock_uds = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let exp = auth_clone.clone();
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut tmp = [0u8; 4096];
                    loop {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        raw.extend_from_slice(&tmp[..n]);
                        if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let head = String::from_utf8_lossy(&raw).to_string();
                    let mut lines = head.lines();
                    let req_line = lines.next().unwrap_or("").to_string();
                    let mut got_auth = String::new();
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':')
                            && k.eq_ignore_ascii_case("authorization")
                        {
                            got_auth = v.trim().to_string();
                        }
                    }
                    let (code, body) = mock_route_response(&req_line, &got_auth, &exp);
                    let body_str = body.to_string();
                    let resp = format!(
                        "HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
                        body_str.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let target_uri = format!("unix://{}", sock_path.display());
        let client = InspectClient::new(
            InspectTarget::parse(&target_uri).unwrap(),
            Some(token.to_string()),
        )
        .unwrap();
        exercise_all_five_mcp_tools(client).await;

        mock_uds.abort();
        let _ = fs::remove_file(&sock_path);
    }

    #[test]
    fn target_and_token_cli_parsing() {
        assert_eq!(
            InspectTarget::parse("http://alex-hands.localhost:18088/").unwrap(),
            InspectTarget::Http("http://alex-hands.localhost:18088".to_string())
        );
        assert_eq!(
            InspectTarget::parse("unix:///alex/runtime/daemon/control.sock").unwrap(),
            InspectTarget::Unix(PathBuf::from("/alex/runtime/daemon/control.sock"))
        );
        assert_eq!(
            InspectTarget::parse("/alex/runtime/daemon/control.sock").unwrap(),
            InspectTarget::Unix(PathBuf::from("/alex/runtime/daemon/control.sock"))
        );
        assert!(InspectTarget::parse("ftp://bad").is_err());

        let tok_file = std::env::temp_dir().join(format!(
            "alex-mcp-tokfile-{}.txt",
            std::process::id()
        ));
        fs::write(&tok_file, "  alex_ins_filetoken123  \n").unwrap();
        let opts = parse_serve_args(&[
            "--target".into(),
            "http://127.0.0.1:18088".into(),
            "--token-file".into(),
            tok_file.to_string_lossy().into_owned(),
        ])
        .unwrap();
        assert_eq!(opts.bearer_token.as_deref(), Some("alex_ins_filetoken123"));
        let _ = fs::remove_file(&tok_file);

        // Mutually exclusive flags rejected.
        assert!(
            parse_serve_args(&[
                "--target".into(),
                "http://127.0.0.1:18088".into(),
                "--token-env".into(),
                "FOO".into(),
                "--token-file".into(),
                "/tmp/x".into(),
            ])
            .is_err()
        );
    }
}
