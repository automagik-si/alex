//! OpenAI-compatible HTTP/1.1 server for Alex Router v1 (`GET /healthz`, `GET /v1/models`,
//! `POST /v1/chat/completions`) with bounded concurrency, body size cap, and `X-Alex-*` headers.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::cascade::{AlexRouterRuntime, validate_request_n};

pub const MAX_HTTP_BODY_BYTES: usize = 8 * 1024 * 1024; // 8 MiB request cap
pub const MAX_CONCURRENT_HTTP_CONNS: usize = 128;
pub const HTTP_READ_TIMEOUT_SECS: u64 = 30;
pub const HTTP_WRITE_TIMEOUT_SECS: u64 = 30;
const OVERLOAD_WRITE_TIMEOUT_SECS: u64 = 5;
const MAX_OVERLOAD_RESPONSES: usize = 64;

pub struct RouterHttpServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    runtime: Arc<AlexRouterRuntime>,
    write_timeout: Duration,
    max_concurrent_conns: usize,
}

impl RouterHttpServer {
    pub async fn bind(bind_addr: &str, runtime: Arc<AlexRouterRuntime>) -> Result<Self> {
        let listener = TcpListener::bind(bind_addr)
            .await
            .with_context(|| format!("binding alex-router HTTP server on {bind_addr}"))?;
        let local_addr = listener.local_addr()?;
        if runtime.allow_request_verifier_cmd() && !local_addr.ip().is_loopback() {
            bail!(
                "refusing `--allow-request-verifier-cmd` on non-loopback bind address {local_addr} (loopback only, fail-closed)"
            );
        }
        Ok(Self {
            listener,
            local_addr,
            runtime,
            write_timeout: Duration::from_secs(HTTP_WRITE_TIMEOUT_SECS),
            max_concurrent_conns: MAX_CONCURRENT_HTTP_CONNS,
        })
    }

    /// Override the downstream response socket write timeout (defaults to `HTTP_WRITE_TIMEOUT_SECS`).
    pub fn with_write_timeout(mut self, timeout: Duration) -> Self {
        self.write_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    /// Override the concurrent connection permit limit (defaults to `MAX_CONCURRENT_HTTP_CONNS`).
    pub fn with_max_concurrent_conns(mut self, max_conns: usize) -> Self {
        self.max_concurrent_conns = max_conns.max(1);
        self
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn serve(self) -> Result<()> {
        let sem = Arc::new(Semaphore::new(self.max_concurrent_conns));
        let overload_sem = Arc::new(Semaphore::new(MAX_OVERLOAD_RESPONSES));
        let write_timeout = self.write_timeout;
        let overload_timeout = write_timeout.min(Duration::from_secs(OVERLOAD_WRITE_TIMEOUT_SECS));
        loop {
            let (stream, _) = self.listener.accept().await?;
            let permit = match Arc::clone(&sem).try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    if let Ok(overload_permit) = Arc::clone(&overload_sem).try_acquire_owned() {
                        tokio::spawn(async move {
                            let _overload_permit = overload_permit;
                            let mut s = stream;
                            let _ = write_json_response(
                                &mut s,
                                503,
                                &[],
                                &json!({"error": {"message": "router busy", "type": "server_overload"}}),
                                overload_timeout,
                            )
                            .await;
                            let _ = tokio::time::timeout(overload_timeout, s.shutdown()).await;
                            // Non-blocking drain of already-queued request bytes so the kernel
                            // closes with FIN rather than TCP RST before the client reads 503.
                            let mut discard = [0u8; 4096];
                            for _ in 0..16 {
                                match s.try_read(&mut discard) {
                                    Ok(0) | Err(_) => break,
                                    Ok(_) => continue,
                                }
                            }
                        });
                    }
                    continue;
                }
            };
            let rt = Arc::clone(&self.runtime);
            tokio::spawn(async move {
                let _permit = permit;
                let _ = handle_connection(stream, rt, write_timeout).await;
            });
        }
    }
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

async fn handle_connection(
    mut stream: TcpStream,
    runtime: Arc<AlexRouterRuntime>,
    write_timeout: Duration,
) -> Result<()> {
    let read_res = tokio::time::timeout(
        Duration::from_secs(HTTP_READ_TIMEOUT_SECS),
        read_http_request(&mut stream),
    )
    .await;
    let req = match read_res {
        Ok(Ok(r)) => r,
        Err(_) => {
            let _ = write_json_response(
                &mut stream,
                408,
                &[],
                &json!({"error": {"message": "request read timeout", "type": "timeout_error"}}),
                write_timeout,
            )
            .await;
            return Ok(());
        }
        Ok(Err(HttpReadError::PayloadTooLarge)) => {
            write_json_response(
                &mut stream,
                413,
                &[],
                &json!({"error": {"message": "payload too large", "type": "invalid_request_error"}}),
                write_timeout,
            )
            .await?;
            return Ok(());
        }
        Ok(Err(HttpReadError::BadRequest(msg))) => {
            write_json_response(
                &mut stream,
                400,
                &[],
                &json!({"error": {"message": msg, "type": "invalid_request_error"}}),
                write_timeout,
            )
            .await?;
            return Ok(());
        }
    };

    let cfg = runtime.config();
    let cfg_sha = runtime.config_sha256();
    let path_only = req.path.split('?').next().unwrap_or(req.path.as_str());
    match (req.method.as_str(), path_only) {
        ("GET", "/healthz") => {
            write_json_response(
                &mut stream,
                200,
                &[("X-Alex-Router-Config-Sha256", cfg_sha)],
                &json!({
                    "ok": true,
                    "schema_version": cfg.schema_version,
                    "arm_id": cfg.arm_id,
                    "config_sha256": cfg_sha,
                    "primary_model": cfg.primary_engine.model,
                    "k": cfg.primary_engine.k,
                    "eq4_token_alpha": cfg.primary_engine.eq4_token_alpha,
                    "mtp_spec_decode": cfg.primary_engine.mtp_spec_decode,
                    "effort_router_enabled": cfg.effort_router.enabled,
                    "spin_loop_enabled": cfg.spin_loop.enabled,
                    "cascade_enabled": cfg.cascade.enabled,
                    "receipt_log_failures": runtime.receipt_log_failures(),
                }),
                write_timeout,
            )
            .await?;
        }
        ("GET", "/v1/models") => {
            let mut data = vec![json!({
                "id": cfg.primary_engine.model,
                "object": "model",
                "owned_by": "alex-router",
                "arm_id": cfg.arm_id,
            })];
            if let Some(heavy) = &cfg.heavy_engine {
                data.push(json!({
                    "id": heavy.model,
                    "object": "model",
                    "owned_by": "alex-router-heavy",
                    "arm_id": cfg.arm_id,
                }));
            }
            write_json_response(
                &mut stream,
                200,
                &[("X-Alex-Router-Config-Sha256", cfg_sha)],
                &json!({"object": "list", "data": data}),
                write_timeout,
            )
            .await?;
        }
        ("POST", "/v1/chat/completions") => {
            let payload: Value = match serde_json::from_slice::<Value>(&req.body) {
                Ok(v) if v.is_object() => v,
                Ok(_) => {
                    write_json_response(
                        &mut stream,
                        400,
                        &[],
                        &json!({"error": {"message": "request body must be a JSON object", "type": "invalid_request_error"}}),
                        write_timeout,
                    )
                    .await?;
                    return Ok(());
                }
                Err(e) => {
                    write_json_response(
                        &mut stream,
                        400,
                        &[],
                        &json!({"error": {"message": format!("invalid JSON: {e}"), "type": "invalid_request_error"}}),
                        write_timeout,
                    )
                    .await?;
                    return Ok(());
                }
            };
            if let Err(e) = validate_request_n(&payload) {
                write_json_response(
                    &mut stream,
                    400,
                    &[("X-Alex-Router-Config-Sha256", cfg_sha)],
                    &json!({"error": {"message": format!("{e:#}"), "type": "invalid_request_error"}}),
                    write_timeout,
                )
                .await?;
                return Ok(());
            }
            let header_domain = req.headers.get("x-alex-domain").map(String::as_str);
            let header_effort = req.headers.get("x-alex-effort").map(String::as_str);
            let header_item_id = req.headers.get("x-alex-item-id").map(String::as_str);
            let client_wants_stream = payload
                .get("stream")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let client_wants_stream_usage = payload
                .get("stream_options")
                .and_then(|so| so.get("include_usage"))
                .and_then(Value::as_bool)
                .unwrap_or(false);

            match runtime
                .route_chat_completion(payload, header_domain, header_effort, header_item_id)
                .await
            {
                Ok(done) => {
                    let total_attempts =
                        (done.receipt.local_attempts + done.receipt.heavy_attempts).to_string();
                    let spin_str = if done.receipt.spin_loop_cut {
                        "true"
                    } else {
                        "false"
                    };
                    let esc_str = if done.receipt.escalated {
                        "true"
                    } else {
                        "false"
                    };
                    let extra_headers = [
                        (
                            "X-Alex-Router-Config-Sha256",
                            done.receipt.config_sha256.as_str(),
                        ),
                        ("X-Alex-Effort", done.receipt.final_effort.as_str()),
                        ("X-Alex-Domain", done.receipt.domain.as_str()),
                        ("X-Alex-Backend", done.receipt.backend.as_str()),
                        ("X-Alex-Spin-Loop-Cut", spin_str),
                        ("X-Alex-Cascade-Attempts", total_attempts.as_str()),
                        ("X-Alex-Escalated", esc_str),
                    ];
                    if client_wants_stream {
                        write_sse_completion(
                            &mut stream,
                            &extra_headers,
                            &done.response_json,
                            client_wants_stream_usage,
                            write_timeout,
                        )
                        .await?;
                    } else {
                        write_json_response(
                            &mut stream,
                            200,
                            &extra_headers,
                            &done.response_json,
                            write_timeout,
                        )
                        .await?;
                    }
                }
                Err(e) => {
                    write_json_response(
                        &mut stream,
                        502,
                        &[("X-Alex-Router-Config-Sha256", cfg_sha)],
                        &json!({"error": {"message": format!("{e:#}"), "type": "upstream_error"}}),
                        write_timeout,
                    )
                    .await?;
                }
            }
        }
        ("POST", "/v1/fractal/turn") => {
            let turn_req: crate::fractal::FractalTurnRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    write_json_response(
                        &mut stream,
                        400,
                        &[],
                        &json!({"error": {"message": format!("invalid fractal turn JSON: {e}"), "type": "invalid_request_error"}}),
                        write_timeout,
                    )
                    .await?;
                    return Ok(());
                }
            };
            let header_domain = req.headers.get("x-alex-domain").map(String::as_str);
            let header_effort = req.headers.get("x-alex-effort").map(String::as_str);
            let header_item_id = req.headers.get("x-alex-item-id").map(String::as_str);
            match runtime
                .execute_fractal_turn(turn_req, header_domain, header_effort, header_item_id)
                .await
            {
                Ok(done) => {
                    let stripped_str = match done.voice_pass_tools_stripped {
                        Some(true) => "true",
                        Some(false) => "false",
                        None => "skipped",
                    };
                    let voice_eff = done
                        .voice_effort
                        .map(|e| e.as_str())
                        .unwrap_or("none");
                    let extra_headers = [
                        (
                            "X-Alex-Router-Config-Sha256",
                            done.receipt.config_sha256.as_str(),
                        ),
                        ("X-Alex-Fractal-Action", done.decision.action_name()),
                        ("X-Alex-Voice-Tools-Stripped", stripped_str),
                        ("X-Alex-Decision-Effort", done.decision_effort.as_str()),
                        ("X-Alex-Voice-Effort", voice_eff),
                    ];
                    let body = serde_json::to_value(&done)?;
                    write_json_response(&mut stream, 200, &extra_headers, &body, write_timeout)
                        .await?;
                }
                Err(crate::fractal::FractalTurnError::BadRequest(msg)) => {
                    write_json_response(
                        &mut stream,
                        400,
                        &[("X-Alex-Router-Config-Sha256", cfg_sha)],
                        &json!({"error": {"message": msg, "type": "invalid_request_error"}}),
                        write_timeout,
                    )
                    .await?;
                }
                Err(crate::fractal::FractalTurnError::Upstream(e)) => {
                    write_json_response(
                        &mut stream,
                        502,
                        &[("X-Alex-Router-Config-Sha256", cfg_sha)],
                        &json!({"error": {"message": format!("{e:#}"), "type": "fractal_turn_error"}}),
                        write_timeout,
                    )
                    .await?;
                }
            }
        }
        _ => {
            write_json_response(
                &mut stream,
                404,
                &[],
                &json!({"error": {"message": "not found", "type": "invalid_request_error"}}),
                write_timeout,
            )
            .await?;
        }
    }
    Ok(())
}

enum HttpReadError {
    PayloadTooLarge,
    BadRequest(String),
}

async fn read_http_request(stream: &mut TcpStream) -> std::result::Result<ParsedHttpRequest, HttpReadError> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            return Err(HttpReadError::BadRequest("headers too large".into()));
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| HttpReadError::BadRequest(format!("read error: {e}")))?;
        if n == 0 {
            return Err(HttpReadError::BadRequest("unexpected EOF".into()));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| HttpReadError::BadRequest("non-UTF8 headers".into()))?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| HttpReadError::BadRequest("missing request line".into()))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| HttpReadError::BadRequest("missing HTTP method".into()))?
        .to_string();
    let path = parts
        .next()
        .ok_or_else(|| HttpReadError::BadRequest("missing HTTP path".into()))?
        .to_string();

    let mut headers = HashMap::new();
    let mut parsed_content_len: Option<usize> = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(HttpReadError::BadRequest("malformed header line".into()));
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().to_string();
        if key == "transfer-encoding" {
            return Err(HttpReadError::BadRequest(
                "Transfer-Encoding is not supported".into(),
            ));
        }
        if key == "content-length" {
            let cl = val
                .parse::<usize>()
                .map_err(|_| HttpReadError::BadRequest("invalid Content-Length".into()))?;
            if let Some(prev) = parsed_content_len
                && prev != cl
            {
                return Err(HttpReadError::BadRequest(
                    "conflicting Content-Length headers".into(),
                ));
            }
            if parsed_content_len.is_some() {
                return Err(HttpReadError::BadRequest(
                    "duplicate Content-Length header".into(),
                ));
            }
            parsed_content_len = Some(cl);
        }
        if key == "x-alex-effort" && headers.contains_key("x-alex-effort") {
            return Err(HttpReadError::BadRequest(
                "duplicate X-Alex-Effort header".into(),
            ));
        }
        headers.insert(key, val);
    }

    let content_len = parsed_content_len.unwrap_or(0);
    if content_len > MAX_HTTP_BODY_BYTES {
        return Err(HttpReadError::PayloadTooLarge);
    }

    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| HttpReadError::BadRequest(format!("body read error: {e}")))?;
        if n == 0 {
            return Err(HttpReadError::BadRequest("truncated request body".into()));
        }
        body.extend_from_slice(&tmp[..n]);
        if body.len() > MAX_HTTP_BODY_BYTES {
            return Err(HttpReadError::PayloadTooLarge);
        }
    }
    body.truncate(content_len);

    Ok(ParsedHttpRequest {
        method,
        path,
        headers,
        body,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn current_unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

async fn write_all_with_timeout(
    stream: &mut TcpStream,
    parts: &[&[u8]],
    write_timeout: Duration,
) -> Result<()> {
    tokio::time::timeout(write_timeout, async {
        for part in parts {
            stream.write_all(part).await?;
        }
        stream.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| {
        anyhow::anyhow!(
            "downstream response write timed out after {}ms",
            write_timeout.as_millis()
        )
    })??;
    Ok(())
}

async fn write_json_response(
    stream: &mut TcpStream,
    status: u16,
    extra_headers: &[(&str, &str)],
    body: &Value,
    write_timeout: Duration,
) -> Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let bytes = serde_json::to_vec(body)?;
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        bytes.len()
    );
    for (k, v) in extra_headers {
        if k.contains('\r') || k.contains('\n') || v.contains('\r') || v.contains('\n') {
            bail!("illegal CRLF in response header `{k}`");
        }
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    write_all_with_timeout(stream, &[head.as_bytes(), &bytes], write_timeout).await
}

/// Emit a valid OpenAI `text/event-stream` (`chat.completion.chunk` + optional final usage chunk
/// when `stream_options.include_usage` is requested + `[DONE]`), preserving all `X-Alex-*`
/// response headers, `created` timestamps, tool-call `index` fields, and `alex_receipt`.
async fn write_sse_completion(
    stream: &mut TcpStream,
    extra_headers: &[(&str, &str)],
    completion: &Value,
    include_usage: bool,
    write_timeout: Duration,
) -> Result<()> {
    let mut head = String::from(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nConnection: close\r\n",
    );
    for (k, v) in extra_headers {
        if k.contains('\r') || k.contains('\n') || v.contains('\r') || v.contains('\n') {
            bail!("illegal CRLF in response header `{k}`");
        }
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");

    let id = completion
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("chatcmpl-alex-router");
    let created = completion
        .get("created")
        .and_then(Value::as_u64)
        .unwrap_or_else(current_unix_timestamp);
    let model = completion
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("alex-router");

    let empty_choices = [json!({
        "index": 0,
        "message": { "role": "assistant", "content": "" },
        "finish_reason": "stop"
    })];
    let raw_choices: &[Value] = completion
        .get("choices")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .map(Vec::as_slice)
        .unwrap_or(&empty_choices);

    let mut delta_choices = Vec::with_capacity(raw_choices.len());
    let mut finish_choices = Vec::with_capacity(raw_choices.len());
    for (fallback_idx, choice) in raw_choices.iter().enumerate() {
        let choice_idx = choice
            .get("index")
            .and_then(Value::as_u64)
            .unwrap_or(fallback_idx as u64);
        let msg = choice.get("message").unwrap_or(&Value::Null);
        let finish_reason = choice
            .get("finish_reason")
            .cloned()
            .filter(|v| !v.is_null())
            .unwrap_or_else(|| json!("stop"));

        let mut delta = serde_json::Map::new();
        delta.insert("role".into(), json!("assistant"));
        if let Some(r) = msg.get("reasoning_content") {
            delta.insert("reasoning_content".into(), r.clone());
        }
        if let Some(c) = msg.get("content") {
            delta.insert("content".into(), c.clone());
        }
        if let Some(tcs) = msg.get("tool_calls").and_then(Value::as_array) {
            let indexed_tcs: Vec<Value> = tcs
                .iter()
                .enumerate()
                .map(|(i, tc)| {
                    let mut item = tc.clone();
                    if let Some(obj) = item.as_object_mut()
                        && obj.get("index").and_then(Value::as_u64).is_none()
                    {
                        obj.insert("index".into(), json!(i));
                    }
                    item
                })
                .collect();
            delta.insert("tool_calls".into(), Value::Array(indexed_tcs));
        }

        delta_choices.push(json!({
            "index": choice_idx,
            "delta": Value::Object(delta),
            "finish_reason": Value::Null
        }));
        finish_choices.push(json!({
            "index": choice_idx,
            "delta": {},
            "finish_reason": finish_reason
        }));
    }

    let chunk1 = json!({
        "id": id,
        "object": "chat.completion.chunk",
        "created": created,
        "model": model,
        "choices": delta_choices
    });
    let mut chunk2 = json!({
        "id": id,
        "object": "chat.completion.chunk",
        "created": created,
        "model": model,
        "choices": finish_choices
    });
    if let Some(receipt) = completion.get("alex_receipt") {
        chunk2["alex_receipt"] = receipt.clone();
    }

    let mut body = format!(
        "data: {}\n\ndata: {}\n\n",
        serde_json::to_string(&chunk1)?,
        serde_json::to_string(&chunk2)?,
    );
    if include_usage
        && let Some(usage) = completion.get("usage")
    {
        let chunk3 = json!({
            "id": id,
            "object": "chat.completion.chunk",
            "created": created,
            "model": model,
            "choices": [],
            "usage": usage,
        });
        body.push_str(&format!("data: {}\n\n", serde_json::to_string(&chunk3)?));
    }
    body.push_str("data: [DONE]\n\n");

    write_all_with_timeout(stream, &[head.as_bytes(), body.as_bytes()], write_timeout).await
}
