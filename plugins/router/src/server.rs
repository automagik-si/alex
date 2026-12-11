//! OpenAI-compatible HTTP/1.1 server for Alex Router v1 (`GET /healthz`, `GET /v1/models`,
//! `POST /v1/chat/completions`) with bounded concurrency, body size cap, and `X-Alex-*` headers.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::cascade::AlexRouterRuntime;

pub const MAX_HTTP_BODY_BYTES: usize = 8 * 1024 * 1024; // 8 MiB request cap
pub const MAX_CONCURRENT_HTTP_CONNS: usize = 128;
pub const HTTP_READ_TIMEOUT_SECS: u64 = 30;

pub struct RouterHttpServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    runtime: Arc<AlexRouterRuntime>,
}

impl RouterHttpServer {
    pub async fn bind(bind_addr: &str, runtime: Arc<AlexRouterRuntime>) -> Result<Self> {
        let listener = TcpListener::bind(bind_addr)
            .await
            .with_context(|| format!("binding alex-router HTTP server on {bind_addr}"))?;
        let local_addr = listener.local_addr()?;
        if runtime.allow_request_verifier_cmd && !local_addr.ip().is_loopback() {
            bail!(
                "refusing `--allow-request-verifier-cmd` on non-loopback bind address {local_addr} (loopback only, fail-closed)"
            );
        }
        Ok(Self {
            listener,
            local_addr,
            runtime,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn serve(self) -> Result<()> {
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_HTTP_CONNS));
        loop {
            let (stream, _) = self.listener.accept().await?;
            let permit = match Arc::clone(&sem).try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    let mut s = stream;
                    let _ = write_json_response(
                        &mut s,
                        503,
                        &[],
                        &json!({"error": {"message": "router busy", "type": "server_overload"}}),
                    )
                    .await;
                    continue;
                }
            };
            let rt = Arc::clone(&self.runtime);
            tokio::spawn(async move {
                let _permit = permit;
                let _ = handle_connection(stream, rt).await;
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

async fn handle_connection(mut stream: TcpStream, runtime: Arc<AlexRouterRuntime>) -> Result<()> {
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
            )
            .await?;
            return Ok(());
        }
    };

    let path_only = req.path.split('?').next().unwrap_or(req.path.as_str());
    match (req.method.as_str(), path_only) {
        ("GET", "/healthz") => {
            write_json_response(
                &mut stream,
                200,
                &[(
                    "X-Alex-Router-Config-Sha256",
                    runtime.config_sha256.as_str(),
                )],
                &json!({
                    "ok": true,
                    "schema_version": runtime.config.schema_version,
                    "arm_id": runtime.config.arm_id,
                    "config_sha256": runtime.config_sha256,
                    "primary_model": runtime.config.primary_engine.model,
                    "k": runtime.config.primary_engine.k,
                    "eq4_token_alpha": runtime.config.primary_engine.eq4_token_alpha,
                    "mtp_spec_decode": runtime.config.primary_engine.mtp_spec_decode,
                    "effort_router_enabled": runtime.config.effort_router.enabled,
                    "spin_loop_enabled": runtime.config.spin_loop.enabled,
                    "cascade_enabled": runtime.config.cascade.enabled,
                }),
            )
            .await?;
        }
        ("GET", "/v1/models") => {
            let mut data = vec![json!({
                "id": runtime.config.primary_engine.model,
                "object": "model",
                "owned_by": "alex-router",
                "arm_id": runtime.config.arm_id,
            })];
            if let Some(heavy) = &runtime.config.heavy_engine {
                data.push(json!({
                    "id": heavy.model,
                    "object": "model",
                    "owned_by": "alex-router-heavy",
                    "arm_id": runtime.config.arm_id,
                }));
            }
            write_json_response(
                &mut stream,
                200,
                &[(
                    "X-Alex-Router-Config-Sha256",
                    runtime.config_sha256.as_str(),
                )],
                &json!({"object": "list", "data": data}),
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
                    )
                    .await?;
                    return Ok(());
                }
            };
            let header_domain = req.headers.get("x-alex-domain").map(String::as_str);
            let header_effort = req.headers.get("x-alex-effort").map(String::as_str);
            let header_item_id = req.headers.get("x-alex-item-id").map(String::as_str);
            let client_wants_stream = payload
                .get("stream")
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
                        write_sse_completion(&mut stream, &extra_headers, &done.response_json)
                            .await?;
                    } else {
                        write_json_response(&mut stream, 200, &extra_headers, &done.response_json)
                            .await?;
                    }
                }
                Err(e) => {
                    write_json_response(
                        &mut stream,
                        502,
                        &[(
                            "X-Alex-Router-Config-Sha256",
                            runtime.config_sha256.as_str(),
                        )],
                        &json!({"error": {"message": format!("{e:#}"), "type": "upstream_error"}}),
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
                    write_json_response(&mut stream, 200, &extra_headers, &body).await?;
                }
                Err(crate::fractal::FractalTurnError::BadRequest(msg)) => {
                    write_json_response(
                        &mut stream,
                        400,
                        &[(
                            "X-Alex-Router-Config-Sha256",
                            runtime.config_sha256.as_str(),
                        )],
                        &json!({"error": {"message": msg, "type": "invalid_request_error"}}),
                    )
                    .await?;
                }
                Err(crate::fractal::FractalTurnError::Upstream(e)) => {
                    write_json_response(
                        &mut stream,
                        502,
                        &[(
                            "X-Alex-Router-Config-Sha256",
                            runtime.config_sha256.as_str(),
                        )],
                        &json!({"error": {"message": format!("{e:#}"), "type": "fractal_turn_error"}}),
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

async fn write_json_response(
    stream: &mut TcpStream,
    status: u16,
    extra_headers: &[(&str, &str)],
    body: &Value,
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
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&bytes).await?;
    stream.flush().await?;
    Ok(())
}

/// Emit a valid OpenAI `text/event-stream` (`chat.completion.chunk` + `[DONE]`) when the client
/// requested `"stream": true`, preserving all `X-Alex-*` response headers and `alex_receipt`.
async fn write_sse_completion(
    stream: &mut TcpStream,
    extra_headers: &[(&str, &str)],
    completion: &Value,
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
    let model = completion
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("alex-router");
    let msg = &completion["choices"][0]["message"];
    let finish_reason = completion["choices"][0]
        .get("finish_reason")
        .cloned()
        .unwrap_or_else(|| json!("stop"));

    let mut delta = serde_json::Map::new();
    delta.insert("role".into(), json!("assistant"));
    if let Some(r) = msg.get("reasoning_content") {
        delta.insert("reasoning_content".into(), r.clone());
    }
    if let Some(c) = msg.get("content") {
        delta.insert("content".into(), c.clone());
    }
    if let Some(tc) = msg.get("tool_calls") {
        delta.insert("tool_calls".into(), tc.clone());
    }

    let chunk1 = json!({
        "id": id,
        "object": "chat.completion.chunk",
        "model": model,
        "choices": [{
            "index": 0,
            "delta": Value::Object(delta),
            "finish_reason": Value::Null
        }]
    });
    let mut chunk2 = json!({
        "id": id,
        "object": "chat.completion.chunk",
        "model": model,
        "choices": [{
            "index": 0,
            "delta": {},
            "finish_reason": finish_reason
        }]
    });
    if let Some(usage) = completion.get("usage") {
        chunk2["usage"] = usage.clone();
    }
    if let Some(receipt) = completion.get("alex_receipt") {
        chunk2["alex_receipt"] = receipt.clone();
    }

    let body = format!(
        "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
        serde_json::to_string(&chunk1)?,
        serde_json::to_string(&chunk2)?,
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}
