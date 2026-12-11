//! Hardened wire-level Reverse-API HTTP/1.1 server (`alex-simworld serve-api`) exposing
//! customer-neutral bundle routes so unmodified JS/HTTP tools execute end-to-end against
//! SimWorld's deterministic state core + grammar-locked LLM shell + controlled fault injection.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::sim_api::{ArmedFault, SimulatedApiRuntime, WireBody};

pub const MAX_SIM_API_BODY_BYTES: usize = 8 * 1024 * 1024; // 8 MiB
pub const MAX_CONCURRENT_SIM_API_CONNS: usize = 128;
pub const SIM_API_READ_TIMEOUT_SECS: u64 = 30;
pub const SIM_API_WRITE_TIMEOUT_SECS: u64 = 15;

pub struct SimApiHttpServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    runtime: Arc<SimulatedApiRuntime>,
}

impl SimApiHttpServer {
    pub async fn bind(
        bind_addr: &str,
        allow_non_loopback: bool,
        runtime: Arc<SimulatedApiRuntime>,
    ) -> Result<Self> {
        let listener = TcpListener::bind(bind_addr)
            .await
            .with_context(|| format!("binding alex-simworld serve-api on {bind_addr}"))?;
        let local_addr = listener.local_addr()?;
        if !allow_non_loopback && !local_addr.ip().is_loopback() {
            bail!(
                "refusing non-loopback bind address {local_addr} for serve-api without --allow-non-loopback (fail-closed)"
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
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_SIM_API_CONNS));
        loop {
            let (stream, _) = self.listener.accept().await?;
            let permit = match Arc::clone(&sem).try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    tokio::spawn(async move {
                        let mut s = stream;
                        let _ = write_json_response(
                            &mut s,
                            503,
                            &[],
                            &json!({"error": "sim_api server busy"}),
                        )
                        .await;
                    });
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

enum HttpReadError {
    BadRequest(String),
    PayloadTooLarge,
}

async fn handle_connection(
    mut stream: TcpStream,
    runtime: Arc<SimulatedApiRuntime>,
) -> Result<()> {
    let read_res = tokio::time::timeout(
        Duration::from_secs(SIM_API_READ_TIMEOUT_SECS),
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
                &json!({"error": "request read timeout"}),
            )
            .await;
            return Ok(());
        }
        Ok(Err(HttpReadError::PayloadTooLarge)) => {
            let _ = write_json_response(
                &mut stream,
                413,
                &[],
                &json!({"error": "payload too large"}),
            )
            .await;
            return Ok(());
        }
        Ok(Err(HttpReadError::BadRequest(msg))) => {
            let _ = write_json_response(&mut stream, 400, &[], &json!({"error": msg})).await;
            return Ok(());
        }
    };

    let (path_only, query_str) = match req.path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (req.path.as_str(), None),
    };

    // 1. Admin & health endpoints.
    match (req.method.as_str(), path_only) {
        ("GET", "/healthz") => {
            write_json_response(
                &mut stream,
                200,
                &[("X-Sim-Bundle-Sha256", runtime.bundle_sha256.as_str())],
                &json!({
                    "ok": true,
                    "bundle_id": runtime.bundle.bundle_id,
                    "bundle_sha256": runtime.bundle_sha256,
                    "endpoints": runtime.bundle.endpoints.len(),
                    "telescope_mode": runtime.config.telescope_mode.receipt_label(),
                    "telescope_k": runtime.config.telescope_k,
                    "holdouts_read": runtime.holdouts_read,
                }),
            )
            .await?;
            return Ok(());
        }
        ("GET", "/__sim/metrics") => {
            let m = runtime.metrics_snapshot();
            write_json_response(
                &mut stream,
                200,
                &[("X-Sim-Bundle-Sha256", runtime.bundle_sha256.as_str())],
                &serde_json::to_value(m)?,
            )
            .await?;
            return Ok(());
        }
        ("POST", "/__sim/reset") => {
            let payload: Value = if req.body.is_empty() {
                json!({})
            } else {
                match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(e) => {
                        write_json_response(
                            &mut stream,
                            400,
                            &[],
                            &json!({"error": format!("invalid JSON: {e}")}),
                        )
                        .await?;
                        return Ok(());
                    }
                }
            };
            let sid = match payload.get("session_id") {
                None | Some(Value::Null) => "default",
                Some(Value::String(s)) if !s.trim().is_empty() => s.trim(),
                _ => {
                    write_json_response(
                        &mut stream,
                        400,
                        &[],
                        &json!({"error": "invalid blank session_id"}),
                    )
                    .await?;
                    return Ok(());
                }
            };
            let sc_id = payload
                .get("scenario_id")
                .and_then(Value::as_str)
                .unwrap_or("default");
            let seed = payload.get("seed").and_then(Value::as_u64).unwrap_or(1);
            runtime.reset_session(sid, sc_id, seed);
            write_json_response(
                &mut stream,
                200,
                &[],
                &json!({"ok": true, "session_id": sid, "scenario_id": sc_id, "seed": seed}),
            )
            .await?;
            return Ok(());
        }
        ("POST", "/__sim/faults") => {
            let fault: ArmedFault = match serde_json::from_slice(&req.body) {
                Ok(f) => f,
                Err(e) => {
                    write_json_response(
                        &mut stream,
                        400,
                        &[],
                        &json!({"error": format!("invalid fault spec: {e}")}),
                    )
                    .await?;
                    return Ok(());
                }
            };
            let fid = fault.fault_id.clone();
            if let Err(e) = runtime.arm_fault(fault) {
                write_json_response(
                    &mut stream,
                    400,
                    &[],
                    &json!({"error": format!("{e:#}")}),
                )
                .await?;
                return Ok(());
            }
            write_json_response(&mut stream, 200, &[], &json!({"ok": true, "fault_id": fid}))
                .await?;
            return Ok(());
        }
        _ => {}
    }

    if req.method == "GET"
        && let Some(sid) = path_only.strip_prefix("/__sim/state/")
    {
        match runtime.session_state_snapshot(sid) {
            Some(snap) => {
                write_json_response(&mut stream, 200, &[], &snap).await?;
            }
            None => {
                write_json_response(
                    &mut stream,
                    404,
                    &[],
                    &json!({"error": "unknown session_id", "session_id": sid}),
                )
                .await?;
            }
        }
        return Ok(());
    }

    // 2. Dispatch simulated API route.
    let Some((ep, path_params)) = runtime.match_http_route(&req.method, path_only) else {
        write_json_response(
            &mut stream,
            404,
            &[("X-Sim-Bundle-Sha256", runtime.bundle_sha256.as_str())],
            &json!({"error": "unemulated simulated-API route", "method": req.method, "path": path_only}),
        )
        .await?;
        return Ok(());
    };

    // Merge body JSON (if any) + query parameters + path parameters into one canonical request object.
    let mut merged = Map::new();
    if !req.body.is_empty() {
        match serde_json::from_slice::<Value>(&req.body) {
            Ok(Value::Object(map)) => {
                for (k, v) in map {
                    merged.insert(k, v);
                }
            }
            Ok(other) => {
                merged.insert("_body".into(), other);
            }
            Err(e) => {
                write_json_response(
                    &mut stream,
                    400,
                    &[],
                    &json!({"error": format!("invalid JSON body: {e}")}),
                )
                .await?;
                return Ok(());
            }
        }
    }
    if let Some(qs) = query_str {
        for pair in qs.split('&').filter(|s| !s.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            merged
                .entry(percent_decode(k))
                .or_insert_with(|| Value::String(percent_decode(v)));
        }
    }
    // Path parameters are authoritative URL route segments: percent-decode and prevent
    // query or body parameters from shadowing them!
    for (k, v) in path_params {
        merged.insert(k, Value::String(percent_decode(&v)));
    }

    let session_id = match req.headers.get("x-sim-session-id") {
        None => "default",
        Some(raw) => {
            if raw.trim().is_empty() {
                write_json_response(
                    &mut stream,
                    400,
                    &[],
                    &json!({"error": "invalid blank X-Sim-Session-Id header"}),
                )
                .await?;
                return Ok(());
            }
            // Already RFC 9110 OWS-trimmed by the header parser; preserve exact bytes without
            // collapsing non-OWS Unicode whitespace.
            raw.as_str()
        }
    };
    // Pass raw header (or "default") into invoke_endpoint so session_id -> scenario_id
    // resolution happens atomically AFTER acquiring the per-session mutex!
    let scenario_id = req
        .headers
        .get("x-sim-scenario-id")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default");
    let scenario_family = req.headers.get("x-sim-scenario-family").map(String::as_str);
    let seed = req
        .headers
        .get("x-sim-seed")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(1);
    let idem_key = req.headers.get("x-idempotency-key").map(String::as_str);

    let outcome = match runtime
        .invoke_endpoint(
            &ep.id,
            session_id,
            scenario_id,
            scenario_family,
            seed,
            &Value::Object(merged),
            idem_key,
        )
        .await
    {
        Ok(o) => o,
        Err(e) => {
            write_json_response(
                &mut stream,
                502,
                &[("X-Sim-Bundle-Sha256", runtime.bundle_sha256.as_str())],
                &json!({"error": format!("{e:#}")}),
            )
            .await?;
            return Ok(());
        }
    };

    let schema_ok_s = if outcome.receipt.post_schema_valid {
        "true"
    } else {
        "false"
    };
    let violation_s = if outcome.receipt.shell_violation {
        "true"
    } else {
        "false"
    };
    let consistent_s = if outcome.receipt.state_consistent {
        "true"
    } else {
        "false"
    };

    let mut hdrs: Vec<(&str, &str)> = vec![
        ("X-Sim-Endpoint-Id", outcome.receipt.endpoint_id.as_str()),
        ("X-Sim-Bundle-Sha256", runtime.bundle_sha256.as_str()),
        ("X-Sim-Schema-Valid", schema_ok_s),
        ("X-Sim-Shell-Violation", violation_s),
        ("X-Sim-State-Consistent", consistent_s),
    ];
    if let Some(fid) = outcome.receipt.fault_id.as_deref() {
        hdrs.push(("X-Sim-Fault-Id", fid));
    }

    match outcome.wire_body {
        WireBody::Json(val) => {
            write_json_response(&mut stream, outcome.http_status, &hdrs, &val).await?;
        }
        WireBody::RawText(raw) => {
            write_raw_response(
                &mut stream,
                outcome.http_status,
                "application/json",
                &hdrs,
                raw.as_bytes(),
            )
            .await?;
        }
        WireBody::DropConnection => {
            // Simulate a mid-write dropped connection (partial status line, then abrupt close).
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 512\r\n\r\n{\"partial\":").await;
            let _ = stream.flush().await;
            drop(stream);
        }
    }
    Ok(())
}

async fn read_http_request(stream: &mut TcpStream) -> std::result::Result<ParsedHttpRequest, HttpReadError> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            return Err(HttpReadError::BadRequest("HTTP headers too large".into()));
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| HttpReadError::BadRequest(format!("read error: {e}")))?;
        if n == 0 {
            return Err(HttpReadError::BadRequest("empty HTTP request".into()));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| HttpReadError::BadRequest("non-UTF-8 HTTP headers".into()))?;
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
    let version = parts
        .next()
        .ok_or_else(|| HttpReadError::BadRequest("missing HTTP version".into()))?;
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(HttpReadError::BadRequest(format!(
            "unsupported HTTP version `{version}`"
        )));
    }
    if parts.next().is_some() {
        return Err(HttpReadError::BadRequest(
            "unexpected trailing tokens in request line".into(),
        ));
    }

    let mut headers = HashMap::new();
    let mut parsed_cl: Option<usize> = None;
    let mut host_count: usize = 0;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(HttpReadError::BadRequest("malformed header line".into()));
        };
        // RFC 9112 §5.1 / RFC 9110 §5.6.2: no whitespace before ':', strict tchar field-name.
        if k.is_empty() || !k.bytes().all(is_http_tchar) {
            return Err(HttpReadError::BadRequest(
                "invalid HTTP header field-name".into(),
            ));
        }
        let key = k.to_ascii_lowercase();
        let val = v.trim_matches(|c| c == ' ' || c == '\t').to_string();
        if key == "transfer-encoding" {
            return Err(HttpReadError::BadRequest(
                "Transfer-Encoding is not supported".into(),
            ));
        }
        if key == "host" {
            host_count += 1;
            if val.is_empty()
                || host_count > 1
                || val.bytes().any(|b| b <= 0x20 || b == 0x7f)
            {
                return Err(HttpReadError::BadRequest(
                    "invalid or duplicate Host header".into(),
                ));
            }
        }
        if key == "content-length" {
            let cl = val
                .parse::<usize>()
                .map_err(|_| HttpReadError::BadRequest("invalid Content-Length".into()))?;
            if parsed_cl.is_some() {
                return Err(HttpReadError::BadRequest(
                    "duplicate or conflicting Content-Length header".into(),
                ));
            }
            parsed_cl = Some(cl);
        }
        headers.insert(key, val);
    }
    if version == "HTTP/1.1" && host_count != 1 {
        return Err(HttpReadError::BadRequest(
            "HTTP/1.1 request requires exactly one Host header".into(),
        ));
    }

    let content_len = parsed_cl.unwrap_or(0);
    if content_len > MAX_SIM_API_BODY_BYTES {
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
        if body.len() > MAX_SIM_API_BODY_BYTES + 4096 {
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

async fn write_json_response(
    stream: &mut TcpStream,
    status: u16,
    extra_headers: &[(&str, &str)],
    body: &Value,
) -> Result<()> {
    let bytes = serde_json::to_vec(body)?;
    write_raw_response(stream, status, "application/json", extra_headers, &bytes).await
}

async fn write_raw_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    bytes: &[u8],
) -> Result<()> {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        404 => "Not Found",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Status",
    };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        bytes.len()
    );
    for (k, v) in extra_headers {
        if k.contains('\r') || k.contains('\n') || v.contains('\r') || v.contains('\n') {
            bail!("illegal CRLF in response header `{k}`");
        }
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");

    tokio::time::timeout(Duration::from_secs(SIM_API_WRITE_TIMEOUT_SECS), async {
        stream.write_all(head.as_bytes()).await?;
        stream.write_all(bytes).await?;
        stream.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .context("response write timeout")??;
    Ok(())
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// RFC 9110 §5.6.2 HTTP token character (`tchar`).
fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}
