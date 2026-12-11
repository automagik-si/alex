//! Hardened loopback HTTP/1.1 read-only JSON server (`alex-simworld city-serve`) backing
//! the SimWorld City View UI: browse neighborhoods/districts, filter citizens by facets,
//! and inspect individual Citizen Dossier cards + multi-episode history timelines.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::population::{CitizenQuery, PopulationStore};

const MAX_CONNS: usize = 64;
const READ_TIMEOUT_SECS: u64 = 15;
const WRITE_TIMEOUT_SECS: u64 = 15;

pub struct CityHttpServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    store: Arc<PopulationStore>,
}

impl CityHttpServer {
    pub async fn bind(
        bind_addr: &str,
        allow_non_loopback: bool,
        store: Arc<PopulationStore>,
    ) -> Result<Self> {
        let listener = TcpListener::bind(bind_addr)
            .await
            .with_context(|| format!("binding alex-simworld city-serve on {bind_addr}"))?;
        let local_addr = listener.local_addr()?;
        if !allow_non_loopback && !local_addr.ip().is_loopback() {
            bail!(
                "refusing non-loopback bind address {local_addr} for city-serve without --allow-non-loopback (fail-closed)"
            );
        }
        Ok(Self {
            listener,
            local_addr,
            store,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn serve(self) -> Result<()> {
        let sem = Arc::new(Semaphore::new(MAX_CONNS));
        loop {
            let (stream, _) = self.listener.accept().await?;
            let permit = match Arc::clone(&sem).try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    tokio::spawn(async move {
                        let mut s = stream;
                        let _ = write_json(&mut s, 503, &json!({"error": "city server busy"})).await;
                    });
                    continue;
                }
            };
            let st = Arc::clone(&self.store);
            tokio::spawn(async move {
                let _permit = permit;
                let _ = handle_conn(stream, st).await;
            });
        }
    }
}

async fn handle_conn(mut stream: TcpStream, store: Arc<PopulationStore>) -> Result<()> {
    let req = match tokio::time::timeout(
        Duration::from_secs(READ_TIMEOUT_SECS),
        read_get_request(&mut stream),
    )
    .await
    {
        Ok(Ok(r)) => r,
        Err(_) => {
            let _ = write_json(&mut stream, 408, &json!({"error": "request timeout"})).await;
            return Ok(());
        }
        Ok(Err(msg)) => {
            let _ = write_json(&mut stream, 400, &json!({"error": msg})).await;
            return Ok(());
        }
    };

    if req.method != "GET" {
        write_json(
            &mut stream,
            405,
            &json!({"error": "city-serve is strictly read-only (GET only)"}),
        )
        .await?;
        return Ok(());
    }

    let (path, qs) = match req.path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (req.path.as_str(), None),
    };

    match path {
        "/healthz" => {
            write_json(
                &mut stream,
                200,
                &json!({
                    "ok": true,
                    "population_sha256": store.lock.population_sha256,
                    "size": store.lock.size,
                    "zero_pii_verified": store.lock.zero_pii_verified,
                }),
            )
            .await?;
        }
        "/api/city/summary" => {
            write_json(&mut stream, 200, &store.city_summary_json()).await?;
        }
        "/api/city/citizens" => {
            let params = parse_query_params(qs.unwrap_or(""));
            let q = CitizenQuery {
                region: params.get("region").cloned(),
                city: params.get("city").cloned(),
                age_band: params.get("age_band").cloned(),
                age_min: params.get("age_min").and_then(|s| s.parse().ok()),
                age_max: params.get("age_max").and_then(|s| s.parse().ok()),
                household_shape: params
                    .get("household")
                    .or_else(|| params.get("household_shape"))
                    .cloned(),
                current_plan: params
                    .get("plan")
                    .or_else(|| params.get("current_plan"))
                    .cloned(),
                buyer_archetype: params
                    .get("archetype")
                    .or_else(|| params.get("buyer_archetype"))
                    .cloned(),
                edge_flag: params.get("edge_flag").cloned(),
                outcome: params.get("outcome").cloned(),
                split: params.get("split").cloned(),
                search: params.get("q").or_else(|| params.get("search")).cloned(),
            };
            let limit = params
                .get("limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(50)
                .clamp(1, 500);
            let offset = params
                .get("offset")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(0);
            write_json(&mut stream, 200, &store.list_citizens_json(&q, limit, offset)).await?;
        }
        _ => {
            if let Some(raw_id) = path.strip_prefix("/api/city/citizens/") {
                let cid = percent_decode(raw_id);
                match store.citizen_dossier_json(&cid) {
                    Some(dossier) => write_json(&mut stream, 200, &dossier).await?,
                    None => {
                        write_json(
                            &mut stream,
                            404,
                            &json!({"error": "citizen not found", "citizen_id": cid}),
                        )
                        .await?;
                    }
                }
            } else {
                write_json(&mut stream, 404, &json!({"error": "not found", "path": path})).await?;
            }
        }
    }
    Ok(())
}

struct SimpleReq {
    method: String,
    path: String,
}

async fn read_get_request(stream: &mut TcpStream) -> std::result::Result<SimpleReq, String> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 32 * 1024 {
            return Err("headers too large".into());
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| format!("read error: {e}"))?;
        if n == 0 {
            return Err("empty request".into());
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = std::str::from_utf8(&buf[..header_end]).map_err(|_| "non-UTF-8 headers")?;
    let mut lines = head.split("\r\n");
    let req_line = lines.next().ok_or("missing request line")?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().ok_or("missing method")?.to_string();
    let path = parts.next().ok_or("missing path")?.to_string();
    let version = parts.next().ok_or("missing HTTP version")?;
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(format!("unsupported HTTP version `{version}`"));
    }
    if parts.next().is_some() {
        return Err("trailing tokens in request line".into());
    }
    let mut host_count = 0usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err("malformed header".into());
        };
        if k.is_empty() || !k.bytes().all(is_http_tchar) {
            return Err("invalid HTTP header field-name".into());
        }
        let key = k.to_ascii_lowercase();
        let val = v.trim_matches(|c| c == ' ' || c == '\t');
        if key == "transfer-encoding" {
            return Err("Transfer-Encoding not supported".into());
        }
        if key == "content-length" && val != "0" {
            return Err("request body not allowed on read-only city-serve".into());
        }
        if key == "host" {
            host_count += 1;
            if val.is_empty()
                || host_count > 1
                || val.bytes().any(|b| b <= 0x20 || b == 0x7f)
            {
                return Err("invalid or duplicate Host header".into());
            }
        }
    }
    if version == "HTTP/1.1" && host_count != 1 {
        return Err("HTTP/1.1 requires exactly one Host header".into());
    }
    Ok(SimpleReq { method, path })
}

async fn write_json(stream: &mut TcpStream, status: u16, body: &Value) -> Result<()> {
    let bytes = serde_json::to_vec(body)?;
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        503 => "Service Unavailable",
        _ => "Status",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        bytes.len()
    );
    tokio::time::timeout(Duration::from_secs(WRITE_TIMEOUT_SECS), async {
        stream.write_all(head.as_bytes()).await?;
        stream.write_all(&bytes).await?;
        stream.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .context("city-serve write timeout")??;
    Ok(())
}

fn parse_query_params(qs: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for pair in qs.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let dk = percent_decode(k);
        let dv = percent_decode(v);
        if !dk.is_empty() && !dv.is_empty() {
            out.insert(dk, dv);
        }
    }
    out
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
