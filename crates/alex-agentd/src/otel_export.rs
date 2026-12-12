//! Opt-in metadata-only OpenTelemetry (OTLP/HTTP JSON) exporter for Alex CLI / harness runs.
//!
//! Strictly **OFF by default** unless `ALEX_OTEL_EXPORTER=gateway` or `ALEX_OTEL_EXPORTER=otlp`
//! is explicitly configured in the environment. Zero prompt text, zero assistant output, zero
//! tool payloads, and zero PII ever leave this module — only numeric/enum turn, worker, and
//! verifier telemetry attributes are serialized.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

use crate::alex_llm::build_alex_http_client_no_redirect;

const OTEL_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_INFLIGHT_EXPORTS: usize = 4;

/// Strictly metadata-only turn telemetry snapshot for OTLP export.
#[derive(Debug, Clone)]
pub struct TurnOtelSpan {
    pub session_id: String,
    pub agent: String,
    pub turn: u64,
    pub model: String,
    pub effort: String,
    pub elapsed_ms: u64,
    pub ttft_ms: Option<u64>,
    pub decode_tok_s: f64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub reasoning_tokens: u64,
    pub cached_tokens: u64,
    pub cached_tokens_reported: bool,
    pub worker_count: u64,
    pub router_escalated: bool,
    pub router_spin_cut: bool,
    pub verifier_status: Option<String>,
}

/// Resolved opt-in exporter configuration.
#[derive(Debug, Clone)]
pub struct OtelConfig {
    pub endpoint: String,
    pub bearer_token: Option<String>,
}

/// Best-effort bounded background OTLP/HTTP JSON exporter.
#[derive(Clone, Default)]
pub struct OtelExporter {
    inner: Option<Arc<OtelExporterInner>>,
}

struct OtelExporterInner {
    endpoint: String,
    bearer_token: Option<String>,
    client: reqwest::Client,
    inflight: Arc<Semaphore>,
}

impl OtelExporter {
    pub fn disabled() -> Self {
        Self { inner: None }
    }

    pub fn is_enabled(&self) -> bool {
        self.inner.is_some()
    }

    pub fn endpoint(&self) -> Option<&str> {
        self.inner.as_deref().map(|i| i.endpoint.as_str())
    }

    /// Construct from explicit resolved config (used by tests and `from_env_for_gateway`).
    pub fn new(cfg: OtelConfig) -> Self {
        let Ok(client) = build_alex_http_client_no_redirect(OTEL_TIMEOUT) else {
            return Self::disabled();
        };
        Self {
            inner: Some(Arc::new(OtelExporterInner {
                endpoint: cfg.endpoint,
                bearer_token: cfg.bearer_token,
                client,
                inflight: Arc::new(Semaphore::new(MAX_INFLIGHT_EXPORTS)),
            })),
        }
    }

    /// Resolve opt-in OTel export from environment variables against the active gateway config.
    /// Returns a zero-cost disabled exporter unless `ALEX_OTEL_EXPORTER` is explicitly enabled.
    pub fn from_env_for_gateway(gateway_base_url: &str, gateway_api_key: Option<&str>) -> Self {
        let mode = std::env::var("ALEX_OTEL_EXPORTER").ok();
        let explicit_endpoint = std::env::var("ALEX_OTEL_ENDPOINT").ok();
        let explicit_key = std::env::var("ALEX_OTEL_API_KEY").ok();
        match resolve_otel_config(
            mode.as_deref(),
            explicit_endpoint.as_deref(),
            explicit_key.as_deref(),
            gateway_base_url,
            gateway_api_key,
        ) {
            Some(cfg) => Self::new(cfg),
            None => Self::disabled(),
        }
    }

    /// Spawn a best-effort non-blocking OTLP/JSON export for a completed turn span.
    /// Drops silently if disabled or if `MAX_INFLIGHT_EXPORTS` requests are already pending.
    pub fn record_turn(&self, span: TurnOtelSpan) {
        let Some(inner) = self.inner.as_ref().map(Arc::clone) else {
            return;
        };
        let Ok(permit) = Arc::clone(&inner.inflight).try_acquire_owned() else {
            return;
        };
        let body = build_otlp_turn_payload(&span, now_unix_nanos());
        tokio::spawn(async move {
            let _permit = permit;
            let _ = post_otlp_payload(&inner.client, &inner.endpoint, inner.bearer_token.as_deref(), &body).await;
        });
    }

    /// Awaitable single-span export used by deterministic E2E tests.
    pub async fn export_turn_now(&self, span: &TurnOtelSpan) -> bool {
        let Some(inner) = self.inner.as_ref() else {
            return false;
        };
        let body = build_otlp_turn_payload(span, now_unix_nanos());
        post_otlp_payload(&inner.client, &inner.endpoint, inner.bearer_token.as_deref(), &body).await
    }
}

/// Pure env/config resolver for opt-in OTel export.
///
/// Security invariant: `gateway_api_key` is NEVER forwarded to an `endpoint` on a different
/// `(scheme, host, port)` origin than `gateway_base_url`. Cross-origin endpoints must supply
/// `ALEX_OTEL_API_KEY` explicitly.
pub fn resolve_otel_config(
    mode: Option<&str>,
    explicit_endpoint: Option<&str>,
    explicit_api_key: Option<&str>,
    gateway_base_url: &str,
    gateway_api_key: Option<&str>,
) -> Option<OtelConfig> {
    let mode_norm = mode?.trim().to_ascii_lowercase();
    if mode_norm.is_empty() || matches!(mode_norm.as_str(), "off" | "none" | "false" | "0") {
        return None;
    }

    let endpoint = match mode_norm.as_str() {
        "gateway" => {
            if let Some(ep) = explicit_endpoint.map(str::trim).filter(|s| !s.is_empty()) {
                validate_http_url(ep)?
            } else {
                derive_gateway_traces_endpoint(gateway_base_url)?
            }
        }
        "otlp" | "otlp_http" => {
            let ep = explicit_endpoint.map(str::trim).filter(|s| !s.is_empty())?;
            validate_http_url(ep)?
        }
        _ => return None,
    };

    let bearer_token = if let Some(k) = explicit_api_key.map(str::trim).filter(|s| !s.is_empty()) {
        Some(k.to_string())
    } else if same_origin(&endpoint, gateway_base_url) {
        gateway_api_key
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    } else {
        None
    };

    Some(OtelConfig { endpoint, bearer_token })
}

/// Build a strictly metadata-only OTLP/HTTP JSON `ExportTraceServiceRequest`.
pub fn build_otlp_turn_payload(span: &TurnOtelSpan, end_unix_nanos: u128) -> Value {
    let dur_nanos = u128::from(span.elapsed_ms).saturating_mul(1_000_000);
    let start_unix_nanos = end_unix_nanos.saturating_sub(dur_nanos);

    let trace_id = hex_hash(&format!("alex-trace:{}", span.session_id), 16);
    let span_id = hex_hash(
        &format!("alex-span:{}:{}:{}", span.session_id, span.agent, span.turn),
        8,
    );

    let mut attrs = vec![
        kv_str("alex.agent", &span.agent),
        kv_int("alex.turn", span.turn as i64),
        kv_str("alex.model", &span.model),
        kv_str("alex.effort", &span.effort),
        kv_int("alex.elapsed_ms", span.elapsed_ms as i64),
        kv_double("alex.decode_tok_s", sanitize_finite(span.decode_tok_s)),
        kv_int("alex.prompt_tokens", span.prompt_tokens as i64),
        kv_int("alex.completion_tokens", span.completion_tokens as i64),
        kv_int("alex.reasoning_tokens", span.reasoning_tokens as i64),
        kv_bool("alex.cached_tokens_reported", span.cached_tokens_reported),
        kv_int("alex.worker_count", span.worker_count as i64),
        kv_bool("alex.router_escalated", span.router_escalated),
        kv_bool("alex.router_spin_cut", span.router_spin_cut),
    ];

    if let Some(ttft) = span.ttft_ms {
        attrs.push(kv_int("alex.ttft_ms", ttft as i64));
    }
    if span.cached_tokens_reported && span.prompt_tokens > 0 {
        let pct = (span.cached_tokens as f64 / span.prompt_tokens as f64) * 100.0;
        attrs.push(kv_int("alex.cached_tokens", span.cached_tokens as i64));
        attrs.push(kv_double("alex.kv_hit_pct", sanitize_finite(pct)));
    }
    if let Some(v) = span.verifier_status.as_deref().filter(|s| !s.is_empty()) {
        attrs.push(kv_str("alex.verifier_status", v));
    }

    json!({
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        kv_str("service.name", "alex-cli"),
                        kv_str("service.version", env!("CARGO_PKG_VERSION")),
                    ]
                },
                "scopeSpans": [
                    {
                        "scope": {
                            "name": "alex.harness.turn",
                            "version": env!("CARGO_PKG_VERSION"),
                        },
                        "spans": [
                            {
                                "traceId": trace_id,
                                "spanId": span_id,
                                "name": "alex.turn",
                                "kind": 1,
                                "startTimeUnixNano": start_unix_nanos.to_string(),
                                "endTimeUnixNano": end_unix_nanos.to_string(),
                                "attributes": attrs,
                            }
                        ]
                    }
                ]
            }
        ]
    })
}

async fn post_otlp_payload(
    client: &reqwest::Client,
    endpoint: &str,
    bearer_token: Option<&str>,
    body: &Value,
) -> bool {
    let Ok(payload) = serde_json::to_vec(body) else {
        return false;
    };
    let mut req = client
        .post(endpoint)
        .header("content-type", "application/json")
        .header("user-agent", format!("alex-cli/{}", env!("CARGO_PKG_VERSION")))
        .body(payload);
    if let Some(tok) = bearer_token {
        req = req.header("authorization", format!("Bearer {tok}"));
    }
    matches!(req.send().await, Ok(resp) if resp.status().is_success())
}

fn derive_gateway_traces_endpoint(gateway_base_url: &str) -> Option<String> {
    let cleaned = validate_http_url(gateway_base_url)?;
    let (scheme, host, port) = parse_origin(&cleaned)?;
    let default_port = if scheme == "https" { 443 } else { 80 };
    if port == default_port {
        Some(format!("{scheme}://{host}/v1/traces"))
    } else {
        Some(format!("{scheme}://{host}:{port}/v1/traces"))
    }
}

fn validate_http_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
        || trimmed.contains('?')
        || trimmed.contains('#')
    {
        return None;
    }
    let _ = parse_origin(trimmed)?;
    Some(trimmed.trim_end_matches('/').to_string())
}

fn parse_origin(url: &str) -> Option<(String, String, u16)> {
    let (scheme, rest) = if let Some(r) = url.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = url.strip_prefix("http://") {
        ("http", r)
    } else {
        return None;
    };
    let authority = rest.split('/').next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let default_port = if scheme == "https" { 443 } else { 80 };
    if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open.find(']')?;
        let host = &after_open[..close];
        if host.is_empty() {
            return None;
        }
        let tail = &after_open[close + 1..];
        let port = if tail.is_empty() {
            default_port
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>().ok()?
        } else {
            return None;
        };
        return Some((scheme.to_string(), format!("[{}]", host.to_ascii_lowercase()), port));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().ok()?),
        None => (authority, default_port),
    };
    if host.is_empty() || host.contains(':') {
        return None;
    }
    Some((scheme.to_string(), host.to_ascii_lowercase(), port))
}

fn same_origin(a: &str, b: &str) -> bool {
    match (parse_origin(a), parse_origin(b)) {
        (Some(oa), Some(ob)) => oa == ob,
        _ => false,
    }
}

fn hex_hash(seed: &str, bytes: usize) -> String {
    let digest = Sha256::digest(seed.as_bytes());
    let mut out = String::with_capacity(bytes * 2);
    for b in digest.iter().take(bytes) {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn sanitize_finite(v: f64) -> f64 {
    if v.is_finite() { v } else { 0.0 }
}

fn now_unix_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
}

fn kv_str(key: &str, val: &str) -> Value {
    json!({ "key": key, "value": { "stringValue": val } })
}

fn kv_int(key: &str, val: i64) -> Value {
    json!({ "key": key, "value": { "intValue": val.to_string() } })
}

fn kv_double(key: &str, val: f64) -> Value {
    json!({ "key": key, "value": { "doubleValue": val } })
}

fn kv_bool(key: &str, val: bool) -> Value {
    json!({ "key": key, "value": { "boolValue": val } })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn sample_span(cached_reported: bool) -> TurnOtelSpan {
        TurnOtelSpan {
            session_id: "sess-42".into(),
            agent: "orchestrator".into(),
            turn: 3,
            model: "alex".into(),
            effort: "high".into(),
            elapsed_ms: 420,
            ttft_ms: Some(118),
            decode_tok_s: 95.5,
            prompt_tokens: 10_000,
            completion_tokens: 320,
            reasoning_tokens: 80,
            cached_tokens: if cached_reported { 8_500 } else { 0 },
            cached_tokens_reported: cached_reported,
            worker_count: 2,
            router_escalated: false,
            router_spin_cut: true,
            verifier_status: Some("approve".into()),
        }
    }

    #[test]
    fn default_off_and_same_origin_key_isolation() {
        assert!(resolve_otel_config(None, None, None, "https://llm.example.test/v1", Some("gw-secret")).is_none());
        assert!(resolve_otel_config(Some("off"), None, None, "https://llm.example.test/v1", Some("gw-secret")).is_none());

        // Same-origin gateway mode derives /v1/traces and reuses gateway bearer token.
        let gw = resolve_otel_config(
            Some("gateway"),
            None,
            None,
            "https://llm.example.test/v1",
            Some("gw-secret"),
        )
        .expect("gateway config");
        assert_eq!(gw.endpoint, "https://llm.example.test/v1/traces");
        assert_eq!(gw.bearer_token.as_deref(), Some("gw-secret"));

        // Cross-origin override MUST NOT inherit gateway bearer token.
        let cross = resolve_otel_config(
            Some("gateway"),
            Some("https://collector.other.test/v1/traces"),
            None,
            "https://llm.example.test/v1",
            Some("gw-secret"),
        )
        .expect("cross-origin config");
        assert_eq!(cross.endpoint, "https://collector.other.test/v1/traces");
        assert_eq!(cross.bearer_token, None);

        // Explicit ALEX_OTEL_API_KEY overrides for cross-origin collector.
        let explicit = resolve_otel_config(
            Some("otlp"),
            Some("https://collector.other.test/v1/traces"),
            Some("otel-key"),
            "https://llm.example.test/v1",
            Some("gw-secret"),
        )
        .expect("explicit otlp config");
        assert_eq!(explicit.bearer_token.as_deref(), Some("otel-key"));

        // Userinfo / query / ctl rejected fail-closed.
        assert!(resolve_otel_config(
            Some("otlp"),
            Some("https://user:pass@collector.other.test/v1/traces"),
            None,
            "https://llm.example.test/v1",
            None,
        )
        .is_none());
    }

    #[test]
    fn otlp_payload_is_metadata_only_and_omits_kv_hit_when_unreported() {
        let reported = build_otlp_turn_payload(&sample_span(true), 1_700_000_000_000_000_000);
        let attrs = reported["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["attributes"]
            .as_array()
            .expect("attributes array");
        assert!(attrs.iter().any(|a| a["key"] == "alex.kv_hit_pct" && a["value"]["doubleValue"] == 85.0));
        assert!(attrs.iter().any(|a| a["key"] == "alex.verifier_status" && a["value"]["stringValue"] == "approve"));

        let unreported = build_otlp_turn_payload(&sample_span(false), 1_700_000_000_000_000_000);
        let u_attrs = unreported["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["attributes"]
            .as_array()
            .expect("attributes array");
        assert!(!u_attrs.iter().any(|a| a["key"] == "alex.kv_hit_pct"));
        assert!(u_attrs.iter().any(|a| a["key"] == "alex.cached_tokens_reported" && a["value"]["boolValue"] == false));

        // Ensure zero prompt/content/message keys exist in serialized JSON.
        let serialized = serde_json::to_string(&reported).unwrap();
        for forbidden in ["prompt_text", "user_prompt", "assistant_content", "tool_output"] {
            assert!(!serialized.contains(forbidden), "unexpected key {forbidden}");
        }
    }

    #[tokio::test]
    async fn gateway_otlp_export_posts_json_and_auth_header_over_http() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0u8; 16 * 1024];
            let mut total = Vec::new();
            loop {
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                total.extend_from_slice(&buf[..n]);
                if let Some(hdr_end) = total.windows(4).position(|w| w == b"\r\n\r\n") {
                    let hdr_str = String::from_utf8_lossy(&total[..hdr_end]);
                    let cl: usize = hdr_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length").then(|| v.trim().parse().ok())?
                        })
                        .unwrap_or(0);
                    if total.len() >= hdr_end + 4 + cl {
                        break;
                    }
                }
            }
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .await;
            String::from_utf8_lossy(&total).into_owned()
        });

        let cfg = resolve_otel_config(
            Some("gateway"),
            None,
            None,
            &format!("http://{addr}/v1"),
            Some("tok-gateway-123"),
        )
        .expect("resolved cfg");
        let exporter = OtelExporter::new(cfg);
        assert!(exporter.is_enabled());
        assert!(exporter.export_turn_now(&sample_span(true)).await);

        let raw_req = server.await.expect("server join");
        assert!(raw_req.starts_with("POST /v1/traces HTTP/1.1\r\n"));
        let lower = raw_req.to_ascii_lowercase();
        assert!(lower.contains("authorization: bearer tok-gateway-123"));
        let body_str = raw_req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
        let parsed: Value = serde_json::from_str(body_str).expect("valid OTLP JSON");
        assert_eq!(parsed["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["name"], "alex.turn");
    }
}
