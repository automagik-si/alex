//! Host-mediated pre-TLS egress broker (`egress.authorize` / `egress.check`) and
//! `HttpTransport` logical-destination adapter (routing signed internal destinations
//! straight to local native mount handlers with zero sockets and zero HTTP wrapper servers).

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use alex_mount_abi::{
    EgressAuthorizeParams, EgressDecision, LogicalRequest, LogicalResponse, MountGrants,
    canonical_json_value, sha256_prefixed,
};
use alex_tools_js::contract::ToolMeta;
use alex_tools_js::transport::{
    HttpRequestSpec, HttpResponseData, HttpTransport, SecretResolver, ShadowNetworkPolicy,
    TransportFuture, scrub_secrets,
};
use anyhow::{Context, Result, anyhow, bail};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde_json::{Value, json};
use url::Url;

pub const DEFAULT_EGRESS_GUARD_TIMEOUT: Duration = Duration::from_secs(2);
pub const MAX_BROKER_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Immutable canonicalized outbound HTTP request computed BEFORE credentials, DNS, or TLS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalEgressRequest {
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub normalized_path: String,
    pub query: Option<String>,
    pub has_body: bool,
    pub body_sha256: Option<String>,
    pub canonical_digest: String,
    pub canonical_url: String,
}

/// Percent-decode ASCII path bytes once, reject ambiguous/injection-prone encodings
/// (`%3f` `?`, `%23` `#`, `%25` `%`, `%5c` `\`, whitespace, control bytes), and collapse
/// dot-segments so egress guards cannot be bypassed via path-to-query injection or double-encoding.
fn normalize_canonical_path(raw_path: &str) -> Result<String> {
    let bytes = raw_path.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                bail!("malformed percent-encoding in outbound URL path `{raw_path}`");
            }
            let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) else {
                bail!("invalid hex percent-encoding in outbound URL path `{raw_path}`");
            };
            let b = ((hi << 4) | lo) as u8;
            // Reject control bytes, NUL, double-encoding (`%25`), query/fragment/backslash injection.
            if b < 0x21 || b == 0x7f || matches!(b, b'?' | b'#' | b'%' | b'\\') {
                bail!(
                    "forbidden percent-encoded byte 0x{b:02x} in outbound URL path `{raw_path}` (fail-closed)"
                );
            }
            decoded.push(b);
            i += 3;
            continue;
        }
        let b = bytes[i];
        if b < 0x21 || b == 0x7f || matches!(b, b'?' | b'#' | b'\\') {
            bail!(
                "forbidden byte 0x{b:02x} in outbound URL path `{raw_path}` (fail-closed)"
            );
        }
        decoded.push(b);
        i += 1;
    }
    let decoded_str = std::str::from_utf8(&decoded)
        .map_err(|_| anyhow!("non-UTF8 percent-decoded outbound URL path"))?;
    let mut stack: Vec<&str> = Vec::new();
    for seg in decoded_str.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            s => stack.push(s),
        }
    }
    if stack.is_empty() {
        Ok("/".into())
    } else {
        Ok(format!("/{}", stack.join("/")))
    }
}

/// Canonicalize an outbound HTTP request BEFORE secret resolution, DNS lookup, or TLS dial.
pub fn canonicalize_egress_request(
    method: &str,
    raw_url: &str,
    body_bytes: Option<&[u8]>,
) -> Result<CanonicalEgressRequest> {
    let method_up = method.trim().to_ascii_uppercase();
    if !matches!(
        method_up.as_str(),
        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE"
    ) {
        bail!("unsupported HTTP method `{method}`");
    }
    let parsed = Url::parse(raw_url).with_context(|| format!("invalid outbound URL `{raw_url}`"))?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        bail!("unsupported outbound URL scheme `{scheme}`");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("embedded userinfo in outbound URL is forbidden");
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("outbound URL missing host"))?
        .to_ascii_lowercase();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| anyhow!("outbound URL missing port"))?;
    let normalized_path = normalize_canonical_path(parsed.path())?;
    let query = parsed.query().map(str::to_string);
    let has_body = body_bytes.is_some_and(|b| !b.is_empty());
    let body_sha256 = body_bytes.map(sha256_prefixed);

    let canonical_obj = json!({
        "body_sha256": body_sha256,
        "has_body": has_body,
        "host": host,
        "method": method_up,
        "path": normalized_path,
        "port": port,
        "query": query,
        "scheme": scheme,
    });
    let canonical_digest = sha256_prefixed(canonical_json_value(&canonical_obj).as_bytes());
    let default_port = (scheme == "https" && port == 443) || (scheme == "http" && port == 80);
    let authority = if default_port {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let canonical_url = match &query {
        Some(q) => format!("{scheme}://{authority}{normalized_path}?{q}"),
        None => format!("{scheme}://{authority}{normalized_path}"),
    };

    Ok(CanonicalEgressRequest {
        method: method_up,
        scheme,
        host,
        port,
        normalized_path,
        query,
        has_body,
        body_sha256,
        canonical_digest,
        canonical_url,
    })
}

/// Async pre-TLS egress guard callback (backed by mounted `egress.authorize` IPC or test hook).
pub type EgressGuardFn = Arc<
    dyn Fn(EgressAuthorizeParams) -> Pin<Box<dyn Future<Output = Result<EgressDecision>> + Send>>
        + Send
        + Sync,
>;

/// Async logical-destination local handler callback (backed by mounted `logical.handle` IPC).
pub type LogicalDestinationFn = Arc<
    dyn Fn(LogicalRequest) -> Pin<Box<dyn Future<Output = Result<LogicalResponse>> + Send>>
        + Send
        + Sync,
>;

/// Host pre-TLS egress broker intersecting mount grants, `ShadowNetworkPolicy`, and required
/// mounted `egress.authorize` guard BEFORE credentials, DNS, or TLS (with `redirects = off`).
pub struct HostEgressBroker {
    client: reqwest::Client,
    resolver: SecretResolver,
    shadow_policy: ShadowNetworkPolicy,
    guard: Option<EgressGuardFn>,
    guard_timeout: Duration,
    allow_loopback_http: bool,
    denied_count: Arc<AtomicU64>,
    dispatched_count: Arc<AtomicU64>,
}

impl HostEgressBroker {
    pub fn new(
        resolver: SecretResolver,
        shadow_policy: ShadowNetworkPolicy,
        guard: Option<EgressGuardFn>,
        allow_loopback_http: bool,
    ) -> Result<Self> {
        alex_tools_js::transport::install_pq_provider();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()
            .context("building host egress broker client (redirects=off)")?;
        Ok(Self {
            client,
            resolver,
            shadow_policy,
            guard,
            guard_timeout: DEFAULT_EGRESS_GUARD_TIMEOUT,
            allow_loopback_http,
            denied_count: Arc::new(AtomicU64::new(0)),
            dispatched_count: Arc::new(AtomicU64::new(0)),
        })
    }

    pub fn denied_count(&self) -> u64 {
        self.denied_count.load(Ordering::Relaxed)
    }

    pub fn dispatched_count(&self) -> u64 {
        self.dispatched_count.load(Ordering::Relaxed)
    }

    /// Run all pre-TLS checks (canonicalize -> grants -> ShadowNetworkPolicy -> `egress.authorize`)
    /// BEFORE any secret lookup, DNS resolution, or TCP/TLS socket open.
    pub async fn authorize_pre_tls(
        &self,
        caller_tool: &str,
        generation: u64,
        grants: &MountGrants,
        method: &str,
        raw_url: &str,
        body_bytes: Option<&[u8]>,
    ) -> Result<CanonicalEgressRequest> {
        let canon = canonicalize_egress_request(method, raw_url, body_bytes)?;

        // 1. Intersect ShadowNetworkPolicy (`tools-js/src/transport.rs:309,514`) BEFORE anything else.
        let shadow_probe = HttpRequestSpec {
            method: canon.method.clone(),
            url: canon.canonical_url.clone(),
            headers: BTreeMap::new(),
            body: None,
            timeout_ms: None,
        };
        if let Err(err) = self.shadow_policy.check_request(&shadow_probe, caller_tool) {
            self.denied_count.fetch_add(1, Ordering::Relaxed);
            return Err(err);
        }

        // 2. Intersect mount grants (`egress_hosts` + `allow_http_write`).
        let is_logical = grants
            .logical_destinations
            .iter()
            .any(|d| d.eq_ignore_ascii_case(&canon.host));
        let host_allowed = is_logical
            || grants
                .egress_hosts
                .iter()
                .any(|h| h.eq_ignore_ascii_case(&canon.host));
        if !host_allowed {
            self.denied_count.fetch_add(1, Ordering::Relaxed);
            bail!(
                "EGRESS_DENIED: host `{}` is not in mount egress_hosts allowlist (0 sockets opened)",
                canon.host
            );
        }
        if !matches!(canon.method.as_str(), "GET" | "HEAD") && !grants.allow_http_write {
            self.denied_count.fetch_add(1, Ordering::Relaxed);
            bail!(
                "EGRESS_DENIED: non-GET method `{}` denied because allow_http_write=false (0 sockets opened)",
                canon.method
            );
        }
        if !is_logical && canon.scheme != "https" {
            let is_loopback = matches!(canon.host.as_str(), "localhost" | "127.0.0.1" | "::1");
            if !(self.allow_loopback_http && is_loopback) {
                self.denied_count.fetch_add(1, Ordering::Relaxed);
                bail!(
                    "EGRESS_DENIED: plaintext HTTP to `{}` forbidden (HTTPS required; 0 sockets opened)",
                    canon.host
                );
            }
        }

        // 3. Required pre-TLS mounted `egress.authorize` check (missing/timeout/error/mismatch => DENY).
        if grants.require_egress_guard || self.guard.is_some() {
            let Some(guard) = &self.guard else {
                self.denied_count.fetch_add(1, Ordering::Relaxed);
                bail!(
                    "EGRESS_DENIED: require_egress_guard=true but no active egress guard mounted (fail-closed, 0 sockets opened)"
                );
            };
            let params = EgressAuthorizeParams {
                generation,
                caller_tool: caller_tool.to_string(),
                method: canon.method.clone(),
                scheme: canon.scheme.clone(),
                host: canon.host.clone(),
                port: canon.port,
                path: canon.normalized_path.clone(),
                query: canon.query.clone(),
                has_body: canon.has_body,
                body_sha256: canon.body_sha256.clone(),
                canonical_digest: canon.canonical_digest.clone(),
            };
            let decision = match tokio::time::timeout(self.guard_timeout, guard(params)).await {
                Ok(Ok(d)) => d,
                Ok(Err(e)) => {
                    self.denied_count.fetch_add(1, Ordering::Relaxed);
                    bail!("EGRESS_DENIED: egress guard error (fail-closed, 0 sockets): {e:#}");
                }
                Err(_) => {
                    self.denied_count.fetch_add(1, Ordering::Relaxed);
                    bail!("EGRESS_DENIED: egress guard timed out (fail-closed, 0 sockets)");
                }
            };
            if decision.canonical_digest != canon.canonical_digest {
                self.denied_count.fetch_add(1, Ordering::Relaxed);
                bail!(
                    "EGRESS_DENIED: egress guard canonical_digest mismatch (fail-closed, 0 sockets)"
                );
            }
            if !decision.allow {
                self.denied_count.fetch_add(1, Ordering::Relaxed);
                bail!(
                    "EGRESS_DENIED: {}",
                    decision.reason.as_deref().unwrap_or("denied by egress guard")
                );
            }
        }

        Ok(canon)
    }

    /// Execute a verified outbound request strictly with `redirects = off` and blind secret injection.
    pub async fn send_verified(
        &self,
        caller_tool: &str,
        generation: u64,
        grants: &MountGrants,
        method: &str,
        raw_url: &str,
        headers: &BTreeMap<String, Value>,
        body_bytes: Option<Vec<u8>>,
    ) -> Result<HttpResponseData> {
        let canon = self
            .authorize_pre_tls(
                caller_tool,
                generation,
                grants,
                method,
                raw_url,
                body_bytes.as_deref(),
            )
            .await?;
        self.dispatch_authorized(canon, grants, headers, body_bytes)
            .await
    }

    async fn dispatch_authorized(
        &self,
        canon: CanonicalEgressRequest,
        grants: &MountGrants,
        headers: &BTreeMap<String, Value>,
        body_bytes: Option<Vec<u8>>,
    ) -> Result<HttpResponseData> {
        // Logical destinations MUST NEVER be dispatched over the network client!
        if grants
            .logical_destinations
            .iter()
            .any(|d| d.eq_ignore_ascii_case(&canon.host))
        {
            self.denied_count.fetch_add(1, Ordering::Relaxed);
            bail!(
                "EGRESS_DENIED: logical destination `{}` cannot be dispatched over network egress (must route via local logical.handle IPC)",
                canon.host
            );
        }

        // Resolve blind secret refs strictly on host AFTER pre-TLS authorization succeeded.
        let mut req_headers = HeaderMap::new();
        let mut resolved_secrets: Vec<String> = Vec::new();
        for (k, v) in headers {
            let hname = HeaderName::from_bytes(k.as_bytes())
                .with_context(|| format!("invalid header name `{k}`"))?;
            let rendered = match v {
                Value::String(s) => s.clone(),
                Value::Object(obj) => {
                    let secret_name = obj
                        .get("__alex_secret_ref")
                        .and_then(Value::as_str)
                        .ok_or_else(|| anyhow!("header `{k}` object must contain __alex_secret_ref"))?;
                    if !grants.secrets.iter().any(|s| s == secret_name) {
                        bail!("secret `{secret_name}` is not granted to mount");
                    }
                    let val = self.resolver.resolve(secret_name)?;
                    resolved_secrets.push(val.clone());
                    if let Some(prefix) = obj.get("prefix").and_then(Value::as_str) {
                        format!("{prefix}{val}")
                    } else {
                        val
                    }
                }
                _ => bail!("header `{k}` must be string or secret_ref object"),
            };
            let hval = HeaderValue::from_str(&rendered)
                .with_context(|| format!("invalid header value for `{k}`"))?;
            req_headers.insert(hname, hval);
        }

        let req_method = reqwest::Method::from_bytes(canon.method.as_bytes())?;
        let mut rb = self
            .client
            .request(req_method, &canon.canonical_url)
            .headers(req_headers);
        if let Some(b) = body_bytes {
            rb = rb.body(b);
        }

        self.dispatched_count.fetch_add(1, Ordering::Relaxed);
        let mut resp = rb
            .send()
            .await
            .map_err(|e| anyhow!("{}", scrub_secrets(e.to_string(), &resolved_secrets)))?;
        let status = resp.status().as_u16();
        // Reject 3xx redirects fail-closed (`redirects = off`).
        if (300..400).contains(&status) {
            self.denied_count.fetch_add(1, Ordering::Relaxed);
            bail!(
                "EGRESS_DENIED: upstream returned HTTP {status} redirect and redirects are disabled (fail-closed)"
            );
        }

        // Stream chunks under MAX_BROKER_RESPONSE_BYTES (2 MiB) so an upstream cannot OOM the host.
        let mut raw_bytes: Vec<u8> = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| anyhow!("{}", scrub_secrets(e.to_string(), &resolved_secrets)))?
        {
            if raw_bytes.len().saturating_add(chunk.len()) > MAX_BROKER_RESPONSE_BYTES {
                bail!("egress response exceeded {MAX_BROKER_RESPONSE_BYTES} bytes");
            }
            raw_bytes.extend_from_slice(&chunk);
        }
        let text = scrub_secrets(
            String::from_utf8_lossy(&raw_bytes).into_owned(),
            &resolved_secrets,
        );
        let parsed_json = serde_json::from_str::<Value>(&text).unwrap_or(Value::Null);

        Ok(HttpResponseData {
            status,
            ok: (200..300).contains(&status),
            text,
            json: parsed_json,
        })
    }
}

/// Host `HttpTransport` adapter mapping signed logical internal destinations directly to local
/// native plugin handlers over IPC (**zero sockets, zero DNS, zero intermediate HTTP servers**),
/// while routing all external destinations strictly through [`HostEgressBroker`] (enforcing
/// pre-TLS `egress.authorize`, `reqwest::redirect::Policy::none()` BEFORE dispatch, PQ TLS 1.3,
/// blind secret injection, 2 MiB streaming cap, and response scrubbing).
pub struct LogicalDestinationTransport {
    broker: Arc<HostEgressBroker>,
    generation: u64,
    grants: MountGrants,
    logical_handlers: BTreeMap<String, LogicalDestinationFn>,
    logical_dispatch_count: Arc<AtomicU64>,
}

impl LogicalDestinationTransport {
    pub fn new(
        broker: Arc<HostEgressBroker>,
        generation: u64,
        grants: MountGrants,
        logical_handlers: BTreeMap<String, LogicalDestinationFn>,
    ) -> Self {
        let normalized_handlers = logical_handlers
            .into_iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v))
            .collect();
        Self {
            broker,
            generation,
            grants,
            logical_handlers: normalized_handlers,
            logical_dispatch_count: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn logical_dispatch_count(&self) -> u64 {
        self.logical_dispatch_count.load(Ordering::Relaxed)
    }
}

impl HttpTransport for LogicalDestinationTransport {
    fn execute<'a>(&'a self, req: &'a HttpRequestSpec, meta: &'a ToolMeta) -> TransportFuture<'a> {
        Box::pin(async move {
            let body_bytes = req
                .body
                .as_ref()
                .map(|b| serde_json::to_vec(b).unwrap_or_default());

            // Pre-TLS broker check runs unconditionally BEFORE logical or network dispatch.
            let canon = self
                .broker
                .authorize_pre_tls(
                    &meta.name,
                    self.generation,
                    &self.grants,
                    &req.method,
                    &req.url,
                    body_bytes.as_deref(),
                )
                .await?;

            // Signed logical internal destination -> direct local IPC handler (0 sockets!).
            // If a host is declared in `grants.logical_destinations`, it MUST have an active local
            // handler and NEVER fall through to external network egress (fail-closed!).
            let declared_logical = self
                .grants
                .logical_destinations
                .iter()
                .any(|d| d.eq_ignore_ascii_case(&canon.host));
            if let Some(handler) = self.logical_handlers.get(&canon.host) {
                let mut plain_headers = BTreeMap::new();
                for (k, v) in &req.headers {
                    plain_headers.insert(k.to_ascii_lowercase(), v.clone());
                }
                let lreq = LogicalRequest {
                    destination: canon.host.clone(),
                    method: canon.method.clone(),
                    path: canon.normalized_path.clone(),
                    query: canon.query.clone(),
                    headers: plain_headers,
                    body: req.body.clone(),
                    caller_tool: meta.name.clone(),
                    generation: self.generation,
                };
                self.logical_dispatch_count.fetch_add(1, Ordering::Relaxed);
                let lresp = handler(lreq).await?;
                let text = serde_json::to_string(&lresp.body)?;
                return Ok(HttpResponseData {
                    status: lresp.status,
                    ok: (200..300).contains(&lresp.status),
                    text,
                    json: lresp.body,
                });
            }
            if declared_logical {
                bail!(
                    "EGRESS_DENIED: logical destination `{}` has no active local native handler (fail-closed; refusing external fallback)",
                    canon.host
                );
            }

            // External destination -> dispatch directly through HostEgressBroker's redirects=off,
            // PQ-TLS reqwest client (never via an unconstrained inner transport).
            let mut broker_headers = BTreeMap::new();
            for (k, v) in &req.headers {
                broker_headers.insert(k.clone(), Value::String(v.clone()));
            }
            self.broker
                .dispatch_authorized(canon, &self.grants, &broker_headers, body_bytes)
                .await
        })
    }
}
