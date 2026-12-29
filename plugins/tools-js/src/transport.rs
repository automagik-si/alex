//! Capability-scoped HTTP transports and blind Arca secret injection for `plugins/tools-js`.
//!
//! Security invariants:
//! 1. **Blind secret resolution:** Secrets resolve file-first from `/run/arca-secrets/<lower_name>`
//!    (Firecracker microVM contract) with env var `<UPPER_NAME>` fallback, strictly inside Rust host
//!    code. JS receives ONLY an opaque handle (`{ __alex_secret_ref: "NAME" }`) and NEVER raw bytes.
//! 2. **Strict egress allowlist:** Every URL is parsed and checked against `meta.egress_hosts`
//!    (sorted lowercase FQDNs, no IPs, no wildcards, no SSRF). HTTP redirects are disabled
//!    (`Policy::none()`) so an allowlisted host cannot 302-redirect secret headers elsewhere.
//! 3. **Write capability gate:** Non-`GET`/`HEAD` HTTP methods fail closed unless `meta.http_write`
//!    is explicitly `true`.
//! 4. **PQ TLS 1.3 (`aws-lc-rs`, `X25519MLKEM768`):** All live HTTPS egress runs over post-quantum
//!    TLS 1.3 with zero `ring` dependency.
//! 5. **Response echo scrubbing:** Any resolved secret byte sequence (`>= 8` bytes) is scrubbed
//!    from response text/JSON and error messages before crossing back into QuickJS.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use rustls_platform_verifier::BuilderVerifierExt;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::contract::{FixtureEntry, ToolMeta, is_valid_egress_host, is_valid_secret_name};

pub const DEFAULT_ARCA_SECRETS_DIR: &str = "/run/arca-secrets";
pub const MAX_RESPONSE_BODY_BYTES: usize = 2 * 1024 * 1024; // 2 MiB hard response cap

/// Install `aws-lc-rs` PQ TLS 1.3 default provider and assert `X25519MLKEM768` (`0x11EC`) first.
pub fn install_pq_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let installed = rustls::crypto::CryptoProvider::get_default()
        .expect("rustls default CryptoProvider must be installed");
    assert_eq!(
        installed.kx_groups.first().map(|g| g.name()),
        Some(rustls::NamedGroup::X25519MLKEM768),
        "alex-tools-js rustls provider must prioritize X25519MLKEM768 (0x11EC)"
    );
}

/// File-first (`/run/arca-secrets/<lower_name>`) secret resolver with env fallback.
/// Never exposes secret values to JS or logs.
#[derive(Debug, Clone)]
pub struct SecretResolver {
    pub secrets_dir: PathBuf,
    pub allow_env_fallback: bool,
    pub overrides: BTreeMap<String, String>,
}

impl Default for SecretResolver {
    fn default() -> Self {
        Self {
            secrets_dir: PathBuf::from(DEFAULT_ARCA_SECRETS_DIR),
            allow_env_fallback: true,
            overrides: BTreeMap::new(),
        }
    }
}

impl SecretResolver {
    pub fn with_dir(dir: PathBuf) -> Self {
        Self {
            secrets_dir: dir,
            allow_env_fallback: true,
            overrides: BTreeMap::new(),
        }
    }

    /// Strict host-only resolver for editable `repo/` plugins: reads ONLY from explicit
    /// host-managed secret files or host overrides, with ambient environment-variable
    /// fallback unconditionally disabled (`allow_env_fallback = false`).
    pub fn strict_no_env(dir: PathBuf) -> Self {
        Self {
            secrets_dir: dir,
            allow_env_fallback: false,
            overrides: BTreeMap::new(),
        }
    }

    /// Resolve a validated secret name strictly on the host side.
    pub fn resolve(&self, name: &str) -> Result<String> {
        if !is_valid_secret_name(name) {
            bail!("invalid secret name `{name}` (must match ^[A-Z][A-Z0-9_]{{0,63}}$)");
        }
        if let Some(val) = self.overrides.get(name) {
            return Ok(val.clone());
        }
        // 1) Firecracker microVM canonical path: `/run/arca-secrets/<lower_name>` (0600 inside 0700 dir).
        let file_path = self.secrets_dir.join(name.to_ascii_lowercase());
        if let Ok(raw) = std::fs::read_to_string(&file_path) {
            let trimmed = raw.trim().to_string();
            if !trimmed.is_empty() {
                return Ok(trimmed);
            }
        }
        // 2) Fallback to uppercase env var for Phase 1 / local dev.
        if self.allow_env_fallback
            && let Ok(val) = std::env::var(name)
        {
            let trimmed = val.trim().to_string();
            if !trimmed.is_empty() {
                return Ok(trimmed);
            }
        }
        bail!(
            "secret `{name}` not found in {} or environment",
            file_path.display()
        )
    }
}

/// Outbound HTTP request passed from JS `ctx.http(...)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRequestSpec {
    #[serde(default = "default_method")]
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<Value>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

fn default_method() -> String {
    "GET".into()
}

/// Sanitized HTTP response returned back to JS `ctx.http(...)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpResponseData {
    pub ok: bool,
    pub status: u16,
    pub text: String,
    pub json: Value,
}

/// Validated egress request ready for execution, plus resolved secret byte slices for echo scrubbing.
pub struct PreparedEgressRequest {
    pub method: String,
    pub url: String,
    pub host: String,
    pub resolved_headers: BTreeMap<String, String>,
    pub body_bytes: Option<Vec<u8>>,
    pub secret_values_for_scrub: Vec<String>,
    pub timeout: Duration,
}

/// Validate egress URL, HTTP method capability, and expand `{{secret:NAME}}` header templates blindly.
pub fn prepare_egress_request(
    req: &HttpRequestSpec,
    meta: &ToolMeta,
    resolver: &SecretResolver,
    allow_loopback_http: bool,
) -> Result<PreparedEgressRequest> {
    let method = req.method.trim().to_ascii_uppercase();
    let is_read_only = matches!(method.as_str(), "GET" | "HEAD");
    let is_supported_write = matches!(method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
    if !is_read_only && !is_supported_write {
        bail!("unsupported HTTP method `{method}`");
    }
    if !is_read_only && !meta.http_write {
        bail!(
            "capability violation: tool `{}` attempted HTTP `{method}` without `httpWrite: true`",
            meta.name
        );
    }

    let parsed = Url::parse(req.url.trim())
        .with_context(|| format!("invalid HTTP URL `{}`", req.url))?;
    let scheme = parsed.scheme();
    let host_str = parsed
        .host_str()
        .ok_or_else(|| anyhow!("HTTP URL `{}` missing host", req.url))?
        .to_ascii_lowercase();

    if scheme == "https" {
        if !is_valid_egress_host(&host_str) {
            bail!("egress denied: host `{host_str}` is not a valid public FQDN");
        }
        if !meta.egress_hosts.iter().any(|h| h == &host_str) {
            bail!(
                "egress denied: host `{host_str}` is not in tool `{}` allowlist {:?}",
                meta.name,
                meta.egress_hosts
            );
        }
    } else if allow_loopback_http && scheme == "http" && (host_str == "127.0.0.1" || host_str == "localhost") {
        // Permitted strictly in isolated loopback tests when caller explicitly enables it.
    } else {
        bail!("egress denied: scheme `{scheme}` forbidden (https:// required)");
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("egress denied: embedded URL credentials are forbidden");
    }

    let mut resolved_headers = BTreeMap::new();
    let mut secret_values = Vec::new();
    for (k, v) in &req.headers {
        let expanded = expand_secret_placeholders(v, meta, resolver, &mut secret_values)?;
        resolved_headers.insert(k.clone(), expanded);
    }

    let body_bytes = match &req.body {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            if s.contains("{{secret:") {
                bail!("secret placeholders are permitted only in egress HTTP headers, never raw bodies");
            }
            Some(s.as_bytes().to_vec())
        }
        Some(other) => {
            let serialized = serde_json::to_vec(other)?;
            if String::from_utf8_lossy(&serialized).contains("{{secret:") {
                bail!("secret placeholders are permitted only in egress HTTP headers, never raw bodies");
            }
            Some(serialized)
        }
    };

    let timeout = Duration::from_millis(req.timeout_ms.unwrap_or(10_000).clamp(500, 30_000));
    Ok(PreparedEgressRequest {
        method,
        url: parsed.to_string(),
        host: host_str,
        resolved_headers,
        body_bytes,
        secret_values_for_scrub: secret_values,
        timeout,
    })
}

fn expand_secret_placeholders(
    raw: &str,
    meta: &ToolMeta,
    resolver: &SecretResolver,
    collected: &mut Vec<String>,
) -> Result<String> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find("{{secret:") {
        out.push_str(&rest[..start]);
        let after = &rest[start + "{{secret:".len()..];
        let Some(end) = after.find("}}") else {
            bail!("malformed secret placeholder in header (missing `}}`)");
        };
        let secret_name = after[..end].trim();
        if !meta.secrets.iter().any(|s| s == secret_name) {
            bail!(
                "capability violation: tool `{}` attempted to use undeclared secret `{secret_name}`",
                meta.name
            );
        }
        let secret_val = resolver.resolve(secret_name)?;
        if secret_val.len() < 4 {
            bail!(
                "refusing to inject secret `{secret_name}` shorter than 4 bytes (unsafe to scrub)"
            );
        }
        collected.push(secret_val.clone());
        out.push_str(&secret_val);
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Scrub any resolved secret values from text so upstream echoes never leak raw secrets into JS.
pub fn scrub_secrets(mut text: String, secrets: &[String]) -> String {
    for sec in secrets {
        if !sec.is_empty() && text.contains(sec.as_str()) {
            text = text.replace(sec.as_str(), "[REDACTED_SECRET]");
        }
    }
    text
}

/// Recursively scrub decoded JSON keys and string values so JSON-escaped (`\uXXXX`) upstream
/// reflections cannot smuggle a resolved secret back into QuickJS via `response.json`.
pub fn scrub_json_secrets(val: &mut Value, secrets: &[String]) {
    if secrets.is_empty() {
        return;
    }
    match val {
        Value::String(s) => {
            *s = scrub_secrets(std::mem::take(s), secrets);
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                scrub_json_secrets(item, secrets);
            }
        }
        Value::Object(map) => {
            let old = std::mem::take(map);
            for (k, mut v) in old {
                let clean_k = scrub_secrets(k, secrets);
                scrub_json_secrets(&mut v, secrets);
                map.insert(clean_k, v);
            }
        }
        _ => {}
    }
}

pub type TransportFuture<'a> = Pin<Box<dyn Future<Output = Result<HttpResponseData>> + Send + 'a>>;

/// Pluggable HTTP transport (live PQ TLS 1.3 in production, deterministic `FixtureTransport` offline).
pub trait HttpTransport: Send + Sync {
    fn execute<'a>(&'a self, req: &'a HttpRequestSpec, meta: &'a ToolMeta) -> TransportFuture<'a>;

    /// Returns `true` when this transport enforces an active [`ShadowNetworkPolicy`] so
    /// execution guards automatically isolate shadow-mode runs from live idempotency caches.
    fn is_shadow_mode(&self) -> bool {
        false
    }
}

/// Network-layer Shadow Mode safety policy: blocks non-`GET`/`HEAD` HTTP methods AND any
/// explicitly configured side-effecting URL path prefixes (even on `GET`/`HEAD`) BEFORE DNS
/// lookup, TCP connect, or secret resolution so Shadow traffic can never mutate external state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShadowNetworkPolicy {
    /// When `true`, block all non-`GET`/`HEAD` requests matching `blocked_hosts` (or ALL hosts
    /// when `blocked_hosts` is empty — fail-closed default).
    pub block_non_get: bool,
    /// Optional normalized lowercase host rules: exact FQDN (`api.example.com`) or leading-dot
    /// suffix (`.example.com`, matching both `example.com` and `*.example.com`).
    pub blocked_hosts: Vec<String>,
    /// Optional normalized lowercase URL path prefixes (e.g. `/v2/payment-module/load-bill/`)
    /// that are blocked for EVERY HTTP method (INCLUDING `GET`/`HEAD`) before the method check.
    pub blocked_path_prefixes: Vec<String>,
}

fn percent_decode_ascii_lossy(input: &str) -> String {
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

/// Validate a normalized lowercase RFC 1035 / RFC 1123 hostname (`[a-z0-9.-]`,
/// 1..=253 chars, non-empty labels 1..=63 chars, no leading/trailing hyphens).
fn is_valid_rfc_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    for label in host.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return false;
        }
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return false;
        }
    }
    true
}

/// Normalize and strictly validate a single `--shadow-block-hosts` rule (exact RFC hostname
/// or leading-dot `.suffix`, with optional single trailing root dot).
fn normalize_shadow_host_rule(entry: &str) -> Result<Option<String>> {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let lower = trimmed.to_ascii_lowercase();
    // Allow at most a single optional trailing DNS root dot (reject `.`, `..`, `host..`).
    let norm = lower.strip_suffix('.').unwrap_or(&lower);
    if norm.is_empty() || norm.ends_with('.') {
        bail!(
            "invalid shadow host rule `{entry}` (expected RFC hostname or `.suffix` using `[a-z0-9.-]`)"
        );
    }
    let bare = norm.strip_prefix('.').unwrap_or(norm);
    if !is_valid_rfc_hostname(bare) {
        bail!(
            "invalid shadow host rule `{entry}` (expected RFC hostname or `.suffix` using `[a-z0-9.-]`)"
        );
    }
    Ok(Some(norm.to_string()))
}

impl ShadowNetworkPolicy {
    /// Fail-closed Shadow policy blocking ALL non-`GET`/`HEAD` HTTP requests to every host.
    pub fn block_all_non_get() -> Self {
        Self {
            block_non_get: true,
            blocked_hosts: Vec::new(),
            blocked_path_prefixes: Vec::new(),
        }
    }

    /// Returns `true` when any shadow restriction (non-GET blocking or blocked paths) is active.
    pub fn is_active(&self) -> bool {
        self.block_non_get || !self.blocked_path_prefixes.is_empty()
    }

    /// Build a Shadow policy from CLI flags and environment variables:
    /// - `ALEX_TOOLS_JS_SHADOW_MODE=1|true|yes` (or `--shadow-mode`) enables `block_non_get`.
    /// - `ALEX_TOOLS_JS_SHADOW_BLOCK_HOSTS=host1,.suffix2` (or `--shadow-block-hosts`) scopes
    ///   blocked hosts and automatically enables `block_non_get` (never fails open).
    /// - `ALEX_TOOLS_JS_SHADOW_BLOCK_PATHS=/path/a,/path/b` (or `--shadow-block-paths`) blocks
    ///   matching URL path prefixes for ALL methods (INCLUDING `GET`/`HEAD`) before method check.
    pub fn from_env_and_flags(
        cli_shadow_mode: bool,
        cli_hosts_csv: Option<&str>,
        cli_paths_csv: Option<&str>,
    ) -> Result<Self> {
        let env_shadow = std::env::var("ALEX_TOOLS_JS_SHADOW_MODE")
            .ok()
            .is_some_and(|v| {
                matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                )
            });
        let raw_hosts = cli_hosts_csv
            .map(str::to_string)
            .or_else(|| std::env::var("ALEX_TOOLS_JS_SHADOW_BLOCK_HOSTS").ok());
        let mut blocked_hosts = Vec::new();
        if let Some(csv) = raw_hosts {
            for entry in csv.split(',') {
                if let Some(norm) = normalize_shadow_host_rule(entry)? {
                    blocked_hosts.push(norm);
                }
            }
        }
        let raw_paths = cli_paths_csv
            .map(str::to_string)
            .or_else(|| std::env::var("ALEX_TOOLS_JS_SHADOW_BLOCK_PATHS").ok());
        let mut blocked_path_prefixes = Vec::new();
        if let Some(csv) = raw_paths {
            for entry in csv.split(',') {
                let trimmed = entry.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if !trimmed.starts_with('/')
                    || trimmed.contains('?')
                    || trimmed.contains('#')
                    || trimmed.chars().any(char::is_whitespace)
                {
                    bail!(
                        "invalid shadow path prefix `{entry}` (must start with `/` and contain no query/fragment/whitespace)"
                    );
                }
                blocked_path_prefixes.push(trimmed.to_ascii_lowercase());
            }
        }
        let block_non_get = cli_shadow_mode || env_shadow || !blocked_hosts.is_empty();
        Ok(Self {
            block_non_get,
            blocked_hosts,
            blocked_path_prefixes,
        })
    }

    fn host_in_scope(&self, host: &str) -> bool {
        if self.blocked_hosts.is_empty() {
            return true;
        }
        let norm_host = host.trim().to_ascii_lowercase();
        let norm_host = norm_host.trim_end_matches('.');
        self.blocked_hosts.iter().any(|rule| {
            if let Some(suffix) = rule.strip_prefix('.') {
                norm_host == suffix
                    || (norm_host.len() > suffix.len()
                        && norm_host.ends_with(suffix)
                        && norm_host.as_bytes()[norm_host.len() - suffix.len() - 1] == b'.')
            } else {
                norm_host == rule.as_str()
            }
        })
    }

    /// Returns `true` if `path` on `host` matches a configured side-effecting blocked path prefix
    /// (applies to ALL HTTP methods, including `GET` and `HEAD`).
    pub fn should_block_path(&self, host: &str, path: &str) -> bool {
        if self.blocked_path_prefixes.is_empty() || !self.host_in_scope(host) {
            return false;
        }
        let raw_lower = path.to_ascii_lowercase();
        let decoded_lower = percent_decode_ascii_lossy(path).to_ascii_lowercase();
        self.blocked_path_prefixes.iter().any(|prefix| {
            raw_lower.starts_with(prefix.as_str()) || decoded_lower.starts_with(prefix.as_str())
        })
    }

    /// Returns `true` if `method` to `host` MUST be blocked at the network layer.
    pub fn should_block(&self, method: &str, host: &str) -> bool {
        if !self.block_non_get {
            return false;
        }
        let upper = method.trim().to_ascii_uppercase();
        if matches!(upper.as_str(), "GET" | "HEAD") {
            return false;
        }
        self.host_in_scope(host)
    }

    /// Enforce policy on a raw [`HttpRequestSpec`] BEFORE DNS lookup, socket connect, or secret
    /// resolution. Blocked path prefixes are checked BEFORE the `GET`/`HEAD` pass-through so
    /// side-effecting `GET` endpoints are blocked fail-closed.
    pub fn check_request(&self, req: &HttpRequestSpec, tool_name: &str) -> Result<()> {
        if !self.block_non_get && self.blocked_path_prefixes.is_empty() {
            return Ok(());
        }
        let method = req.method.trim().to_ascii_uppercase();
        let parsed = Url::parse(req.url.trim())
            .with_context(|| format!("invalid HTTP URL `{}`", req.url))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| anyhow!("HTTP URL `{}` missing host", req.url))?
            .to_ascii_lowercase();
        let path = parsed.path();
        // 1. Check side-effecting path blocklist FIRST (applies even to GET/HEAD!).
        if self.should_block_path(&host, path) {
            bail!(
                "SHADOW_NETWORK_WRITE_BLOCKED: shadow mode blocked path `{path}` on `{host}` (`{method}`) from tool `{tool_name}` (zero bytes sent)"
            );
        }
        // 2. Allow remaining read-only GET/HEAD; block non-GET writes in scope.
        if matches!(method.as_str(), "GET" | "HEAD") {
            return Ok(());
        }
        if self.should_block(&method, &host) {
            bail!(
                "SHADOW_NETWORK_WRITE_BLOCKED: shadow mode blocked non-GET HTTP `{method}` from tool `{tool_name}` to host `{host}` (zero bytes sent)"
            );
        }
        Ok(())
    }
}

/// Transport wrapper enforcing [`ShadowNetworkPolicy`] at the network boundary before any inner
/// transport runs (tracks `blocked_count` for telemetry & tests).
pub struct ShadowGuardTransport<T: HttpTransport> {
    inner: T,
    policy: ShadowNetworkPolicy,
    blocked_count: Arc<AtomicU64>,
}

impl<T: HttpTransport> ShadowGuardTransport<T> {
    pub fn new(inner: T, policy: ShadowNetworkPolicy) -> Self {
        Self {
            inner,
            policy,
            blocked_count: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn blocked_count(&self) -> u64 {
        self.blocked_count.load(Ordering::Relaxed)
    }
}

impl<T: HttpTransport> HttpTransport for ShadowGuardTransport<T> {
    fn execute<'a>(&'a self, req: &'a HttpRequestSpec, meta: &'a ToolMeta) -> TransportFuture<'a> {
        Box::pin(async move {
            if let Err(err) = self.policy.check_request(req, &meta.name) {
                self.blocked_count.fetch_add(1, Ordering::Relaxed);
                return Err(err);
            }
            self.inner.execute(req, meta).await
        })
    }

    fn is_shadow_mode(&self) -> bool {
        self.policy.is_active() || self.inner.is_shadow_mode()
    }
}

/// Production PQ TLS 1.3 (`aws-lc-rs`, `X25519MLKEM768`) HTTP transport with zero redirects
/// and blind `/run/arca-secrets/<lower_name>` header injection.
pub struct LiveHttpTransport {
    client: reqwest::Client,
    resolver: SecretResolver,
    allow_loopback_http: bool,
    shadow_policy: ShadowNetworkPolicy,
    shadow_blocked_count: Arc<AtomicU64>,
}

impl LiveHttpTransport {
    pub fn new(resolver: SecretResolver) -> Result<Self> {
        Self::new_with_loopback(resolver, false)
    }

    pub fn new_with_loopback(resolver: SecretResolver, allow_loopback_http: bool) -> Result<Self> {
        Self::new_with_options(resolver, allow_loopback_http, ShadowNetworkPolicy::default())
    }

    pub fn new_with_options(
        resolver: SecretResolver,
        allow_loopback_http: bool,
        shadow_policy: ShadowNetworkPolicy,
    ) -> Result<Self> {
        install_pq_provider();
        let tls = rustls::ClientConfig::builder_with_provider(
            rustls::crypto::CryptoProvider::get_default()
                .cloned()
                .expect("installed above"),
        )
            .with_safe_default_protocol_versions()?
            .with_platform_verifier()
            .context("initializing rustls platform verifier")?
            .with_no_client_auth();
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .build()
            .context("building PQ HTTP client for tools-js")?;
        Ok(Self {
            client,
            resolver,
            allow_loopback_http,
            shadow_policy,
            shadow_blocked_count: Arc::new(AtomicU64::new(0)),
        })
    }

    pub fn with_shadow_policy(mut self, shadow_policy: ShadowNetworkPolicy) -> Self {
        self.shadow_policy = shadow_policy;
        self
    }

    pub fn shadow_blocked_count(&self) -> u64 {
        self.shadow_blocked_count.load(Ordering::Relaxed)
    }
}

impl HttpTransport for LiveHttpTransport {
    fn execute<'a>(&'a self, req: &'a HttpRequestSpec, meta: &'a ToolMeta) -> TransportFuture<'a> {
        Box::pin(async move {
            // Network-layer Shadow Safety Lock: block non-GET BEFORE secret resolution, DNS, or TCP connect!
            if let Err(err) = self.shadow_policy.check_request(req, &meta.name) {
                self.shadow_blocked_count.fetch_add(1, Ordering::Relaxed);
                return Err(err);
            }
            let prep = prepare_egress_request(req, meta, &self.resolver, self.allow_loopback_http)?;
            let method = reqwest::Method::from_bytes(prep.method.as_bytes())
                .context("invalid HTTP method")?;
            let mut hdrs = HeaderMap::new();
            for (k, v) in &prep.resolved_headers {
                let name = HeaderName::from_bytes(k.as_bytes())
                    .with_context(|| format!("invalid header name `{k}`"))?;
                let val = HeaderValue::from_str(v)
                    .with_context(|| format!("invalid header value for `{k}`"))?;
                hdrs.insert(name, val);
            }

            let mut builder = self
                .client
                .request(method, &prep.url)
                .headers(hdrs)
                .timeout(prep.timeout);
            if let Some(body) = prep.body_bytes {
                builder = builder.body(body);
            }

            let mut resp = builder.send().await.map_err(|e| {
                let clean = scrub_secrets(format!("{e}"), &prep.secret_values_for_scrub);
                anyhow!("HTTP transport error: {clean}")
            })?;
            let status = resp.status().as_u16();
            let mut bytes = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(|e| {
                let clean = scrub_secrets(format!("{e}"), &prep.secret_values_for_scrub);
                anyhow!("reading HTTP response body failed: {clean}")
            })? {
                if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BODY_BYTES {
                    bail!(
                        "HTTP response exceeded {} bytes cap",
                        MAX_RESPONSE_BODY_BYTES
                    );
                }
                bytes.extend_from_slice(&chunk);
            }
            let raw_text = String::from_utf8_lossy(&bytes).to_string();
            let clean_text = scrub_secrets(raw_text, &prep.secret_values_for_scrub);
            let mut json = serde_json::from_str::<Value>(&clean_text).unwrap_or(Value::Null);
            scrub_json_secrets(&mut json, &prep.secret_values_for_scrub);
            Ok(HttpResponseData {
                ok: (200..300).contains(&status),
                status,
                text: clean_text,
                json,
            })
        })
    }

    fn is_shadow_mode(&self) -> bool {
        self.shadow_policy.is_active()
    }
}

/// Offline deterministic `FixtureTransport` executing the exact same egress/capability/secret
/// checks as `LiveHttpTransport` without making any live network calls.
pub struct FixtureTransport {
    fixtures: Vec<FixtureEntry>,
    resolver: SecretResolver,
    recorded_headers: Arc<std::sync::Mutex<Vec<BTreeMap<String, String>>>>,
}

impl FixtureTransport {
    pub fn new(fixtures: Vec<FixtureEntry>, resolver: SecretResolver) -> Self {
        Self {
            fixtures,
            resolver,
            recorded_headers: Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }

    pub fn recorded_headers(&self) -> Vec<BTreeMap<String, String>> {
        self.recorded_headers
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

impl HttpTransport for FixtureTransport {
    fn execute<'a>(&'a self, req: &'a HttpRequestSpec, meta: &'a ToolMeta) -> TransportFuture<'a> {
        Box::pin(async move {
            let prep = prepare_egress_request(req, meta, &self.resolver, false)?;
            if let Ok(mut g) = self.recorded_headers.lock() {
                g.push(prep.resolved_headers.clone());
            }
            let matched = self.fixtures.iter().find(|f| {
                f.method.eq_ignore_ascii_case(&prep.method) && f.url.trim() == prep.url.trim()
            });
            let Some(fx) = matched else {
                bail!(
                    "FixtureTransport: no offline fixture matched `{} {}`",
                    prep.method,
                    prep.url
                );
            };
            let raw_text = if let Some(t) = &fx.text {
                t.clone()
            } else if let Some(j) = &fx.json {
                serde_json::to_string(j)?
            } else {
                String::new()
            };
            let clean_text = scrub_secrets(raw_text, &prep.secret_values_for_scrub);
            let mut json = serde_json::from_str::<Value>(&clean_text).unwrap_or(Value::Null);
            scrub_json_secrets(&mut json, &prep.secret_values_for_scrub);
            Ok(HttpResponseData {
                ok: (200..300).contains(&fx.status),
                status: fx.status,
                text: clean_text,
                json,
            })
        })
    }
}

/// The 4 deterministic CORE-008 chaos faults injected during offline shadow verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Core008Fault {
    /// Upstream HTTP 500 Internal Server Error with plain-text error body.
    Http500ServerError,
    /// Upstream HTTP 429 Too Many Requests with empty / corrupt non-JSON body.
    Http429CorruptBody,
    /// Transport-level timeout / connection reset error.
    TransportTimeout,
    /// HTTP 200 OK returning unexpected empty `{}` schema missing expected fields.
    MalformedEmptySchema,
}

impl Core008Fault {
    pub const ALL: [Self; 4] = [
        Self::Http500ServerError,
        Self::Http429CorruptBody,
        Self::TransportTimeout,
        Self::MalformedEmptySchema,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Http500ServerError => "core008_http_500",
            Self::Http429CorruptBody => "core008_http_429_corrupt",
            Self::TransportTimeout => "core008_transport_timeout",
            Self::MalformedEmptySchema => "core008_malformed_schema",
        }
    }
}

/// Fault-injecting offline transport used by `alex-plugin-creator verify` to enforce CORE-008 resilience.
pub struct FaultInjectingTransport {
    fault: Core008Fault,
    resolver: SecretResolver,
}

impl FaultInjectingTransport {
    pub fn new(fault: Core008Fault, resolver: SecretResolver) -> Self {
        Self { fault, resolver }
    }
}

impl HttpTransport for FaultInjectingTransport {
    fn execute<'a>(&'a self, req: &'a HttpRequestSpec, meta: &'a ToolMeta) -> TransportFuture<'a> {
        Box::pin(async move {
            let _prep = prepare_egress_request(req, meta, &self.resolver, false)?;
            match self.fault {
                Core008Fault::Http500ServerError => Ok(HttpResponseData {
                    ok: false,
                    status: 500,
                    text: "Internal Server Error".into(),
                    json: Value::Null,
                }),
                Core008Fault::Http429CorruptBody => Ok(HttpResponseData {
                    ok: false,
                    status: 429,
                    text: "{corrupt-truncated".into(),
                    json: Value::Null,
                }),
                Core008Fault::TransportTimeout => {
                    bail!("simulated CORE-008 transport timeout after 10000ms")
                }
                Core008Fault::MalformedEmptySchema => Ok(HttpResponseData {
                    ok: true,
                    status: 200,
                    text: "{}".into(),
                    json: serde_json::json!({}),
                }),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shadow_block_hosts_enforces_strict_rfc_hostname_validation() {
        let valid_63 = format!("{}.example.com", "a".repeat(63));
        let valid_cases = [
            "api.example.com",
            "API.Example.COM.",
            ".prod.internal",
            ".prod.internal.",
            "localhost",
            "127.0.0.1",
            "a-1.b-2.example-3.org",
            valid_63.as_str(),
        ];
        for rule in valid_cases {
            let policy = ShadowNetworkPolicy::from_env_and_flags(false, Some(rule), None)
                .unwrap_or_else(|e| panic!("expected valid shadow host rule `{rule}`: {e:#}"));
            assert!(policy.block_non_get);
            assert!(policy.is_active());
            assert_eq!(policy.blocked_hosts.len(), 1);
        }

        let label_64 = format!("{}.example.com", "a".repeat(64));
        let host_254 = format!(
            "{}.{}.{}.{}.com",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(63)
        );
        let invalid_cases = [
            "user@api.example.com",
            "api@example.com",
            ".@example.com",
            "api_v2.example.com",
            "*.example.com",
            "api.example.com:443",
            "https://api.example.com",
            "api.example.com/v1",
            "api.example.com?foo=bar",
            "api.example.com#frag",
            ".",
            "..",
            "..example.com",
            "api..example.com",
            "api.example.com..",
            "-api.example.com",
            "api-.example.com",
            ".-prod.internal",
            ".prod-.internal",
            "api .example.com",
            "café.example.com",
            label_64.as_str(),
            host_254.as_str(),
        ];
        for rule in invalid_cases {
            let err = ShadowNetworkPolicy::from_env_and_flags(false, Some(rule), None)
                .expect_err(&format!("expected malformed shadow host rule `{rule}` to fail"));
            assert!(
                format!("{err:#}").contains("invalid shadow host rule"),
                "unexpected error for `{rule}`: {err:#}"
            );
        }
    }
}
