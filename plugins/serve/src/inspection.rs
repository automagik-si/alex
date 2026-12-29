//! Escape Velocity Track 5: Scoped Read-Only Inspection Control Plane (`/_alex/inspect/*`).
//!
//! Architecture & security invariants:
//! - **Zero `rmcp` dependency in `alex-serve`:** serves plain JSON over UDS or TCP; the stdio MCP
//!   protocol adapter lives exclusively in `plugins/mcp/` (`alex-mcp serve`).
//! - **Scoped `inspect:read` capability tokens (`alex_ins_<hex>`):** stored exclusively as SHA-256
//!   digests, verified in constant time, short-lived, revocable, and bound to `(principal,
//!   allowed_sessions, can_read_traces)`. **NEVER** resolves to `CallerRole::Owner`!
//! - **Single split allowlist (`is_agent_readable_split`):** default-deny firewall permitting ONLY
//!   `"train"` and `"dev*"` (excluding any embedded protected markers); strictly denies `"holdout"`,
//!   `"heldout"`, `"promotion"`, `"probe"`, `"test"`, empty, and unknown splits with `403 Forbidden`.
//! - **Defense-in-depth redaction:** scrubs secret tokens/keys and strips forbidden inline reward or
//!   oracle fields from returned traces, repo outputs, and task metadata while preserving independent
//!   evaluator `outcomes`.
//! - **Safe read-only git inspection:** strict `rev` & `path` validation rejecting flag injection,
//!   path traversal, `.git` access, and secret filenames, invoked without a shell and with
//!   `core.hooksPath=/dev/null`.

use std::collections::HashMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use alex_protocol::utc_ms;
use aws_lc_rs::constant_time;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::cycles::CycleStore;
use crate::flight_recorder::{CallerRole, FlightRecorder, SessionScope};
use crate::identity_repo::AlexVolumeLayout;
use crate::jobs::{AlexJob, JobStatus, JobStore};
use crate::state_db::{EpisodeRow, EpisodeStepRow, OutcomeRow, StateDb, TaskRow};
use crate::web_auth::has_query_token_param;

pub const INSPECT_SCHEMA_VERSION: &str = "alex.inspect.v1";
pub const TRACE_SCHEMA_VERSION: &str = "alex.trace.v1";
pub const INSPECT_TOKEN_PREFIX: &str = "alex_ins_";
pub const INSPECT_TOKEN_HEX_LEN: usize = 64;
pub const INSPECT_SCOPE_READ: &str = "inspect:read";

pub const DEFAULT_INSPECT_TOKEN_TTL_MS: u64 = 15 * 60 * 1000;
pub const MAX_INSPECT_TOKEN_TTL_MS: u64 = 24 * 60 * 60 * 1000;
pub const MAX_INSPECT_TOKENS: usize = 256;

pub const DEFAULT_PAGE_LIMIT: usize = 20;
pub const MAX_PAGE_LIMIT: usize = 100;
pub const MAX_REPO_OUTPUT_BYTES: usize = 64 * 1024;
pub const MAX_TRACE_RESPONSE_BYTES: usize = 256 * 1024;

/// Typed error for `/_alex/inspect/*` endpoints with exact HTTP status mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectError {
    BadRequest(String),
    Unauthorized(String),
    Forbidden(String),
    NotFound(String),
    MethodNotAllowed(String),
    Internal(String),
}

impl InspectError {
    pub fn http_status(&self) -> u16 {
        match self {
            Self::BadRequest(_) => 400,
            Self::Unauthorized(_) => 401,
            Self::Forbidden(_) => 403,
            Self::NotFound(_) => 404,
            Self::MethodNotAllowed(_) => 405,
            Self::Internal(_) => 500,
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::BadRequest(m)
            | Self::Unauthorized(m)
            | Self::Forbidden(m)
            | Self::NotFound(m)
            | Self::MethodNotAllowed(m)
            | Self::Internal(m) => m,
        }
    }

    pub fn to_response(&self) -> InspectHttpResponse {
        InspectHttpResponse {
            status: self.http_status(),
            body: json!({
                "ok": false,
                "schema": INSPECT_SCHEMA_VERSION,
                "error": self.message(),
            }),
        }
    }
}

/// Plain JSON HTTP response returned by `/_alex/inspect/*` handlers.
#[derive(Debug, Clone)]
pub struct InspectHttpResponse {
    pub status: u16,
    pub body: Value,
}

impl InspectHttpResponse {
    pub fn ok(body: Value) -> Self {
        Self { status: 200, body }
    }
}

/// Parameters for minting a scoped, short-lived, read-only `inspect:read` Bearer token.
#[derive(Debug, Clone)]
pub struct InspectTokenMintRequest {
    pub principal: String,
    pub allowed_sessions: Vec<String>,
    pub can_read_traces: bool,
    pub ttl_ms: Option<u64>,
}

/// Public metadata for a minted `inspect:read` token (never contains the raw secret).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InspectTokenRecord {
    pub token_id: String,
    pub principal: String,
    pub scope: String,
    pub allowed_sessions: Vec<String>,
    pub can_read_traces: bool,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub revoked: bool,
}

/// Verified read-only capability grant resolved from an `alex_ins_<hex>` Bearer token.
///
/// Security invariant: `InspectGrant` NEVER resolves to `CallerRole::Owner`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectGrant {
    pub token_id: String,
    pub principal: String,
    pub allowed_sessions: Vec<String>,
    pub can_read_traces: bool,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

impl InspectGrant {
    /// Convert this read-only grant into a non-Owner `SessionScope` for scoped telemetry queries.
    ///
    /// Always resolves to `CallerRole::Trainer` (NEVER `CallerRole::Owner`), regardless of
    /// `principal` name.
    pub fn to_session_scope(&self, session_id: impl Into<String>) -> SessionScope {
        SessionScope {
            principal_id: format!("inspect:{}", self.principal),
            session_id: session_id.into(),
            role: CallerRole::Trainer {
                allowed_sessions: self.allowed_sessions.clone(),
            },
        }
    }

    /// Returns `true` if this grant is permitted to inspect data belonging to `session_id`.
    /// Empty `allowed_sessions` grants instance-wide inspection across non-restricted sessions.
    pub fn allows_session(&self, session_id: &str) -> bool {
        if self.allowed_sessions.is_empty() {
            return true;
        }
        self.allowed_sessions.iter().any(|s| s == session_id)
    }
}

#[derive(Debug, Clone)]
struct StoredInspectToken {
    token_id: String,
    token_hash: [u8; 32],
    principal: String,
    allowed_sessions: Vec<String>,
    can_read_traces: bool,
    issued_at_ms: u64,
    expires_at_ms: u64,
    revoked: bool,
}

impl StoredInspectToken {
    fn to_record(&self) -> InspectTokenRecord {
        InspectTokenRecord {
            token_id: self.token_id.clone(),
            principal: self.principal.clone(),
            scope: INSPECT_SCOPE_READ.to_string(),
            allowed_sessions: self.allowed_sessions.clone(),
            can_read_traces: self.can_read_traces,
            issued_at_ms: self.issued_at_ms,
            expires_at_ms: self.expires_at_ms,
            revoked: self.revoked,
        }
    }

    fn to_grant(&self) -> InspectGrant {
        InspectGrant {
            token_id: self.token_id.clone(),
            principal: self.principal.clone(),
            allowed_sessions: self.allowed_sessions.clone(),
            can_read_traces: self.can_read_traces,
            issued_at_ms: self.issued_at_ms,
            expires_at_ms: self.expires_at_ms,
        }
    }
}

/// Thread-safe store for short-lived, revocable `inspect:read` Bearer tokens.
///
/// Tokens are minted as `alex_ins_<64-hex-chars>`, stored solely as SHA-256 digests, and
/// validated via constant-time full-scan comparison to avoid timing side-channels.
#[derive(Debug, Default)]
pub struct InspectTokenStore {
    tokens: Mutex<Vec<StoredInspectToken>>,
}

impl InspectTokenStore {
    pub fn new() -> Self {
        Self {
            tokens: Mutex::new(Vec::new()),
        }
    }

    /// Mint a new `inspect:read` token using current UTC time.
    /// Returns `(raw_token, metadata_record)`.
    pub fn mint(
        &self,
        req: InspectTokenMintRequest,
    ) -> Result<(String, InspectTokenRecord), InspectError> {
        self.mint_at(req, utc_ms())
    }

    /// Mint a new `inspect:read` token anchored at an explicit timestamp (UTC ms).
    pub fn mint_at(
        &self,
        req: InspectTokenMintRequest,
        now_ms: u64,
    ) -> Result<(String, InspectTokenRecord), InspectError> {
        let principal = req.principal.trim().to_string();
        if principal.is_empty() || principal.len() > 128 {
            return Err(InspectError::BadRequest(
                "principal must be 1..=128 characters".to_string(),
            ));
        }
        let ttl_ms = req
            .ttl_ms
            .unwrap_or(DEFAULT_INSPECT_TOKEN_TTL_MS)
            .clamp(1, MAX_INSPECT_TOKEN_TTL_MS);
        let expires_at_ms = now_ms.saturating_add(ttl_ms);

        let rng = SystemRandom::new();
        let mut raw_bytes = [0u8; 32];
        rng.fill(&mut raw_bytes).map_err(|_| {
            InspectError::Internal("system CSPRNG unavailable for inspect token mint".to_string())
        })?;
        let raw_token = format!("{INSPECT_TOKEN_PREFIX}{}", encode_hex(&raw_bytes));
        let token_hash = sha256_bytes(raw_token.as_bytes());
        let token_id = format!("ins_{}", encode_hex(&token_hash[..8]));

        let allowed_sessions: Vec<String> = req
            .allowed_sessions
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        let entry = StoredInspectToken {
            token_id,
            token_hash,
            principal,
            allowed_sessions,
            can_read_traces: req.can_read_traces,
            issued_at_ms: now_ms,
            expires_at_ms,
            revoked: false,
        };
        let record = entry.to_record();

        let mut guard = self
            .tokens
            .lock()
            .map_err(|_| InspectError::Internal("inspect token store poisoned".to_string()))?;
        // Prune expired tokens before enforcing cap.
        guard.retain(|t| t.expires_at_ms > now_ms);
        if guard.len() >= MAX_INSPECT_TOKENS {
            // Evict oldest issued token first.
            if let Some((idx, _)) = guard
                .iter()
                .enumerate()
                .min_by_key(|(_, t)| t.issued_at_ms)
            {
                guard.remove(idx);
            }
        }
        guard.push(entry);
        Ok((raw_token, record))
    }

    /// Validate a raw `alex_ins_<hex>` token against current UTC time.
    pub fn validate(&self, raw_token: &str) -> Result<InspectGrant, InspectError> {
        self.validate_at(raw_token, utc_ms())
    }

    /// Validate a raw `alex_ins_<hex>` token at an explicit timestamp (UTC ms) using
    /// constant-time digest comparison across all stored entries.
    pub fn validate_at(&self, raw_token: &str, now_ms: u64) -> Result<InspectGrant, InspectError> {
        let trimmed = raw_token.trim();
        let Some(hex_part) = trimmed.strip_prefix(INSPECT_TOKEN_PREFIX) else {
            return Err(InspectError::Unauthorized(
                "unauthorized: inspect endpoint requires an `alex_ins_` scoped inspect:read token"
                    .to_string(),
            ));
        };
        if hex_part.len() != INSPECT_TOKEN_HEX_LEN
            || !hex_part.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(InspectError::Unauthorized(
                "unauthorized: malformed inspect:read token".to_string(),
            ));
        }

        let presented_hash = sha256_bytes(trimmed.as_bytes());
        let guard = self
            .tokens
            .lock()
            .map_err(|_| InspectError::Internal("inspect token store poisoned".to_string()))?;

        // Constant-time full scan: always compare against every stored token hash so timing
        // does not reveal which slot matched or whether a token exists.
        let mut matched: Option<&StoredInspectToken> = None;
        for entry in guard.iter() {
            if constant_time::verify_slices_are_equal(&entry.token_hash, &presented_hash).is_ok() {
                matched = Some(entry);
            }
        }

        let Some(entry) = matched else {
            return Err(InspectError::Unauthorized(
                "unauthorized: invalid inspect:read token".to_string(),
            ));
        };
        if entry.revoked {
            return Err(InspectError::Unauthorized(
                "unauthorized: inspect:read token has been revoked".to_string(),
            ));
        }
        if entry.expires_at_ms <= now_ms {
            return Err(InspectError::Unauthorized(
                "unauthorized: inspect:read token has expired".to_string(),
            ));
        }
        Ok(entry.to_grant())
    }

    /// Authenticate an HTTP `Authorization: Bearer <token>` header value.
    pub fn authenticate_bearer(
        &self,
        authorization_header: Option<&str>,
    ) -> Result<InspectGrant, InspectError> {
        self.authenticate_bearer_at(authorization_header, utc_ms())
    }

    /// Authenticate an HTTP `Authorization: Bearer <token>` header value at `now_ms`.
    pub fn authenticate_bearer_at(
        &self,
        authorization_header: Option<&str>,
        now_ms: u64,
    ) -> Result<InspectGrant, InspectError> {
        let raw_hdr = authorization_header
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                InspectError::Unauthorized(
                    "unauthorized: missing Authorization: Bearer <inspect_token> header"
                        .to_string(),
                )
            })?;
        let mut parts = raw_hdr.split_whitespace();
        let scheme = parts.next().unwrap_or("");
        let token = parts.next().unwrap_or("");
        if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() || parts.next().is_some() {
            return Err(InspectError::Unauthorized(
                "unauthorized: expected `Authorization: Bearer <inspect_token>`".to_string(),
            ));
        }
        self.validate_at(token, now_ms)
    }

    /// Revoke a token by its raw secret using constant-time digest matching.
    pub fn revoke_by_token(&self, raw_token: &str) -> bool {
        let trimmed = raw_token.trim();
        if !trimmed.starts_with(INSPECT_TOKEN_PREFIX) {
            return false;
        }
        let presented_hash = sha256_bytes(trimmed.as_bytes());
        let Ok(mut guard) = self.tokens.lock() else {
            return false;
        };
        let mut revoked_any = false;
        for entry in guard.iter_mut() {
            if constant_time::verify_slices_are_equal(&entry.token_hash, &presented_hash).is_ok()
                && !entry.revoked
            {
                entry.revoked = true;
                revoked_any = true;
            }
        }
        revoked_any
    }

    /// Revoke a token by its opaque `token_id`.
    pub fn revoke_by_id(&self, token_id: &str) -> bool {
        let Ok(mut guard) = self.tokens.lock() else {
            return false;
        };
        let mut revoked_any = false;
        for entry in guard.iter_mut() {
            if entry.token_id == token_id && !entry.revoked {
                entry.revoked = true;
                revoked_any = true;
            }
        }
        revoked_any
    }

    /// Revoke all active tokens belonging to `principal`.
    pub fn revoke_principal(&self, principal: &str) -> usize {
        let Ok(mut guard) = self.tokens.lock() else {
            return 0;
        };
        let mut count = 0usize;
        for entry in guard.iter_mut() {
            if entry.principal == principal && !entry.revoked {
                entry.revoked = true;
                count += 1;
            }
        }
        count
    }

    /// List token metadata records (never returns raw token secrets).
    pub fn list(&self) -> Vec<InspectTokenRecord> {
        self.tokens
            .lock()
            .map(|g| g.iter().map(StoredInspectToken::to_record).collect())
            .unwrap_or_default()
    }
}

/// Single canonical split firewall for agent-readable traces.
///
/// Default-deny allowlist: returns `true` ONLY for `"train"` or splits starting with `"dev"`
/// (case-insensitive, trimmed), while explicitly rejecting any protected benchmark marker
/// (`holdout`, `heldout`, `promotion`, `probe`) even when embedded inside a `"dev*"` label.
/// Empty, `"test"`, `"eval"`, `"holdout"`, `"heldout"`, `"promotion"`, `"probe"`, and unknown
/// splits all return `false`.
pub fn is_agent_readable_split(split: &str) -> bool {
    let normalized = split.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return false;
    }
    if normalized.contains("holdout")
        || normalized.contains("heldout")
        || normalized.contains("promotion")
        || normalized.contains("probe")
    {
        return false;
    }
    normalized == "train" || normalized.starts_with("dev")
}

/// Shared context required to serve `/_alex/inspect/*` endpoints.
#[derive(Clone)]
pub struct InspectionContext {
    pub instance_id: String,
    pub session_id: String,
    pub model: String,
    pub version: String,
    pub layout: AlexVolumeLayout,
    pub tokens: Arc<InspectTokenStore>,
    pub flight_recorder: Option<Arc<FlightRecorder>>,
    pub jobs: Option<Arc<JobStore>>,
    pub state_db: Option<StateDb>,
    pub cycle_store: Option<Arc<CycleStore>>,
    pub plugin_status: Value,
}

impl InspectionContext {
    pub fn new(
        instance_id: impl Into<String>,
        session_id: impl Into<String>,
        model: impl Into<String>,
        layout: AlexVolumeLayout,
        tokens: Arc<InspectTokenStore>,
    ) -> Self {
        Self {
            instance_id: instance_id.into(),
            session_id: session_id.into(),
            model: model.into(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            layout,
            tokens,
            flight_recorder: None,
            jobs: None,
            state_db: None,
            cycle_store: None,
            plugin_status: json!({ "status": "ok", "plugins": [] }),
        }
    }
}

/// Trace episode metadata (`alex.trace.v1`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceEpisodeMeta {
    pub episode_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_episode_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness_commit_after: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_gen_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed: Option<u64>,
    #[serde(default)]
    pub split: String,
    #[serde(default)]
    pub provenance: String,
    #[serde(default = "default_episode_status")]
    pub status: String,
    #[serde(default)]
    pub started_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_ms: Option<u64>,
    #[serde(default = "default_true")]
    pub complete: bool,
}

fn default_episode_status() -> String {
    "incomplete".to_string()
}

fn default_true() -> bool {
    true
}

/// Content-addressed media reference attached to a trace step or episode.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceMediaRef {
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modality: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
}

/// Ordered trajectory step in an episode.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceStep {
    pub seq: u64,
    #[serde(default)]
    pub ts_utc_ms: u64,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    #[serde(default)]
    pub payload: Value,
    #[serde(default)]
    pub media_refs: Vec<TraceMediaRef>,
}

/// Independent evaluator-only outcome record (never forged by the acting agent).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvaluatorOutcome {
    #[serde(default)]
    pub outcome_id: String,
    pub episode_id: String,
    pub evaluator_kind: String,
    pub verdict: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scorer_rev: Option<String>,
    #[serde(default)]
    pub recorded_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub veto: Option<String>,
}

/// Full parsed trace episode loaded from `$ALEX_DIR/runtime/traces/`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceEpisode {
    pub meta: TraceEpisodeMeta,
    #[serde(default)]
    pub steps: Vec<TraceStep>,
    #[serde(default)]
    pub media_refs: Vec<TraceMediaRef>,
    #[serde(default)]
    pub outcomes: Vec<EvaluatorOutcome>,
}

/// Unified HTTP dispatcher ready to mount on `/_alex/inspect/*`.
///
/// Enforces:
/// - `GET` only (`405 Method Not Allowed` on any mutation method)
/// - No credentials in URL query parameters (`400 Bad Request`)
/// - Scoped `inspect:read` Bearer token authentication (`401 Unauthorized`)
pub async fn handle_inspect_request(
    ctx: &InspectionContext,
    method: &str,
    raw_target: &str,
    authorization_header: Option<&str>,
) -> InspectHttpResponse {
    if !method.eq_ignore_ascii_case("GET") {
        return InspectError::MethodNotAllowed(format!(
            "method `{method}` not allowed on read-only `/_alex/inspect/*` endpoints"
        ))
        .to_response();
    }
    if has_query_token_param(raw_target) {
        return InspectError::BadRequest(
            "credentials must not be passed in URL query parameters; use Authorization: Bearer"
                .to_string(),
        )
        .to_response();
    }

    let grant = match ctx.tokens.authenticate_bearer(authorization_header) {
        Ok(g) => g,
        Err(e) => return e.to_response(),
    };

    let (path, raw_query) = raw_target
        .split_once('?')
        .map(|(p, q)| (p, Some(q)))
        .unwrap_or((raw_target, None));
    let query = parse_query_params(raw_query.unwrap_or(""));

    let result = match path {
        "/_alex/inspect/status" => handle_status(ctx, &grant).await,
        "/_alex/inspect/repo" => handle_repo(ctx, &grant, &query),
        "/_alex/inspect/tasks" => handle_tasks(ctx, &grant, &query).await,
        "/_alex/inspect/traces" => handle_traces_list(ctx, &grant, &query),
        _ if path.starts_with("/_alex/inspect/traces/") => {
            let raw_id = &path["/_alex/inspect/traces/".len()..];
            let decoded_id = percent_decode(raw_id)
                .map_err(|_| InspectError::BadRequest("malformed percent-encoding in episode_id".to_string()));
            match decoded_id {
                Ok(ep_id) => handle_trace_episode(ctx, &grant, &ep_id),
                Err(e) => Err(e),
            }
        }
        _ => Err(InspectError::NotFound(format!(
            "unknown inspection endpoint `{path}`"
        ))),
    };

    match result {
        Ok(body) => InspectHttpResponse::ok(body),
        Err(err) => err.to_response(),
    }
}

/// `GET /_alex/inspect/status`
///
/// Returns instance metadata, active `repo/` HEAD SHA, `refs/alex/good`, model,
/// non-Owner scoped flight-recorder summary, and plugin status.
pub async fn handle_status(
    ctx: &InspectionContext,
    grant: &InspectGrant,
) -> Result<Value, InspectError> {
    let head_sha = git_rev_parse_opt(&ctx.layout.repo_dir, "HEAD");
    let good_ref_sha = git_rev_parse_opt(&ctx.layout.repo_dir, "refs/alex/good");
    let repo_initialized = ctx.layout.repo_dir.join(".git").exists();

    let scope = grant.to_session_scope(&ctx.session_id);
    debug_assert_ne!(
        scope.role,
        CallerRole::Owner,
        "inspect:read grant must never resolve to Owner"
    );

    let flight_recorder_summary = match &ctx.flight_recorder {
        Some(fr) => fr.scoped_snapshot(&scope, 5).await.map(|snap| {
            json!({
                "schema": snap.get("schema").cloned().unwrap_or(Value::Null),
                "boot_utc_ms": snap.get("boot_utc_ms").cloned().unwrap_or(Value::Null),
                "monotonic_ms": snap.get("monotonic_ms").cloned().unwrap_or(Value::Null),
                "total_bytes": snap.get("total_bytes").cloned().unwrap_or(Value::Null),
                "max_bytes": snap.get("max_bytes").cloned().unwrap_or(Value::Null),
                "llm_turns_count": snap.get("llm_turns").and_then(Value::as_array).map(|a| a.len()).unwrap_or(0),
                "voice_turns_count": snap.get("voice_turns").and_then(Value::as_array).map(|a| a.len()).unwrap_or(0),
                "errors_count": snap.get("errors").and_then(Value::as_array).map(|a| a.len()).unwrap_or(0),
                "incidents_count": snap.get("incidents").and_then(Value::as_array).map(|a| a.len()).unwrap_or(0),
            })
        }),
        None => None,
    };

    Ok(json!({
        "ok": true,
        "schema": INSPECT_SCHEMA_VERSION,
        "instance_id": ctx.instance_id,
        "session_id": ctx.session_id,
        "version": ctx.version,
        "model": ctx.model,
        "auth": {
            "token_id": grant.token_id,
            "principal": grant.principal,
            "scope": INSPECT_SCOPE_READ,
            "role": scope.role_str(),
            "can_read_traces": grant.can_read_traces,
            "allowed_sessions": grant.allowed_sessions,
        },
        "repo": {
            "initialized": repo_initialized,
            "head_sha": head_sha,
            "good_ref_sha": good_ref_sha,
        },
        "flight_recorder": flight_recorder_summary,
        "plugins": redact_trace_value(&ctx.plugin_status),
    }))
}

/// `GET /_alex/inspect/repo?action=log|show|diff&rev=...&path=...&limit=...`
///
/// Safe read-only git inspection of `$ALEX_DIR/repo/` with strict input validation
/// preventing flag injection, path traversal, `.git` disclosure, and secret leaks.
pub fn handle_repo(
    ctx: &InspectionContext,
    _grant: &InspectGrant,
    query: &HashMap<String, String>,
) -> Result<Value, InspectError> {
    let action = query
        .get("action")
        .map(String::as_str)
        .unwrap_or("log")
        .trim();
    if !matches!(action, "log" | "show" | "diff") {
        return Err(InspectError::BadRequest(format!(
            "invalid repo action `{action}`; expected one of: log, show, diff"
        )));
    }

    let rev = match query.get("rev").map(String::as_str).map(str::trim) {
        Some("") | None => None,
        Some(r) => {
            validate_git_rev(r)?;
            Some(r)
        }
    };
    let path = match query.get("path").map(String::as_str).map(str::trim) {
        Some("") | None => None,
        Some(p) => {
            validate_repo_path(p)?;
            Some(p)
        }
    };
    let limit = parse_limit(query.get("limit"))?;

    if !ctx.layout.repo_dir.join(".git").exists() {
        return Err(InspectError::NotFound(
            "identity repo is not initialized".to_string(),
        ));
    }

    match action {
        "log" => repo_log(&ctx.layout.repo_dir, rev, path, limit),
        "show" => repo_show(&ctx.layout.repo_dir, rev.unwrap_or("HEAD"), path),
        "diff" => repo_diff(&ctx.layout.repo_dir, rev, path),
        _ => unreachable!(),
    }
}

/// `GET /_alex/inspect/tasks?state=...&id=...&limit=...&offset=...`
///
/// Bounded, paginated read-only task/job inspection.
pub async fn handle_tasks(
    ctx: &InspectionContext,
    _grant: &InspectGrant,
    query: &HashMap<String, String>,
) -> Result<Value, InspectError> {
    let limit = parse_limit(query.get("limit"))?;
    let offset = parse_offset(query.get("offset"))?;
    let id = query
        .get("id")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let state_filter = query
        .get("state")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    if let Some(task_id) = id {
        if let Some(db) = &ctx.state_db
            && let Ok(Some(row)) = db.get_task(task_id)
        {
            return Ok(json!({
                "ok": true,
                "schema": INSPECT_SCHEMA_VERSION,
                "task": sanitize_task_row_value(&row),
            }));
        }
        if let Some(jobs_store) = &ctx.jobs
            && let Some(job) = jobs_store.get(task_id).await
        {
            return Ok(json!({
                "ok": true,
                "schema": INSPECT_SCHEMA_VERSION,
                "task": sanitize_job_value(&job),
            }));
        }
        return Err(InspectError::NotFound(format!(
            "task `{task_id}` not found"
        )));
    }

    if let Some(raw) = state_filter.as_deref()
        && !matches!(
            raw,
            "queued" | "waiting" | "running" | "succeeded" | "failed" | "cancelled" | "active" | "terminal"
        )
    {
        return Err(InspectError::BadRequest(format!(
            "invalid task state `{raw}`; expected queued|waiting|running|succeeded|failed|cancelled|active|terminal"
        )));
    }

    let mut combined: Vec<Value> = Vec::new();
    let mut seen_ids: std::collections::HashSet<String> = std::collections::HashSet::new();

    if let Some(db) = &ctx.state_db
        && let Ok(rows) = db.list_tasks(None)
    {
        for row in rows {
            let matches_state = match state_filter.as_deref() {
                None => true,
                Some("terminal") => row.state == "terminal",
                Some("active") => row.state != "terminal",
                Some("queued") => row.state == "queued",
                Some("waiting") => row.state == "waiting",
                Some("running") => row.state == "running",
                Some("succeeded") => {
                    row.state == "terminal" && row.exit_reason.as_deref() == Some("ok")
                }
                Some("failed") => {
                    row.state == "terminal"
                        && matches!(
                            row.exit_reason.as_deref(),
                            Some("failed" | "expired" | "lost")
                        )
                }
                Some("cancelled") => {
                    row.state == "terminal" && row.exit_reason.as_deref() == Some("cancelled")
                }
                Some(_) => false,
            };
            if matches_state {
                seen_ids.insert(row.id.clone());
                combined.push(sanitize_task_row_value(&row));
            }
        }
    }

    if let Some(jobs_store) = &ctx.jobs {
        let all_jobs = jobs_store.list(None, None).await;
        let filtered: Vec<AlexJob> = match state_filter.as_deref() {
            None => all_jobs,
            Some("terminal") => all_jobs
                .into_iter()
                .filter(|j| j.status.is_terminal())
                .collect(),
            Some("active") => all_jobs
                .into_iter()
                .filter(|j| !j.status.is_terminal())
                .collect(),
            Some("waiting") => Vec::new(),
            Some(raw) => {
                let status = JobStatus::parse(raw).ok_or_else(|| {
                    InspectError::BadRequest(format!(
                        "invalid task state `{raw}`; expected queued|waiting|running|succeeded|failed|cancelled|active|terminal"
                    ))
                })?;
                all_jobs.into_iter().filter(|j| j.status == status).collect()
            }
        };
        for job in filtered {
            if seen_ids.insert(job.id.clone()) {
                combined.push(sanitize_job_value(&job));
            }
        }
    }

    let total = combined.len();
    let page: Vec<Value> = combined.into_iter().skip(offset).take(limit).collect();
    let has_more = offset.saturating_add(page.len()) < total;

    Ok(json!({
        "ok": true,
        "schema": INSPECT_SCHEMA_VERSION,
        "total": total,
        "offset": offset,
        "limit": limit,
        "has_more": has_more,
        "tasks": page,
    }))
}

/// `GET /_alex/inspect/traces?harness_commit=...&model=...&split=...&provenance=...&verdict=...&seed=...&limit=...`
///
/// Bounded episode list with deterministic hash-seeded failure-first sampling, strictly
/// filtered through `is_agent_readable_split` and token trace/session scopes.
pub fn handle_traces_list(
    ctx: &InspectionContext,
    grant: &InspectGrant,
    query: &HashMap<String, String>,
) -> Result<Value, InspectError> {
    if !grant.can_read_traces {
        return Err(InspectError::Forbidden(
            "forbidden: inspect token does not grant `can_read_traces`".to_string(),
        ));
    }

    if let Some(requested_split) = query.get("split").map(|s| s.trim()).filter(|s| !s.is_empty())
        && !is_agent_readable_split(requested_split)
    {
        return Err(InspectError::Forbidden(format!(
            "forbidden: split `{requested_split}` is denied by the agent-readable split allowlist"
        )));
    }

    let limit = parse_limit(query.get("limit"))?;
    let seed = parse_seed(query.get("seed"))?;
    let filter_commit = query.get("harness_commit").map(|s| s.trim()).filter(|s| !s.is_empty());
    let filter_model = query.get("model").map(|s| s.trim()).filter(|s| !s.is_empty());
    let filter_split = query.get("split").map(|s| s.trim()).filter(|s| !s.is_empty());
    let filter_provenance = query.get("provenance").map(|s| s.trim()).filter(|s| !s.is_empty());
    let filter_verdict = query.get("verdict").map(|s| s.trim()).filter(|s| !s.is_empty());

    let external_outcomes = load_external_outcomes(&ctx.layout.traces_dir);
    let mut episodes = load_all_episodes(&ctx.layout.traces_dir, &external_outcomes);
    if let Some(db) = &ctx.state_db {
        for sql_ep in load_sqlite_episodes(db) {
            if let Some(existing) = episodes
                .iter_mut()
                .find(|e| e.meta.episode_id == sql_ep.meta.episode_id)
            {
                for o in sql_ep.outcomes {
                    if !existing
                        .outcomes
                        .iter()
                        .any(|eo| !o.outcome_id.is_empty() && eo.outcome_id == o.outcome_id)
                    {
                        existing.outcomes.push(o);
                    }
                }
            } else {
                episodes.push(sql_ep);
            }
        }
    }

    // Enforce split firewall + session scope + query filters.
    episodes.retain(|ep| {
        if !is_agent_readable_split(&ep.meta.split) {
            return false;
        }
        if let Some(sid) = ep.meta.session_id.as_deref()
            && !grant.allows_session(sid)
        {
            return false;
        }
        if let Some(want_commit) = filter_commit
            && ep.meta.harness_commit.as_deref() != Some(want_commit)
        {
            return false;
        }
        if let Some(want_model) = filter_model
            && ep.meta.model.as_deref() != Some(want_model)
        {
            return false;
        }
        if let Some(want_split) = filter_split
            && !ep.meta.split.eq_ignore_ascii_case(want_split)
        {
            return false;
        }
        if let Some(want_prov) = filter_provenance
            && !ep.meta.provenance.eq_ignore_ascii_case(want_prov)
        {
            return false;
        }
        if let Some(want_verdict) = filter_verdict {
            let eff = effective_verdict(ep);
            if !eff.eq_ignore_ascii_case(want_verdict) {
                return false;
            }
        }
        true
    });

    // Deterministic hash-seeded failure-first ordering:
    // Priority 0: fail / failed
    // Priority 1: inconclusive / incomplete / cancelled
    // Priority 2: pass / completed
    // Priority 3: unknown / other
    // Within each priority bucket, sort by SHA-256(format!("{seed}:{episode_id}")).
    episodes.sort_by(|a, b| {
        let pa = failure_first_rank(a);
        let pb = failure_first_rank(b);
        pa.cmp(&pb)
            .then_with(|| {
                let ha = seeded_episode_rank(seed, &a.meta.episode_id);
                let hb = seeded_episode_rank(seed, &b.meta.episode_id);
                ha.cmp(&hb)
            })
            .then_with(|| a.meta.episode_id.cmp(&b.meta.episode_id))
    });

    let total_matched = episodes.len();
    let summaries: Vec<Value> = episodes
        .into_iter()
        .take(limit)
        .map(|ep| {
            let verdict = effective_verdict(&ep);
            json!({
                "episode_id": ep.meta.episode_id,
                "parent_episode_id": ep.meta.parent_episode_id,
                "session_id": ep.meta.session_id,
                "surface": ep.meta.surface,
                "harness_commit": ep.meta.harness_commit,
                "harness_commit_after": ep.meta.harness_commit_after,
                "model": ep.meta.model,
                "checkpoint_gen_id": ep.meta.checkpoint_gen_id,
                "task_id": ep.meta.task_id,
                "attempt_id": ep.meta.attempt_id,
                "seed": ep.meta.seed,
                "split": ep.meta.split,
                "provenance": ep.meta.provenance,
                "status": ep.meta.status,
                "verdict": verdict,
                "complete": ep.meta.complete,
                "started_at_ms": ep.meta.started_at_ms,
                "finished_at_ms": ep.meta.finished_at_ms,
                "step_count": ep.steps.len(),
                "media_count": count_episode_media(&ep),
                "outcome_count": ep.outcomes.len(),
            })
        })
        .collect();

    Ok(json!({
        "ok": true,
        "schema": TRACE_SCHEMA_VERSION,
        "split_firewall": "allowlist(train,dev*)",
        "sampling": "failure_first_hash_seeded",
        "seed": seed,
        "limit": limit,
        "total_matched": total_matched,
        "returned": summaries.len(),
        "episodes": summaries,
    }))
}

/// `GET /_alex/inspect/traces/<episode_id>`
///
/// Returns full ordered trajectory, content-addressed media refs, and independent evaluator
/// outcomes. Returns `403 Forbidden` for any non-allowlisted split or out-of-scope session,
/// and redacts all secrets and forbidden inline reward/oracle fields.
pub fn handle_trace_episode(
    ctx: &InspectionContext,
    grant: &InspectGrant,
    episode_id: &str,
) -> Result<Value, InspectError> {
    if !grant.can_read_traces {
        return Err(InspectError::Forbidden(
            "forbidden: inspect token does not grant `can_read_traces`".to_string(),
        ));
    }
    validate_episode_id(episode_id)?;

    let external_outcomes = load_external_outcomes(&ctx.layout.traces_dir);
    let file_ep = load_episode_by_id(&ctx.layout.traces_dir, episode_id, &external_outcomes);
    let sql_ep = ctx
        .state_db
        .as_ref()
        .and_then(|db| load_sqlite_episode_by_id(db, episode_id));
    let mut ep = match (file_ep, sql_ep) {
        (Some(mut f), Some(s)) => {
            for o in s.outcomes {
                if !f
                    .outcomes
                    .iter()
                    .any(|eo| !o.outcome_id.is_empty() && eo.outcome_id == o.outcome_id)
                {
                    f.outcomes.push(o);
                }
            }
            f
        }
        (Some(f), None) => f,
        (None, Some(s)) => s,
        (None, None) => {
            return Err(InspectError::NotFound(format!(
                "episode `{episode_id}` not found"
            )));
        }
    };

    if !is_agent_readable_split(&ep.meta.split) {
        return Err(InspectError::Forbidden(
            "forbidden: episode belongs to a non-agent-readable split".to_string(),
        ));
    }
    if let Some(sid) = ep.meta.session_id.as_deref()
        && !grant.allows_session(sid)
    {
        return Err(InspectError::Forbidden(
            "forbidden: episode session is outside this inspect token's allowed_sessions"
                .to_string(),
        ));
    }

    // Order trajectory deterministically by (seq, ts_utc_ms).
    ep.steps
        .sort_by(|a, b| a.seq.cmp(&b.seq).then_with(|| a.ts_utc_ms.cmp(&b.ts_utc_ms)));

    // Redact every step payload and collect deduplicated media refs.
    let mut media_refs = ep.media_refs.clone();
    let mut redacted_steps: Vec<Value> = Vec::with_capacity(ep.steps.len());
    let mut approx_bytes = 0usize;
    let mut truncated = false;

    for step in &ep.steps {
        for m in &step.media_refs {
            if !media_refs.iter().any(|existing| existing.sha256 == m.sha256) {
                media_refs.push(m.clone());
            }
        }
        let step_val = json!({
            "seq": step.seq,
            "ts_utc_ms": step.ts_utc_ms,
            "kind": step.kind,
            "call_id": step.call_id,
            "actor": step.actor,
            "payload": redact_trace_value(&step.payload),
            "media_refs": step.media_refs,
        });
        let step_size = serde_json::to_string(&step_val).map(|s| s.len()).unwrap_or(0);
        if approx_bytes.saturating_add(step_size) > MAX_TRACE_RESPONSE_BYTES {
            truncated = true;
            break;
        }
        approx_bytes = approx_bytes.saturating_add(step_size);
        redacted_steps.push(step_val);
    }

    let meta_val = redact_trace_value(&serde_json::to_value(&ep.meta).unwrap_or(Value::Null));
    let outcomes_val: Vec<Value> = ep
        .outcomes
        .iter()
        .map(|o| {
            json!({
                "outcome_id": o.outcome_id,
                "episode_id": o.episode_id,
                "evaluator_kind": o.evaluator_kind,
                "verdict": o.verdict,
                "scorer_rev": o.scorer_rev,
                "recorded_at_ms": o.recorded_at_ms,
                "evidence_digest": o.evidence_digest,
                "veto": o.veto.as_deref().map(redact_secrets_str),
            })
        })
        .collect();

    Ok(json!({
        "ok": true,
        "schema": TRACE_SCHEMA_VERSION,
        "episode_id": ep.meta.episode_id,
        "redacted": true,
        "truncated": truncated,
        "total_steps": ep.steps.len(),
        "returned_steps": redacted_steps.len(),
        "verdict": effective_verdict(&ep),
        "meta": meta_val,
        "steps": redacted_steps,
        "media_refs": media_refs,
        "outcomes": outcomes_val,
    }))
}

// ---------------------------------------------------------------------------
// Git read-only helpers + strict flag-injection / path-traversal validation
// ---------------------------------------------------------------------------

/// Validate a git revision or range specifier strictly against flag injection and shell/spec abuse.
pub fn validate_git_rev(rev: &str) -> Result<(), InspectError> {
    if rev.is_empty() || rev.len() > 128 {
        return Err(InspectError::BadRequest(
            "invalid git rev: must be 1..=128 characters".to_string(),
        ));
    }
    if rev.starts_with('-') {
        return Err(InspectError::BadRequest(
            "invalid git rev: leading `-` is rejected (flag injection defense)".to_string(),
        ));
    }
    if rev.contains("...")
        || rev.contains("@{")
        || rev.contains(':')
        || rev.contains('\\')
        || rev.starts_with('/')
        || rev.ends_with('/')
        || rev.contains("//")
    {
        return Err(InspectError::BadRequest(format!(
            "invalid git rev `{rev}`: disallowed syntax"
        )));
    }
    if !rev
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'^' | b'~' | b'-'))
    {
        return Err(InspectError::BadRequest(format!(
            "invalid git rev `{rev}`: contains disallowed characters"
        )));
    }
    // If a range `A..B` is provided, validate both endpoints so neither starts with `-` or is empty.
    if let Some((left, right)) = rev.split_once("..")
        && (left.is_empty()
            || right.is_empty()
            || left.starts_with('-')
            || right.starts_with('-')
            || right.contains(".."))
    {
        return Err(InspectError::BadRequest(format!(
            "invalid git rev range `{rev}`"
        )));
    }
    Ok(())
}

/// Validate a repository-relative file path strictly against traversal, flag injection, `.git`,
/// and secret file patterns.
pub fn validate_repo_path(path: &str) -> Result<(), InspectError> {
    if path.is_empty() || path.len() > 512 {
        return Err(InspectError::BadRequest(
            "invalid repo path: must be 1..=512 characters".to_string(),
        ));
    }
    if path.starts_with('-') {
        return Err(InspectError::BadRequest(
            "invalid repo path: leading `-` is rejected (flag injection defense)".to_string(),
        ));
    }
    if path.contains('\0')
        || path.contains('\\')
        || path.contains(':')
        || path.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(InspectError::BadRequest(format!(
            "invalid repo path `{path}`: disallowed control or separator characters"
        )));
    }
    let p = Path::new(path);
    if p.is_absolute() {
        return Err(InspectError::BadRequest(
            "invalid repo path: absolute paths are forbidden".to_string(),
        ));
    }
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                let lower = s.to_ascii_lowercase();
                if lower == ".git" || lower == ".env" || lower.starts_with(".env.") {
                    return Err(InspectError::Forbidden(format!(
                        "forbidden repo path component `{s}`"
                    )));
                }
                if lower.ends_with(".key")
                    || lower.ends_with(".pem")
                    || lower.ends_with(".p12")
                    || lower.ends_with(".pfx")
                    || lower.contains("secret")
                    || lower.contains("credential")
                {
                    return Err(InspectError::Forbidden(format!(
                        "forbidden sensitive repo path `{path}`"
                    )));
                }
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(InspectError::BadRequest(format!(
                    "invalid repo path `{path}`: path traversal is forbidden"
                )));
            }
            Component::CurDir => {}
        }
    }
    Ok(())
}

fn run_git_readonly(repo_dir: &Path, args: &[&str]) -> Result<(i32, String, String), InspectError> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .arg("-c")
        .arg("core.fsmonitor=false")
        .arg("-c")
        .arg("core.hooksPath=/dev/null")
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| InspectError::Internal(format!("spawning git: {e}")))?;
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    Ok((code, stdout, stderr))
}

fn git_rev_parse_opt(repo_dir: &Path, rev: &str) -> Option<String> {
    if !repo_dir.join(".git").exists() {
        return None;
    }
    let (code, stdout, _) =
        run_git_readonly(repo_dir, &["rev-parse", "--verify", "--quiet", rev]).ok()?;
    if code == 0 {
        let sha = stdout.trim();
        if !sha.is_empty() {
            return Some(sha.to_string());
        }
    }
    None
}

fn repo_log(
    repo_dir: &Path,
    rev: Option<&str>,
    path: Option<&str>,
    limit: usize,
) -> Result<Value, InspectError> {
    let max_count = format!("--max-count={limit}");
    let mut args: Vec<&str> = vec![
        "log",
        "--no-color",
        &max_count,
        "--format=%H%x1f%P%x1f%aI%x1f%an%x1f%s",
        "--end-of-options",
    ];
    if let Some(r) = rev {
        args.push(r);
    }
    args.push("--");
    if let Some(p) = path {
        args.push(p);
    }

    let (code, stdout, stderr) = run_git_readonly(repo_dir, &args)?;
    if code != 0 {
        return Err(InspectError::NotFound(format!(
            "git log failed: {}",
            redact_secrets_str(stderr.trim())
        )));
    }

    let mut commits = Vec::new();
    for line in stdout.lines().filter(|l| !l.trim().is_empty()) {
        let mut parts = line.split('\x1f');
        let sha = parts.next().unwrap_or("").to_string();
        let parents: Vec<String> = parts
            .next()
            .unwrap_or("")
            .split_whitespace()
            .map(String::from)
            .collect();
        let authored_at = parts.next().unwrap_or("").to_string();
        let author = parts.next().unwrap_or("").to_string();
        let subject = redact_secrets_str(parts.next().unwrap_or(""));
        commits.push(json!({
            "sha": sha,
            "parents": parents,
            "authored_at": authored_at,
            "author": author,
            "subject": subject,
        }));
    }

    Ok(json!({
        "ok": true,
        "schema": INSPECT_SCHEMA_VERSION,
        "action": "log",
        "rev": rev,
        "path": path,
        "limit": limit,
        "commits": commits,
    }))
}

fn repo_show(repo_dir: &Path, rev: &str, path: Option<&str>) -> Result<Value, InspectError> {
    if let Some(p) = path {
        // Blob read at `<rev>:<path>` (both `rev` and `path` already strictly validated).
        if rev.contains("..") {
            return Err(InspectError::BadRequest(
                "repo show with `path` requires a single revision, not a range".to_string(),
            ));
        }
        let spec = format!("{rev}:{p}");
        let (code, stdout, stderr) =
            run_git_readonly(repo_dir, &["show", "--no-color", "--end-of-options", &spec])?;
        if code != 0 {
            return Err(InspectError::NotFound(format!(
                "git show `{spec}` failed: {}",
                redact_secrets_str(stderr.trim())
            )));
        }
        let (content, truncated) = bound_and_redact(&stdout, MAX_REPO_OUTPUT_BYTES);
        return Ok(json!({
            "ok": true,
            "schema": INSPECT_SCHEMA_VERSION,
            "action": "show",
            "rev": rev,
            "path": p,
            "truncated": truncated,
            "content": content,
        }));
    }

    let (code, stdout, stderr) = run_git_readonly(
        repo_dir,
        &[
            "show",
            "--no-color",
            "--stat",
            "--patch",
            "--end-of-options",
            rev,
            "--",
        ],
    )?;
    if code != 0 {
        return Err(InspectError::NotFound(format!(
            "git show `{rev}` failed: {}",
            redact_secrets_str(stderr.trim())
        )));
    }
    let (content, truncated) = bound_and_redact(&stdout, MAX_REPO_OUTPUT_BYTES);
    Ok(json!({
        "ok": true,
        "schema": INSPECT_SCHEMA_VERSION,
        "action": "show",
        "rev": rev,
        "path": Value::Null,
        "truncated": truncated,
        "content": content,
    }))
}

fn repo_diff(repo_dir: &Path, rev: Option<&str>, path: Option<&str>) -> Result<Value, InspectError> {
    let mut args: Vec<&str> = vec!["diff", "--no-color", "--end-of-options"];
    match rev {
        Some(r) if r.contains("..") => {
            args.push(r);
        }
        Some(r) => {
            args.push(r);
            args.push("HEAD");
        }
        None => {
            args.push("HEAD");
        }
    }
    args.push("--");
    if let Some(p) = path {
        args.push(p);
    }

    let (code, stdout, stderr) = run_git_readonly(repo_dir, &args)?;
    if code != 0 {
        return Err(InspectError::NotFound(format!(
            "git diff failed: {}",
            redact_secrets_str(stderr.trim())
        )));
    }
    let (diff, truncated) = bound_and_redact(&stdout, MAX_REPO_OUTPUT_BYTES);
    Ok(json!({
        "ok": true,
        "schema": INSPECT_SCHEMA_VERSION,
        "action": "diff",
        "rev": rev,
        "path": path,
        "truncated": truncated,
        "diff": diff,
    }))
}

// ---------------------------------------------------------------------------
// Trace storage & deterministic hash-seeded failure-first sampling
// ---------------------------------------------------------------------------

fn validate_episode_id(id: &str) -> Result<(), InspectError> {
    let trimmed = id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.contains("..")
        || trimmed.starts_with('.')
        || trimmed.starts_with('-')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(InspectError::BadRequest(format!(
            "invalid episode_id `{id}`"
        )));
    }
    Ok(())
}

fn load_external_outcomes(traces_dir: &Path) -> HashMap<String, Vec<EvaluatorOutcome>> {
    let mut map: HashMap<String, Vec<EvaluatorOutcome>> = HashMap::new();
    let outcomes_path = traces_dir.join("outcomes.jsonl");
    let Ok(raw) = fs::read_to_string(&outcomes_path) else {
        return map;
    };
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(outcome) = serde_json::from_str::<EvaluatorOutcome>(trimmed) {
            map.entry(outcome.episode_id.clone())
                .or_default()
                .push(outcome);
        }
    }
    map
}

fn load_all_episodes(
    traces_dir: &Path,
    external_outcomes: &HashMap<String, Vec<EvaluatorOutcome>>,
) -> Vec<TraceEpisode> {
    let Ok(entries) = fs::read_dir(traces_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if fname == "outcomes.jsonl" || fname.ends_with(".outcomes.jsonl") {
            continue;
        }
        if let Some(ep) = load_episode_from_path(&path, external_outcomes) {
            out.push(ep);
        }
    }
    out
}

fn load_episode_by_id(
    traces_dir: &Path,
    episode_id: &str,
    external_outcomes: &HashMap<String, Vec<EvaluatorOutcome>>,
) -> Option<TraceEpisode> {
    let candidates: [PathBuf; 2] = [
        traces_dir.join(format!("{episode_id}.jsonl")),
        traces_dir.join(format!("{episode_id}.json")),
    ];
    for path in candidates {
        if path.is_file()
            && let Some(ep) = load_episode_from_path(&path, external_outcomes)
        {
            return Some(ep);
        }
    }
    None
}

fn load_episode_from_path(
    path: &Path,
    external_outcomes: &HashMap<String, Vec<EvaluatorOutcome>>,
) -> Option<TraceEpisode> {
    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
    let raw = fs::read_to_string(path).ok()?;
    let mut ep = match ext {
        "json" => serde_json::from_str::<TraceEpisode>(&raw).ok()?,
        "jsonl" => parse_episode_jsonl(&raw)?,
        _ => return None,
    };

    // Merge separate independent evaluator outcomes from `outcomes.jsonl` and `<id>.outcomes.jsonl`.
    if let Some(ext_list) = external_outcomes.get(&ep.meta.episode_id) {
        for o in ext_list {
            if !ep
                .outcomes
                .iter()
                .any(|existing| !o.outcome_id.is_empty() && existing.outcome_id == o.outcome_id)
            {
                ep.outcomes.push(o.clone());
            }
        }
    }
    if let Some(parent) = path.parent() {
        let sidecar = parent.join(format!("{}.outcomes.jsonl", ep.meta.episode_id));
        if let Ok(sidecar_raw) = fs::read_to_string(&sidecar) {
            for line in sidecar_raw.lines().filter(|l| !l.trim().is_empty()) {
                if let Ok(o) = serde_json::from_str::<EvaluatorOutcome>(line)
                    && o.episode_id == ep.meta.episode_id
                    && !ep.outcomes.iter().any(|existing| {
                        !o.outcome_id.is_empty() && existing.outcome_id == o.outcome_id
                    })
                {
                    ep.outcomes.push(o);
                }
            }
        }
    }

    Some(ep)
}

fn parse_episode_jsonl(raw: &str) -> Option<TraceEpisode> {
    let mut meta: Option<TraceEpisodeMeta> = None;
    let mut steps: Vec<TraceStep> = Vec::new();
    let mut media_refs: Vec<TraceMediaRef> = Vec::new();
    let mut outcomes: Vec<EvaluatorOutcome> = Vec::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let record_type = val.get("type").and_then(Value::as_str).unwrap_or("");
        match record_type {
            "episode_meta" | "meta" => {
                if let Ok(m) = serde_json::from_value::<TraceEpisodeMeta>(val) {
                    meta = Some(m);
                }
            }
            "step" => {
                if let Ok(s) = serde_json::from_value::<TraceStep>(val) {
                    steps.push(s);
                }
            }
            "media_ref" => {
                if let Ok(m) = serde_json::from_value::<TraceMediaRef>(val) {
                    media_refs.push(m);
                }
            }
            "outcome" => {
                if let Ok(o) = serde_json::from_value::<EvaluatorOutcome>(val) {
                    outcomes.push(o);
                }
            }
            "" if meta.is_none() && val.get("episode_id").is_some() => {
                if let Ok(m) = serde_json::from_value::<TraceEpisodeMeta>(val) {
                    meta = Some(m);
                }
            }
            _ => {}
        }
    }

    Some(TraceEpisode {
        meta: meta?,
        steps,
        media_refs,
        outcomes,
    })
}

fn effective_verdict(ep: &TraceEpisode) -> &str {
    // Prefer independent evaluator outcome verdicts over self-reported execution status.
    if let Some(fail) = ep
        .outcomes
        .iter()
        .find(|o| o.verdict.eq_ignore_ascii_case("fail"))
    {
        return fail.verdict.as_str();
    }
    if let Some(inc) = ep
        .outcomes
        .iter()
        .find(|o| o.verdict.eq_ignore_ascii_case("inconclusive"))
    {
        return inc.verdict.as_str();
    }
    if let Some(pass) = ep
        .outcomes
        .iter()
        .find(|o| o.verdict.eq_ignore_ascii_case("pass"))
    {
        return pass.verdict.as_str();
    }
    match ep.meta.status.as_str() {
        "failed" => "fail",
        "cancelled" | "incomplete" => "inconclusive",
        _ => "unverified",
    }
}

fn failure_first_rank(ep: &TraceEpisode) -> u8 {
    match effective_verdict(ep).to_ascii_lowercase().as_str() {
        "fail" => 0,
        "inconclusive" => 1,
        "unverified" => {
            if !ep.meta.complete {
                1
            } else {
                2
            }
        }
        "pass" => 3,
        _ => 4,
    }
}

fn seeded_episode_rank(seed: u64, episode_id: &str) -> [u8; 32] {
    sha256_bytes(format!("{seed}:{episode_id}").as_bytes())
}

fn count_episode_media(ep: &TraceEpisode) -> usize {
    let mut hashes: Vec<&str> = ep.media_refs.iter().map(|m| m.sha256.as_str()).collect();
    for s in &ep.steps {
        for m in &s.media_refs {
            if !hashes.contains(&m.sha256.as_str()) {
                hashes.push(m.sha256.as_str());
            }
        }
    }
    hashes.len()
}

// ---------------------------------------------------------------------------
// Secret & forbidden-field redaction (zero external regex dependencies)
// ---------------------------------------------------------------------------

const FORBIDDEN_STRIP_KEYS: &[&str] = &[
    "inline_reward",
    "reward",
    "gold_answer",
    "holdout_answer",
    "reference_solution",
    "expected_patch",
    "scorer_secret",
    "oracle_label",
];

fn is_secret_field_key(key: &str) -> bool {
    let norm: String = key
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    matches!(
        norm.as_str(),
        "authorization"
            | "cookie"
            | "setcookie"
            | "apikey"
            | "xapikey"
            | "accesstoken"
            | "refreshtoken"
            | "bearertoken"
            | "idtoken"
            | "authtoken"
            | "token"
            | "secret"
            | "clientsecret"
            | "password"
            | "passwd"
            | "privatekey"
            | "signingkey"
            | "sessioncookie"
    ) || norm.ends_with("secret")
        || norm.ends_with("apikey")
        || norm.ends_with("privatekey")
        || norm.ends_with("password")
}

fn is_forbidden_strip_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    FORBIDDEN_STRIP_KEYS.contains(&lower.as_str())
}

/// Recursively redact secret keys, secret token patterns, and forbidden inline oracle/reward
/// fields from any JSON value returned by `/_alex/inspect/*`.
pub fn redact_trace_value(value: &Value) -> Value {
    match value {
        Value::String(s) => Value::String(redact_secrets_str(s)),
        Value::Array(items) => Value::Array(items.iter().map(redact_trace_value).collect()),
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                if is_forbidden_strip_key(k) {
                    continue;
                }
                if is_secret_field_key(k) {
                    out.insert(k.clone(), Value::String("[REDACTED]".to_string()));
                } else {
                    out.insert(k.clone(), redact_trace_value(v));
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Scrub common credential/secret patterns from free-form text without requiring `regex`.
pub fn redact_secrets_str(input: &str) -> String {
    let mut s = redact_pem_blocks(input);
    s = redact_bearer_tokens(&s);
    for (prefix, min_tail) in [
        ("alex_ins_", 16usize),
        ("sk-ant-", 16),
        ("sk-proj-", 16),
        ("sk-", 20),
        ("ghp_", 20),
        ("github_pat_", 20),
        ("xoxb-", 12),
        ("xoxp-", 12),
        ("xoxa-", 12),
        ("AKIA", 16),
        ("AIza", 24),
    ] {
        s = redact_prefixed_token(&s, prefix, min_tail);
    }
    s
}

fn redact_pem_blocks(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("-----BEGIN ") {
        out.push_str(&rest[..start]);
        let after_start = &rest[start..];
        if let Some(end_marker) = after_start.find("-----END ") {
            let after_end = &after_start[end_marker..];
            if let Some(close) = after_end.find("-----") {
                let tail_after_first = &after_end[close + 5..];
                if let Some(close2) = tail_after_first.find("-----") {
                    out.push_str("[REDACTED_PRIVATE_KEY]");
                    rest = &tail_after_first[close2 + 5..];
                    continue;
                }
            }
        }
        out.push_str("[REDACTED_PRIVATE_KEY]");
        return out;
    }
    out.push_str(rest);
    out
}

fn redact_bearer_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // Compare bytes: `i + 7` can fall inside a non-ASCII letter, where slicing `input` panics.
        if i + 7 <= bytes.len() && bytes[i..i + 7].eq_ignore_ascii_case(b"bearer ") {
            let boundary_ok = i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if boundary_ok {
                let mut j = i + 7;
                while j < bytes.len() && bytes[j] == b' ' {
                    j += 1;
                }
                let tok_start = j;
                while j < bytes.len() && is_token_char(bytes[j]) {
                    j += 1;
                }
                if j > tok_start && &input[tok_start..j] != "[REDACTED]" {
                    out.push_str(&input[i..i + 7]);
                    out.push_str("[REDACTED]");
                    i = j;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_prefixed_token(input: &str, prefix: &str, min_tail: usize) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if input[i..].starts_with(prefix) {
            let boundary_ok = i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if boundary_ok {
                let tail_start = i + prefix.len();
                let mut j = tail_start;
                while j < bytes.len() && is_token_char(bytes[j]) {
                    j += 1;
                }
                if j - tail_start >= min_tail {
                    out.push_str("[REDACTED]");
                    i = j;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/' | b'=')
}

fn bound_and_redact(raw: &str, max_bytes: usize) -> (String, bool) {
    let redacted = redact_secrets_str(raw);
    if redacted.len() <= max_bytes {
        return (redacted, false);
    }
    let mut cut = max_bytes;
    while cut > 0 && !redacted.is_char_boundary(cut) {
        cut -= 1;
    }
    (redacted[..cut].to_string(), true)
}

fn sanitize_job_value(job: &AlexJob) -> Value {
    let mut v = serde_json::to_value(job).unwrap_or(Value::Null);
    if let Some(obj) = v.as_object_mut() {
        if let Some(meta) = obj.get("metadata") {
            obj.insert("metadata".to_string(), redact_trace_value(meta));
        }
        if let Some(err) = obj.get("error").and_then(Value::as_str) {
            obj.insert("error".to_string(), Value::String(redact_secrets_str(err)));
        }
    }
    v
}

fn sanitize_task_row_value(row: &TaskRow) -> Value {
    let meta_raw: Value = serde_json::from_str(&row.meta_json).unwrap_or_else(|_| json!({}));
    let receipt_raw: Value = row
        .receipt_json
        .as_deref()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .unwrap_or(Value::Null);
    let workspace_raw: Value =
        serde_json::from_str(&row.workspace_json).unwrap_or_else(|_| json!({}));
    json!({
        "id": row.id,
        "parent_task_id": row.parent_task_id,
        "root_task_id": row.root_task_id,
        "idempotency_key": row.idempotency_key,
        "executor": row.executor,
        "executor_kind": row.executor_kind,
        "isolation": row.isolation,
        "workspace": redact_trace_value(&workspace_raw),
        "state": row.state,
        "exit_reason": row.exit_reason,
        "stage": row.stage,
        "human_intervened": row.human_intervened,
        "base_rev": row.base_rev,
        "head_rev": row.head_rev,
        "metadata": redact_trace_value(&meta_raw),
        "receipt": redact_trace_value(&receipt_raw),
        "created_at_ms": row.created_at_ms,
        "updated_at_ms": row.updated_at_ms,
    })
}

fn sqlite_episode_to_trace(
    ep: EpisodeRow,
    steps: Vec<EpisodeStepRow>,
    outcomes: Vec<OutcomeRow>,
) -> TraceEpisode {
    let mut media_refs: Vec<TraceMediaRef> = Vec::new();
    let trace_steps: Vec<TraceStep> = steps
        .into_iter()
        .map(|s| {
            let mut step_media: Vec<TraceMediaRef> = Vec::new();
            if let Some(raw_hashes) = s.media_hashes_json.as_deref()
                && let Ok(hashes) = serde_json::from_str::<Vec<String>>(raw_hashes)
            {
                for h in hashes {
                    let mr = TraceMediaRef {
                        sha256: h,
                        mime_type: None,
                        modality: None,
                        bytes: None,
                    };
                    if !media_refs.iter().any(|m| m.sha256 == mr.sha256) {
                        media_refs.push(mr.clone());
                    }
                    step_media.push(mr);
                }
            }
            let action_val = s
                .action_json
                .as_deref()
                .and_then(|a| serde_json::from_str::<Value>(a).ok())
                .unwrap_or(Value::Null);
            TraceStep {
                seq: s.seq.max(0) as u64,
                ts_utc_ms: s.created_at_ms.max(0) as u64,
                kind: "step".to_string(),
                call_id: Some(s.id),
                actor: None,
                payload: json!({
                    "action": action_val,
                    "obs_before_blob": s.obs_before_blob,
                    "tool_result_blob": s.tool_result_blob,
                    "obs_after_blob": s.obs_after_blob,
                    "tokens_in": s.tokens_in,
                    "tokens_out": s.tokens_out,
                    "tokens_cached": s.tokens_cached,
                    "duration_ms": s.duration_ms,
                }),
                media_refs: step_media,
            }
        })
        .collect();

    let eval_outcomes: Vec<EvaluatorOutcome> = outcomes
        .into_iter()
        .map(|o| EvaluatorOutcome {
            outcome_id: o.id,
            episode_id: o.episode_id,
            evaluator_kind: o.evaluator_kind,
            verdict: o.verdict,
            scorer_rev: Some(o.evaluator_rev),
            recorded_at_ms: o.created_at_ms.max(0) as u64,
            evidence_digest: None,
            veto: o.reason,
        })
        .collect();

    let complete = !matches!(ep.status.as_str(), "incomplete" | "running");
    TraceEpisode {
        meta: TraceEpisodeMeta {
            episode_id: ep.id,
            parent_episode_id: ep.parent_episode_id,
            session_id: ep.session_id,
            surface: Some("state_db".to_string()),
            harness_commit: ep.harness_commit_before,
            harness_commit_after: ep.harness_commit_after,
            model: ep.model,
            checkpoint_gen_id: ep.checkpoint_gen_id,
            task_id: ep.task_id,
            attempt_id: ep.attempt_id,
            seed: ep.seed.map(|v| v.max(0) as u64),
            split: ep.split,
            provenance: ep.provenance,
            status: ep.status,
            started_at_ms: ep.created_at_ms.max(0) as u64,
            finished_at_ms: None,
            complete,
        },
        steps: trace_steps,
        media_refs,
        outcomes: eval_outcomes,
    }
}

fn load_sqlite_episodes(db: &StateDb) -> Vec<TraceEpisode> {
    let Ok(rows) = db.list_all_episodes() else {
        return Vec::new();
    };
    rows.into_iter()
        .map(|ep| {
            let steps = db.list_episode_steps(&ep.id).unwrap_or_default();
            let outcomes = db.list_outcomes_for_episode(&ep.id).unwrap_or_default();
            sqlite_episode_to_trace(ep, steps, outcomes)
        })
        .collect()
}

fn load_sqlite_episode_by_id(db: &StateDb, episode_id: &str) -> Option<TraceEpisode> {
    let ep = db.get_episode(episode_id).ok()??;
    let steps = db.list_episode_steps(&ep.id).unwrap_or_default();
    let outcomes = db.list_outcomes_for_episode(&ep.id).unwrap_or_default();
    Some(sqlite_episode_to_trace(ep, steps, outcomes))
}

// ---------------------------------------------------------------------------
// Query parsing & crypto utilities
// ---------------------------------------------------------------------------

fn parse_query_params(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in raw.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if let (Ok(dk), Ok(dv)) = (percent_decode(k), percent_decode(v))
            && !dk.is_empty()
        {
            map.insert(dk, dv);
        }
    }
    map
}

fn percent_decode(raw: &str) -> Result<String, ()> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(());
                }
                let hi = hex_nibble(bytes[i + 1]).ok_or(())?;
                let lo = hex_nibble(bytes[i + 2]).ok_or(())?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_limit(raw: Option<&String>) -> Result<usize, InspectError> {
    match raw.map(String::as_str).map(str::trim) {
        None | Some("") => Ok(DEFAULT_PAGE_LIMIT),
        Some(v) => {
            let parsed: usize = v
                .parse()
                .map_err(|_| InspectError::BadRequest(format!("invalid limit `{v}`")))?;
            Ok(parsed.clamp(1, MAX_PAGE_LIMIT))
        }
    }
}

fn parse_offset(raw: Option<&String>) -> Result<usize, InspectError> {
    match raw.map(String::as_str).map(str::trim) {
        None | Some("") => Ok(0),
        Some(v) => v
            .parse()
            .map_err(|_| InspectError::BadRequest(format!("invalid offset `{v}`"))),
    }
}

fn parse_seed(raw: Option<&String>) -> Result<u64, InspectError> {
    match raw.map(String::as_str).map(str::trim) {
        None | Some("") => Ok(0),
        Some(v) => v
            .parse()
            .map_err(|_| InspectError::BadRequest(format!("invalid seed `{v}`"))),
    }
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jobs::{CreateJobRequest, JobKind};
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_test_dir(tag: &str) -> PathBuf {
        let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "alex-inspect-test-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn init_git_repo(repo_dir: &Path) {
        fs::create_dir_all(repo_dir).unwrap();
        let run = |args: &[&str]| {
            let st = Command::new("git")
                .arg("-C")
                .arg(repo_dir)
                .args(args)
                .env("GIT_AUTHOR_NAME", "Alex Test")
                .env("GIT_AUTHOR_EMAIL", "alex@test.local")
                .env("GIT_COMMITTER_NAME", "Alex Test")
                .env("GIT_COMMITTER_EMAIL", "alex@test.local")
                .status()
                .unwrap();
            assert!(st.success(), "git {args:?} failed");
        };
        run(&["init", "-b", "main"]);
        fs::write(repo_dir.join("SOUL.md"), "# Alex\nCalm and direct.\n").unwrap();
        run(&["add", "SOUL.md"]);
        run(&["commit", "-m", "initial soul"]);
        run(&["update-ref", "refs/alex/good", "HEAD"]);

        fs::write(
            repo_dir.join("SOUL.md"),
            "# Alex\nCalm, direct, and inspectable.\n",
        )
        .unwrap();
        run(&["add", "SOUL.md"]);
        run(&["commit", "-m", "second soul update"]);
    }

    fn write_episode_file(traces_dir: &Path, ep: &TraceEpisode) {
        fs::create_dir_all(traces_dir).unwrap();
        let path = traces_dir.join(format!("{}.json", ep.meta.episode_id));
        fs::write(path, serde_json::to_string_pretty(ep).unwrap()).unwrap();
    }

    #[test]
    fn token_mint_validate_revoke_expiry_and_non_owner_scope() {
        let store = InspectTokenStore::new();
        let base_ms = 1_700_000_000_000u64;

        let (raw, rec) = store
            .mint_at(
                InspectTokenMintRequest {
                    principal: "owner".to_string(),
                    allowed_sessions: vec!["sess-1".to_string()],
                    can_read_traces: true,
                    ttl_ms: Some(60_000),
                },
                base_ms,
            )
            .unwrap();

        assert!(raw.starts_with(INSPECT_TOKEN_PREFIX));
        assert_eq!(raw.len(), INSPECT_TOKEN_PREFIX.len() + INSPECT_TOKEN_HEX_LEN);
        assert_eq!(rec.scope, INSPECT_SCOPE_READ);
        assert!(!rec.revoked);

        // Listed metadata must never expose raw token secret.
        let list_json = serde_json::to_string(&store.list()).unwrap();
        assert!(!list_json.contains(&raw));

        // Valid inside TTL.
        let grant = store.validate_at(&raw, base_ms + 30_000).unwrap();
        assert_eq!(grant.principal, "owner");
        assert!(grant.can_read_traces);
        assert!(grant.allows_session("sess-1"));
        assert!(!grant.allows_session("sess-2"));

        // NEVER resolves to CallerRole::Owner — even when principal is literally "owner"!
        let scope = grant.to_session_scope("sess-1");
        assert_ne!(scope.role, CallerRole::Owner);
        assert!(!scope.can_approve_issues());
        assert!(!scope.can_override_lease());
        assert!(matches!(scope.role, CallerRole::Trainer { .. }));

        // Rejects non-inspect Bearer tokens (e.g. Owner tokens).
        assert_eq!(
            store
                .authenticate_bearer_at(Some("Bearer owner_super_secret_token"), base_ms + 10)
                .unwrap_err()
                .http_status(),
            401
        );
        assert_eq!(
            store
                .authenticate_bearer_at(Some(&format!("Bearer {raw}")), base_ms + 10)
                .unwrap()
                .token_id,
            rec.token_id
        );

        // Expired at/after expiry timestamp.
        assert_eq!(
            store.validate_at(&raw, base_ms + 60_000).unwrap_err().http_status(),
            401
        );

        // Revocation invalidates immediately even before expiry.
        assert!(store.revoke_by_token(&raw));
        assert!(!store.revoke_by_token(&raw)); // idempotent
        assert_eq!(
            store.validate_at(&raw, base_ms + 1_000).unwrap_err().http_status(),
            401
        );
    }

    #[test]
    fn split_allowlist_default_denies_protected_and_unknown_splits() {
        // Allowed
        assert!(is_agent_readable_split("train"));
        assert!(is_agent_readable_split("TRAIN"));
        assert!(is_agent_readable_split("  train  "));
        assert!(is_agent_readable_split("dev"));
        assert!(is_agent_readable_split("dev_v1"));
        assert!(is_agent_readable_split("dev-smoke"));
        assert!(is_agent_readable_split("DEV2"));

        // Denied
        for denied in [
            "",
            "   ",
            "holdout",
            "HOLDOUT",
            "heldout",
            "heldout_v2",
            "promotion",
            "promotion-gate",
            "probe",
            "probe_canary",
            "dev-holdout",
            "dev_heldout",
            "dev-promotion",
            "dev_probe",
            "test",
            "eval",
            "unknown",
            "prod",
        ] {
            assert!(
                !is_agent_readable_split(denied),
                "split `{denied}` MUST be denied"
            );
        }
    }

    /// Issue #195: `log` and `show` dropped the connection when the text held a non-ASCII letter.
    #[test]
    fn repo_log_and_show_survive_non_ascii_text() {
        let dir = temp_test_dir("non-ascii");
        let git = |args: &[&str]| {
            let out = Command::new("git")
                .arg("-C")
                .arg(&dir)
                .args(["-c", "user.name=Test", "-c", "user.email=test@example.invalid"])
                .args(["-c", "commit.gpgsign=false"])
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        };
        git(&["init", "-q"]);
        let body = "Olá — atenção.\nAuthorization: Bearer abcdef0123456789\nção Bearer é só uma palavra\n";
        fs::write(dir.join("SOUL.md"), body).unwrap();
        git(&["add", "SOUL.md"]);
        git(&["commit", "-q", "-m", "Atualização da identidade 🙂"]);

        let log = repo_log(&dir, None, None, 5).unwrap();
        assert_eq!(log["commits"][0]["subject"], json!("Atualização da identidade 🙂"));

        for path in [Some("SOUL.md"), None] {
            let show = repo_show(&dir, "HEAD", path).unwrap();
            let content = show["content"].as_str().unwrap();
            assert!(content.contains("Olá — atenção."), "{content}");
            assert!(content.contains("Authorization: Bearer [REDACTED]"), "{content}");
            assert!(!content.contains("abcdef0123456789"), "{content}");
        }

        // The same redaction serves `diff` and trace payloads.
        fs::write(dir.join("SOUL.md"), body.replace("Olá", "Até já")).unwrap();
        let diff = repo_diff(&dir, None, None).unwrap();
        assert!(diff["diff"].as_str().unwrap().contains("+Até já — atenção."), "{diff}");
        let trace = json!({"text": "ação — Bearer abcdef0123456789"});
        assert_eq!(redact_trace_value(&trace)["text"], json!("ação — Bearer [REDACTED]"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn secret_and_forbidden_field_redaction() {
        // Construct synthetic test fixtures dynamically so static secret scanners do not flag test literals.
        let fake_oai = ["sk-proj-", "000011112222", "333344445555", "aabbccdd"].concat();
        let fake_gh = ["ghp_", "00001111", "22223333", "44445555", "66667777", "8899"].concat();
        let fake_ins = ["alex_ins_", &"01234567".repeat(8)].concat();
        let pem_kind = ["RSA ", "PRIVATE ", "KEY"].concat();
        let fake_pem = format!(
            "-----BEGIN {pem_kind}-----\n{}\n-----END {pem_kind}-----",
            ["MIIEowIB", "AAKCAQEA"].concat()
        );
        let raw_payload = json!({
            "authorization": format!("Bearer {}", ["test-jwt-", "token-12345"].concat()),
            "api_key": fake_oai,
            "inline_reward": 1.0,
            "gold_answer": "42",
            "nested": {
                "note": format!("leaked {fake_ins} and {fake_gh} and Bearer myDummyTok99"),
                "pem": fake_pem,
                "safe": "ordinary diagnostic text"
            }
        });

        let redacted = redact_trace_value(&raw_payload);
        assert_eq!(redacted["authorization"], json!("[REDACTED]"));
        assert_eq!(redacted["api_key"], json!("[REDACTED]"));
        assert!(redacted.get("inline_reward").is_none());
        assert!(redacted.get("gold_answer").is_none());

        let note = redacted["nested"]["note"].as_str().unwrap();
        assert!(!note.contains("alex_ins_"));
        assert!(!note.contains("ghp_"));
        assert!(!note.contains("myDummyTok99"));
        assert!(note.contains("[REDACTED]"));

        let pem = redacted["nested"]["pem"].as_str().unwrap();
        assert!(!pem.contains("MIIEowIB"));
        assert!(pem.contains("[REDACTED_PRIVATE_KEY]"));
        assert_eq!(redacted["nested"]["safe"], json!("ordinary diagnostic text"));
    }

    #[test]
    fn repo_inspect_rejects_flag_injection_and_path_traversal() {
        for bad_rev in [
            "--exec=touch /tmp/pwn",
            "-n1",
            "--all",
            "HEAD:SOUL.md",
            "HEAD@{0}",
            "main...HEAD",
            "a..--evil",
            "HEAD;id",
            "",
        ] {
            assert!(
                validate_git_rev(bad_rev).is_err(),
                "rev `{bad_rev}` must be rejected"
            );
        }
        for ok_rev in ["HEAD", "HEAD~1", "refs/alex/good", "main", "HEAD~1..HEAD"] {
            assert!(
                validate_git_rev(ok_rev).is_ok(),
                "rev `{ok_rev}` should be accepted"
            );
        }

        for bad_path in [
            "-p",
            "--patch",
            "../runtime/auth/web_session.key",
            "/etc/passwd",
            ".git/config",
            "sub/.git/HEAD",
            ".env",
            ".env.local",
            "keys/private.pem",
            "secrets/api_secret.txt",
            "foo:bar",
        ] {
            assert!(
                validate_repo_path(bad_path).is_err(),
                "path `{bad_path}` must be rejected"
            );
        }
        assert!(validate_repo_path("SOUL.md").is_ok());
        assert!(validate_repo_path("plugins/demo/ui/View.tsx").is_ok());
    }

    #[tokio::test]
    async fn end_to_end_inspect_handlers_enforce_auth_splits_redaction_and_git_safety() {
        let dir = temp_test_dir("e2e");
        let layout = AlexVolumeLayout::new(dir.clone());
        init_git_repo(&layout.repo_dir);

        let tokens = Arc::new(InspectTokenStore::new());
        let (tok_full, _) = tokens
            .mint(InspectTokenMintRequest {
                principal: "teacher-agent".to_string(),
                allowed_sessions: vec![],
                can_read_traces: true,
                ttl_ms: Some(300_000),
            })
            .unwrap();
        let (tok_no_traces, _) = tokens
            .mint(InspectTokenMintRequest {
                principal: "status-only".to_string(),
                allowed_sessions: vec![],
                can_read_traces: false,
                ttl_ms: Some(300_000),
            })
            .unwrap();

        let fr = Arc::new(FlightRecorder::new("test-binary-sha256"));
        let jobs = JobStore::open_and_reconcile_in_layout(&layout).unwrap();
        let (created_job, _rx) = jobs
            .create(CreateJobRequest {
                kind: JobKind::DiagnoseIncident,
                title: "Inspect smoke job".to_string(),
                stage: Some("running".to_string()),
                external_job_id: None,
                terminal_id: None,
                metadata: Some(json!({ "note": "checked Bearer leaked_job_tok_99", "step": 1 })),
            })
            .await
            .unwrap();

        // Write 1 allowed dev failure, 1 allowed train pass, and 4 forbidden splits.
        let make_ep = |id: &str, split: &str, status: &str, verdict: &str| TraceEpisode {
            meta: TraceEpisodeMeta {
                episode_id: id.to_string(),
                parent_episode_id: None,
                session_id: Some("sess-main".to_string()),
                surface: Some("serve".to_string()),
                harness_commit: Some("abc1234".to_string()),
                harness_commit_after: Some("abc1234".to_string()),
                model: Some("qwen4".to_string()),
                checkpoint_gen_id: None,
                task_id: Some("task-1".to_string()),
                attempt_id: Some("att-1".to_string()),
                seed: Some(7),
                split: split.to_string(),
                provenance: "benchmark".to_string(),
                status: status.to_string(),
                started_at_ms: 1000,
                finished_at_ms: Some(2000),
                complete: true,
            },
            steps: vec![TraceStep {
                seq: 1,
                ts_utc_ms: 1100,
                kind: "tool_result".to_string(),
                call_id: Some("c1".to_string()),
                actor: Some("alex".to_string()),
                payload: json!({
                    "output": "token was Bearer secret_should_redact_999",
                    "inline_reward": 0.99,
                    "authorization": "Bearer topsecret"
                }),
                media_refs: vec![TraceMediaRef {
                    sha256: "deadbeef".to_string(),
                    mime_type: Some("image/png".to_string()),
                    modality: Some("image".to_string()),
                    bytes: Some(1234),
                }],
            }],
            media_refs: vec![],
            outcomes: vec![EvaluatorOutcome {
                outcome_id: format!("out-{id}"),
                episode_id: id.to_string(),
                evaluator_kind: "code".to_string(),
                verdict: verdict.to_string(),
                scorer_rev: Some("eval-v1".to_string()),
                recorded_at_ms: 2100,
                evidence_digest: Some("sha256:abc".to_string()),
                veto: None,
            }],
        };

        write_episode_file(&layout.traces_dir, &make_ep("ep-train-pass", "train", "completed", "pass"));
        write_episode_file(&layout.traces_dir, &make_ep("ep-dev-fail", "dev_v1", "failed", "fail"));
        write_episode_file(&layout.traces_dir, &make_ep("ep-holdout", "holdout", "failed", "fail"));
        write_episode_file(&layout.traces_dir, &make_ep("ep-heldout", "heldout", "failed", "fail"));
        write_episode_file(&layout.traces_dir, &make_ep("ep-promotion", "promotion", "failed", "fail"));
        write_episode_file(&layout.traces_dir, &make_ep("ep-probe", "probe", "failed", "fail"));

        let mut ctx = InspectionContext::new(
            "inst-test",
            "sess-main",
            "qwen4-local",
            layout,
            Arc::clone(&tokens),
        );
        ctx.flight_recorder = Some(fr);
        ctx.jobs = Some(jobs);

        let auth_full = format!("Bearer {tok_full}");
        let auth_no_traces = format!("Bearer {tok_no_traces}");

        // 1. Rejects non-GET and query-string credentials.
        assert_eq!(
            handle_inspect_request(&ctx, "POST", "/_alex/inspect/status", Some(&auth_full))
                .await
                .status,
            405
        );
        assert_eq!(
            handle_inspect_request(
                &ctx,
                "GET",
                "/_alex/inspect/status?token=leak",
                Some(&auth_full)
            )
            .await
            .status,
            400
        );

        // 2. Status returns repo HEAD + refs/alex/good + non-Owner role.
        let status_resp =
            handle_inspect_request(&ctx, "GET", "/_alex/inspect/status", Some(&auth_full)).await;
        assert_eq!(status_resp.status, 200);
        assert_eq!(status_resp.body["auth"]["role"], json!("trainer"));
        assert!(status_resp.body["repo"]["head_sha"].as_str().unwrap().len() == 40);
        assert!(status_resp.body["repo"]["good_ref_sha"].as_str().unwrap().len() == 40);
        assert_ne!(
            status_resp.body["repo"]["head_sha"],
            status_resp.body["repo"]["good_ref_sha"]
        );

        // 3. Repo log / show / diff + flag injection rejection.
        let log_resp = handle_inspect_request(
            &ctx,
            "GET",
            "/_alex/inspect/repo?action=log&limit=5",
            Some(&auth_full),
        )
        .await;
        assert_eq!(log_resp.status, 200);
        assert_eq!(log_resp.body["commits"].as_array().unwrap().len(), 2);

        let show_resp = handle_inspect_request(
            &ctx,
            "GET",
            "/_alex/inspect/repo?action=show&rev=HEAD&path=SOUL.md",
            Some(&auth_full),
        )
        .await;
        assert_eq!(show_resp.status, 200);
        assert!(
            show_resp.body["content"]
                .as_str()
                .unwrap()
                .contains("inspectable")
        );

        let diff_resp = handle_inspect_request(
            &ctx,
            "GET",
            "/_alex/inspect/repo?action=diff&rev=refs/alex/good..HEAD&path=SOUL.md",
            Some(&auth_full),
        )
        .await;
        assert_eq!(diff_resp.status, 200);
        assert!(diff_resp.body["diff"].as_str().unwrap().contains("+Calm, direct, and inspectable."));

        let inject_resp = handle_inspect_request(
            &ctx,
            "GET",
            "/_alex/inspect/repo?action=log&rev=--exec%3Dtrue",
            Some(&auth_full),
        )
        .await;
        assert_eq!(inject_resp.status, 400);

        // 4. Tasks list + lookup with secret redaction.
        let tasks_resp = handle_inspect_request(
            &ctx,
            "GET",
            &format!("/_alex/inspect/tasks?id={}", created_job.id),
            Some(&auth_full),
        )
        .await;
        assert_eq!(tasks_resp.status, 200);
        assert_eq!(
            tasks_resp.body["task"]["metadata"]["note"],
            json!("checked Bearer [REDACTED]")
        );

        // 5. Traces list returns ONLY allowlisted splits, failure-first!
        let traces_resp = handle_inspect_request(
            &ctx,
            "GET",
            "/_alex/inspect/traces?seed=42&limit=10",
            Some(&auth_full),
        )
        .await;
        assert_eq!(traces_resp.status, 200);
        let eps = traces_resp.body["episodes"].as_array().unwrap();
        assert_eq!(eps.len(), 2);
        assert_eq!(eps[0]["episode_id"], json!("ep-dev-fail"));
        assert_eq!(eps[1]["episode_id"], json!("ep-train-pass"));

        // Requesting forbidden splits directly returns 403.
        for bad_split in ["holdout", "heldout", "promotion", "probe"] {
            let r = handle_inspect_request(
                &ctx,
                "GET",
                &format!("/_alex/inspect/traces?split={bad_split}"),
                Some(&auth_full),
            )
            .await;
            assert_eq!(r.status, 403, "query split={bad_split} must be 403");
        }

        // Fetching forbidden episode IDs directly returns 403.
        for bad_ep in ["ep-holdout", "ep-heldout", "ep-promotion", "ep-probe"] {
            let r = handle_inspect_request(
                &ctx,
                "GET",
                &format!("/_alex/inspect/traces/{bad_ep}"),
                Some(&auth_full),
            )
            .await;
            assert_eq!(r.status, 403, "episode {bad_ep} must be 403");
        }

        // Fetching allowed episode redacts secrets & strips inline_reward while keeping outcomes.
        let ep_resp = handle_inspect_request(
            &ctx,
            "GET",
            "/_alex/inspect/traces/ep-dev-fail",
            Some(&auth_full),
        )
        .await;
        assert_eq!(ep_resp.status, 200);
        let step_payload = &ep_resp.body["steps"][0]["payload"];
        assert_eq!(step_payload["authorization"], json!("[REDACTED]"));
        assert!(step_payload.get("inline_reward").is_none());
        assert!(!step_payload["output"]
            .as_str()
            .unwrap()
            .contains("secret_should_redact_999"));
        assert_eq!(ep_resp.body["outcomes"][0]["verdict"], json!("fail"));
        assert_eq!(ep_resp.body["media_refs"][0]["sha256"], json!("deadbeef"));

        // Token with `can_read_traces: false` is denied on trace routes with 403.
        assert_eq!(
            handle_inspect_request(&ctx, "GET", "/_alex/inspect/traces", Some(&auth_no_traces))
                .await
                .status,
            403
        );
        assert_eq!(
            handle_inspect_request(
                &ctx,
                "GET",
                "/_alex/inspect/traces/ep-dev-fail",
                Some(&auth_no_traces)
            )
            .await
            .status,
            403
        );

        // Revoking token immediately causes 401 on subsequent inspect requests.
        assert!(tokens.revoke_by_token(&tok_full));
        assert_eq!(
            handle_inspect_request(&ctx, "GET", "/_alex/inspect/status", Some(&auth_full))
                .await
                .status,
            401
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn jsonl_traces_external_outcomes_session_isolation_and_seeded_sampling() {
        let dir = temp_test_dir("jsonl-seeded");
        let layout = AlexVolumeLayout::new(dir.clone());
        fs::create_dir_all(&layout.traces_dir).unwrap();

        // Write 5 JSONL episodes (3 dev fails, 1 train pass, 1 other-session dev fail).
        for (id, sid, split, status) in [
            ("ep-f1", "sess-a", "dev", "failed"),
            ("ep-f2", "sess-a", "dev", "failed"),
            ("ep-f3", "sess-a", "dev", "failed"),
            ("ep-p1", "sess-a", "train", "completed"),
            ("ep-other", "sess-b", "dev", "failed"),
        ] {
            let lines = [
                json!({
                    "type": "episode_meta",
                    "episode_id": id,
                    "session_id": sid,
                    "harness_commit": "commit-1",
                    "model": "qwen4",
                    "split": split,
                    "provenance": "benchmark",
                    "status": status,
                    "started_at_ms": 100
                })
                .to_string(),
                json!({
                    "type": "step",
                    "seq": 2,
                    "ts_utc_ms": 200,
                    "kind": "tool_result",
                    "payload": { "text": "second" }
                })
                .to_string(),
                json!({
                    "type": "step",
                    "seq": 1,
                    "ts_utc_ms": 150,
                    "kind": "action",
                    "payload": { "text": "first" }
                })
                .to_string(),
            ]
            .join("\n");
            fs::write(layout.traces_dir.join(format!("{id}.jsonl")), lines).unwrap();
        }

        // Write independent evaluator outcomes in separate outcomes.jsonl!
        let outcomes = [
            json!({
                "outcome_id": "o-f1",
                "episode_id": "ep-f1",
                "evaluator_kind": "code",
                "verdict": "fail",
                "scorer_rev": "s1",
                "recorded_at_ms": 300
            })
            .to_string(),
            json!({
                "outcome_id": "o-p1",
                "episode_id": "ep-p1",
                "evaluator_kind": "code",
                "verdict": "pass",
                "scorer_rev": "s1",
                "recorded_at_ms": 300
            })
            .to_string(),
        ]
        .join("\n");
        fs::write(layout.traces_dir.join("outcomes.jsonl"), outcomes).unwrap();

        let tokens = Arc::new(InspectTokenStore::new());
        let (tok_a, _) = tokens
            .mint(InspectTokenMintRequest {
                principal: "scoped-teacher".to_string(),
                allowed_sessions: vec!["sess-a".to_string()],
                can_read_traces: true,
                ttl_ms: Some(60_000),
            })
            .unwrap();
        let auth_a = format!("Bearer {tok_a}");
        let ctx = InspectionContext::new("inst", "sess-a", "qwen4", layout, Arc::clone(&tokens));

        // Deterministic seeded sampling: repeated calls with same seed yield identical order.
        let r1 = handle_inspect_request(&ctx, "GET", "/_alex/inspect/traces?seed=123", Some(&auth_a))
            .await;
        let r2 = handle_inspect_request(&ctx, "GET", "/_alex/inspect/traces?seed=123", Some(&auth_a))
            .await;
        assert_eq!(r1.status, 200);
        assert_eq!(r1.body["episodes"], r2.body["episodes"]);

        let ids: Vec<&str> = r1.body["episodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["episode_id"].as_str().unwrap())
            .collect();
        // Cross-session `ep-other` must be excluded; all 3 failures come before `ep-p1`.
        assert_eq!(ids.len(), 4);
        assert!(!ids.contains(&"ep-other"));
        assert_eq!(ids[3], "ep-p1");

        // Direct fetch of cross-session episode returns 403.
        assert_eq!(
            handle_inspect_request(&ctx, "GET", "/_alex/inspect/traces/ep-other", Some(&auth_a))
                .await
                .status,
            403
        );

        // Direct fetch of JSONL episode returns steps sorted by seq (1 then 2) + external outcome!
        let ep1 =
            handle_inspect_request(&ctx, "GET", "/_alex/inspect/traces/ep-f1", Some(&auth_a)).await;
        assert_eq!(ep1.status, 200);
        assert_eq!(ep1.body["steps"][0]["seq"], json!(1));
        assert_eq!(ep1.body["steps"][1]["seq"], json!(2));
        assert_eq!(ep1.body["outcomes"][0]["outcome_id"], json!("o-f1"));

        let _ = fs::remove_dir_all(&dir);
    }
}
