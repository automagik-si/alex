//! Automagik ID OIDC Authorization Code + PKCE (S256) + EdDSA/JWKS owner authentication.
//!
//! Zero new external dependencies: reuses `aws-lc-rs`, `sha2`, `base64`, `reqwest`, `rustls`,
//! `rustls-platform-verifier`, `serde`, `serde_json`, and `tokio`.
//!
//! Security model:
//! - Strictly fail-closed owner binding: at least one `allowed_sub` or `allowed_email` is required.
//! - Plain `http://` issuers and `public_origin`s are permitted ONLY for loopback hosts
//!   (`127.0.0.1`, `[::1]`, `localhost`).
//! - Ephemeral `state`, `nonce`, and `code_verifier` are generated with CSPRNG (`aws_lc_rs::rand`).
//! - `state` is matched in constant time and consumed on first callback (single-use, even on error).
//! - ID tokens MUST use `EdDSA` verified against a cached Ed25519 JWKS (`kty=OKP`, `crv=Ed25519`).
//! - Synthetic `@id.invalid` addresses and unverified emails (`email_verified != true`) are rejected.

use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::io::{Read as _, Write as _};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alex_protocol::utc_ms;
use anyhow::{Context, Result, bail};
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use rustls_platform_verifier::BuilderVerifierExt;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use tokio::time::Instant;

#[cfg(not(unix))]
use crate::identity_repo::{ensure_confined_dir, ensure_dir_nofollow};
#[cfg(unix)]
use crate::identity_repo::{ensure_confined_dir_fd, ensure_dir_nofollow, open_regular_file_at_fd};
use crate::web_auth::{constant_time_eq_bytes, is_loopback_host, parse_authority_host_port};

pub const DEFAULT_OIDC_ISSUER: &str = "https://id.automagik.si/api/auth";
pub const DEFAULT_OIDC_CLIENT_ID: &str = "alex-local";
pub const OIDC_START_PATH: &str = "/_alex/auth/oidc/start";
pub const OIDC_CALLBACK_PATH: &str = "/_alex/auth/oidc/callback";
pub const OIDC_FLOW_COOKIE_NAME: &str = "alex_oidc_flow";
pub const LOGIN_TTL: Duration = Duration::from_secs(300);
/// Global cap on concurrent pending OIDC logins (`serve_http` is transport-agnostic and has no
/// peer IP). Expired entries are pruned on insert and oldest entries are evicted FIFO; the
/// browser-bound `alex_oidc_flow` cookie prevents cross-browser login CSRF.
pub const MAX_PENDING_LOGINS: usize = 64;
pub const JWKS_TTL: Duration = Duration::from_secs(300);
pub const MAX_UPSTREAM_BYTES: usize = 64 * 1024;

pub const OIDC_OWNER_SCHEMA_V1: &str = "alex.oidc_owner.v1";
pub const OIDC_PENDING_SCHEMA_V1: &str = "alex.oidc_pending.v1";
pub const OIDC_PENDING_FILE_NAME: &str = "oidc_pending.json";

const OIDC_OWNER_FILE_NAME: &str = "oidc_owner.json";
const OIDC_OWNER_LOCK_NAME: &str = ".oidc_owner.lock";
const OIDC_PENDING_LOCK_NAME: &str = ".oidc_pending.lock";
const MAX_OIDC_OWNER_BYTES: u64 = 16 * 1024;
const MAX_OIDC_PENDING_BYTES: u64 = 128 * 1024;
const LOGIN_TTL_MS: u64 = 300_000;
const MAX_PENDING_CLOCK_SKEW_MS: u64 = 60_000;
const TOKEN_TIMEOUT: Duration = Duration::from_secs(10);
const JWKS_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub allowed_subs: Vec<String>,
    pub allowed_emails: Vec<String>,
    pub public_origin: Option<String>,
    pub owner_claim_enabled: bool,
}

impl Default for OidcConfig {
    fn default() -> Self {
        Self {
            issuer: DEFAULT_OIDC_ISSUER.to_string(),
            client_id: DEFAULT_OIDC_CLIENT_ID.to_string(),
            allowed_subs: Vec::new(),
            allowed_emails: Vec::new(),
            public_origin: None,
            owner_claim_enabled: false,
        }
    }
}

impl OidcConfig {
    /// Read OIDC configuration from `ALEX_OIDC_*` environment variables.
    ///
    /// Returns `(None, true)` when NO OIDC environment variables are set (OIDC disabled,
    /// owner-token browser login enabled).
    /// Returns `(Some(cfg), owner_token_login_enabled)` when any OIDC configuration env var
    /// is set — callers MUST validate via `cfg.validate()` / `OidcClient::new(cfg)` so missing
    /// allowlists fail fast.
    /// Returns `(None, false)` when only `ALEX_OIDC_DISABLE_OWNER_TOKEN_LOGIN` is truthy —
    /// callers MUST reject starting without an enabled OIDC provider.
    pub fn from_env() -> (Option<Self>, bool) {
        Self::from_env_with(|name| std::env::var(name).ok())
    }

    fn from_env_with<F: FnMut(&str) -> Option<String>>(mut get: F) -> (Option<Self>, bool) {
        let issuer_env = non_empty_val(get("ALEX_OIDC_ISSUER"));
        let client_id_env = non_empty_val(get("ALEX_OIDC_CLIENT_ID"));
        let subs_env = non_empty_val(get("ALEX_OIDC_ALLOWED_SUBS"));
        let emails_env = non_empty_val(get("ALEX_OIDC_ALLOWED_EMAILS"));
        let public_origin_env = non_empty_val(get("ALEX_OIDC_PUBLIC_ORIGIN"));
        let owner_claim_enabled = parse_bool_val(get("ALEX_OIDC_ENABLED"));
        let disable_token_login = parse_bool_val(get("ALEX_OIDC_DISABLE_OWNER_TOKEN_LOGIN"));

        let any_oidc_set = issuer_env.is_some()
            || client_id_env.is_some()
            || subs_env.is_some()
            || emails_env.is_some()
            || public_origin_env.is_some()
            || owner_claim_enabled;

        let owner_token_login_enabled = !disable_token_login;
        if !any_oidc_set {
            return (None, owner_token_login_enabled);
        }

        let mut cfg = Self {
            issuer: issuer_env.unwrap_or_else(|| DEFAULT_OIDC_ISSUER.to_string()),
            client_id: client_id_env.unwrap_or_else(|| DEFAULT_OIDC_CLIENT_ID.to_string()),
            allowed_subs: subs_env.map(|s| split_csv(&s, false)).unwrap_or_default(),
            allowed_emails: emails_env.map(|s| split_csv(&s, true)).unwrap_or_default(),
            public_origin: public_origin_env,
            owner_claim_enabled,
        };
        cfg.normalize();
        (Some(cfg), owner_token_login_enabled)
    }

    pub fn has_static_allowlist(&self) -> bool {
        !self.allowed_subs.is_empty() || !self.allowed_emails.is_empty()
    }

    pub fn is_claim_mode(&self) -> bool {
        self.owner_claim_enabled && !self.has_static_allowlist()
    }

    /// Trim outer whitespace, strip trailing `/` from `issuer` and `public_origin`,
    /// drop empty allowlist entries, lowercase `allowed_emails`, and deduplicate both lists.
    pub fn normalize(&mut self) {
        self.issuer = self.issuer.trim().trim_end_matches('/').to_string();
        self.client_id = self.client_id.trim().to_string();
        self.allowed_subs = dedup_clean(std::mem::take(&mut self.allowed_subs), false);
        self.allowed_emails = dedup_clean(std::mem::take(&mut self.allowed_emails), true);
        self.public_origin = self
            .public_origin
            .take()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty());
    }

    pub fn authorize_url(&self) -> String {
        format!("{}/oauth2/authorize", self.issuer.trim_end_matches('/'))
    }

    pub fn token_url(&self) -> String {
        format!("{}/oauth2/token", self.issuer.trim_end_matches('/'))
    }

    pub fn jwks_url(&self) -> String {
        format!("{}/jwks", self.issuer.trim_end_matches('/'))
    }

    pub fn validate(&self) -> Result<()> {
        if self.issuer.is_empty() {
            bail!("OIDC issuer must not be empty");
        }
        if has_whitespace_or_control(&self.issuer) {
            bail!("OIDC issuer must not contain whitespace or control characters");
        }
        let issuer = self.issuer.trim_end_matches('/');
        if issuer.contains('?') || issuer.contains('#') {
            bail!("OIDC issuer must not contain query or fragment components");
        }
        let (scheme, rest) = split_http_scheme(issuer)
            .ok_or_else(|| anyhow::anyhow!("OIDC issuer must start with https:// (or http:// for loopback)"))?;
        let authority = rest.split('/').next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            bail!("OIDC issuer must contain a valid host without userinfo");
        }
        let (host, _port) = parse_authority_host_port(authority, scheme)
            .ok_or_else(|| anyhow::anyhow!("OIDC issuer has an invalid host or port"))?;
        if scheme == "http" && !is_loopback_host(host) {
            bail!("OIDC issuer may use plain http:// only for loopback hosts (127.0.0.1, [::1], localhost)");
        }

        if self.client_id.is_empty() {
            bail!("OIDC client_id must not be empty");
        }
        if has_whitespace_or_control(&self.client_id) {
            bail!("OIDC client_id must not contain whitespace or control characters");
        }

        for sub in &self.allowed_subs {
            if sub.is_empty() {
                bail!("OIDC allowed_subs must not contain empty entries");
            }
            if has_whitespace_or_control(sub) {
                bail!("OIDC allowed_subs entries must not contain whitespace or control characters");
            }
        }
        for email in &self.allowed_emails {
            if email.is_empty() {
                bail!("OIDC allowed_emails must not contain empty entries");
            }
            if has_whitespace_or_control(email) {
                bail!("OIDC allowed_emails entries must not contain whitespace or control characters");
            }
            if email.to_ascii_lowercase().ends_with("@id.invalid") {
                bail!("OIDC allowed_emails must not contain synthetic @id.invalid addresses");
            }
        }
        if !self.has_static_allowlist() && !self.owner_claim_enabled {
            bail!(
                "OIDC requires at least one allowed owner identity via --oidc-allowed-sub / ALEX_OIDC_ALLOWED_SUBS or --oidc-allowed-email / ALEX_OIDC_ALLOWED_EMAILS, or enable first-login owner claim via --oidc-enable / ALEX_OIDC_ENABLED=1"
            );
        }

        if let Some(ref raw_origin) = self.public_origin {
            validate_origin_str(raw_origin)?;
        }

        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingLogin {
    pub state: String,
    pub nonce: String,
    pub code_verifier: String,
    pub flow_binding: String,
    pub redirect_uri: String,
    pub created_at_ms: u64,
}

impl fmt::Debug for PendingLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingLogin")
            .field("state", &"[REDACTED]")
            .field("nonce", &"[REDACTED]")
            .field("code_verifier", &"[REDACTED]")
            .field("flow_binding", &"[REDACTED]")
            .field("redirect_uri", &self.redirect_uri)
            .field("created_at_ms", &self.created_at_ms)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartedLogin {
    pub authorize_url: String,
    pub flow_binding: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOwner {
    pub issuer: String,
    pub sub: String,
    pub email: Option<String>,
    pub display_name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OidcError {
    Disabled,
    InvalidOrigin,
    InvalidState,
    ProviderError,
    MissingCode,
    TokenExchangeFailed,
    InvalidToken,
    UnauthorizedOwner,
    Internal,
}

impl OidcError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Disabled => "oidc_disabled",
            Self::InvalidOrigin => "invalid_origin",
            Self::InvalidState => "invalid_state",
            Self::ProviderError => "provider_error",
            Self::MissingCode => "missing_code",
            Self::TokenExchangeFailed => "token_exchange_failed",
            Self::InvalidToken => "invalid_token",
            Self::UnauthorizedOwner => "unauthorized_owner",
            Self::Internal => "oidc_error",
        }
    }

    pub fn status(&self) -> u16 {
        match self {
            Self::Disabled => 503,
            Self::InvalidOrigin | Self::InvalidState | Self::ProviderError | Self::MissingCode => 400,
            Self::TokenExchangeFailed | Self::InvalidToken => 401,
            Self::UnauthorizedOwner => 403,
            Self::Internal => 500,
        }
    }

    pub fn message(&self) -> &'static str {
        match self {
            Self::Disabled => "Automagik ID OIDC is not enabled",
            Self::InvalidOrigin => "invalid request origin",
            Self::InvalidState => "invalid or expired login state",
            Self::ProviderError => "identity provider returned an error",
            Self::MissingCode => "missing authorization code",
            Self::TokenExchangeFailed => "failed to exchange authorization code",
            Self::InvalidToken => "invalid identity token",
            Self::UnauthorizedOwner => "account is not authorized to access this Alex instance",
            Self::Internal => "internal OIDC error",
        }
    }
}

impl fmt::Display for OidcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for OidcError {}

enum PendingLoginStore {
    Memory(Mutex<VecDeque<PendingLogin>>),
    Disk {
        alex_dir: PathBuf,
        in_process_lock: Mutex<()>,
    },
}

pub struct OidcClient {
    config: OidcConfig,
    http: reqwest::Client,
    pending: PendingLoginStore,
    jwks: Mutex<Option<(Instant, Jwks)>>,
    owner_store: Option<OwnerClaimStore>,
}

impl OidcClient {
    pub fn new(config: OidcConfig) -> Result<Self> {
        Self::new_with_alex_dir(config, None)
    }

    pub fn new_with_alex_dir(mut config: OidcConfig, alex_dir: Option<PathBuf>) -> Result<Self> {
        config.validate()?;
        config.issuer = config.issuer.trim_end_matches('/').to_string();
        config.public_origin = config
            .public_origin
            .map(|s| s.trim_end_matches('/').to_string());
        config.allowed_subs = dedup_clean(config.allowed_subs, false);
        config.allowed_emails = dedup_clean(config.allowed_emails, true);

        let pending = match alex_dir.clone() {
            Some(dir) => PendingLoginStore::Disk {
                alex_dir: dir,
                in_process_lock: Mutex::new(()),
            },
            None => PendingLoginStore::Memory(Mutex::new(VecDeque::new())),
        };
        let owner_store = if config.is_claim_mode() {
            let dir = alex_dir
                .ok_or_else(|| anyhow::anyhow!("OIDC first-login owner claim requires an alex_dir"))?;
            Some(OwnerClaimStore::new(dir))
        } else {
            None
        };

        if config.issuer == DEFAULT_OIDC_ISSUER && !config.allowed_emails.is_empty() {
            eprintln!(
                "warning: Automagik ID ({DEFAULT_OIDC_ISSUER}) does not offer an email scope by default (RFC 0032); prefer --oidc-allowed-sub / ALEX_OIDC_ALLOWED_SUBS"
            );
        }

        alex_agentd::alex_llm::install_pq_provider();
        let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .context("configuring OIDC TLS protocol versions")?
        .with_platform_verifier()
        .context("initializing OIDC platform TLS verifier")?
        .with_no_client_auth();

        let http = reqwest::Client::builder()
            .use_preconfigured_tls(tls_cfg)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .context("building OIDC HTTP client")?;

        Ok(Self {
            config,
            http,
            pending,
            jwks: Mutex::new(None),
            owner_store,
        })
    }

    pub fn config(&self) -> &OidcConfig {
        &self.config
    }

    pub async fn is_claim_pending(&self) -> bool {
        if !self.config.is_claim_mode() {
            return false;
        }
        let Some(ref store) = self.owner_store else {
            return false;
        };
        store.is_claim_pending().await
    }

    pub async fn begin_login(
        &self,
        redirect_uri: String,
    ) -> std::result::Result<StartedLogin, OidcError> {
        let state = random_b64url::<32>()?;
        let nonce = random_b64url::<32>()?;
        let code_verifier = random_b64url::<48>()?;
        let flow_binding = random_b64url::<32>()?;
        let code_challenge = B64.encode(Sha256::digest(code_verifier.as_bytes()));
        let scope = if self.config.allowed_emails.is_empty() {
            "openid profile"
        } else {
            "openid profile email"
        };

        let query = encode_query(&[
            ("response_type", "code"),
            ("client_id", &self.config.client_id),
            ("redirect_uri", &redirect_uri),
            ("scope", scope),
            ("state", &state),
            ("nonce", &nonce),
            ("code_challenge", &code_challenge),
            ("code_challenge_method", "S256"),
        ]);

        let now_ms = utc_ms();
        let login = PendingLogin {
            state,
            nonce,
            code_verifier,
            flow_binding: flow_binding.clone(),
            redirect_uri,
            created_at_ms: now_ms,
        };

        self.pending.insert(login, now_ms).await?;

        Ok(StartedLogin {
            authorize_url: format!("{}?{query}", self.config.authorize_url()),
            flow_binding,
        })
    }

    pub async fn consume_state(&self, state: &str) -> Option<PendingLogin> {
        self.consume_state_at(state, utc_ms()).await.ok().flatten()
    }

    async fn consume_state_at(
        &self,
        state: &str,
        now_ms: u64,
    ) -> std::result::Result<Option<PendingLogin>, OidcError> {
        self.pending.consume(state, now_ms).await
    }

    pub async fn complete_callback(
        &self,
        raw_query: &str,
        flow_cookie: Option<&str>,
        expected_redirect_origin: Option<&str>,
    ) -> std::result::Result<VerifiedOwner, OidcError> {
        // Extract an unambiguous `state` first and consume it immediately so even a malformed,
        // cross-browser, or error callback invalidates the pending login.
        let state = extract_unique_state(raw_query)?;
        let login = self
            .consume_state_at(&state, utc_ms())
            .await?
            .ok_or(OidcError::InvalidState)?;

        let flow_ok = flow_cookie
            .is_some_and(|c| constant_time_eq_bytes(c.as_bytes(), login.flow_binding.as_bytes()));
        if !flow_ok {
            return Err(OidcError::InvalidState);
        }

        let params = parse_callback_params(raw_query)?;
        // Check RFC 9207 `iss` before reporting provider errors (RFC 9207 §2.4).
        if let Some(ref iss) = params.iss
            && iss != &self.config.issuer
        {
            return Err(OidcError::InvalidToken);
        }
        if params.error.is_some() {
            return Err(OidcError::ProviderError);
        }
        if let Some(origin) = expected_redirect_origin {
            let matches = login
                .redirect_uri
                .strip_prefix(origin)
                .is_some_and(|rest| rest.starts_with('/'));
            if !matches {
                return Err(OidcError::InvalidOrigin);
            }
        }
        let code = params
            .code
            .filter(|c| !c.trim().is_empty())
            .ok_or(OidcError::MissingCode)?;

        let form = encode_query(&[
            ("grant_type", "authorization_code"),
            ("client_id", &self.config.client_id),
            ("redirect_uri", &login.redirect_uri),
            ("code_verifier", &login.code_verifier),
            ("code", &code),
        ]);

        #[derive(Deserialize)]
        struct TokenResponse {
            id_token: String,
        }

        let request = self
            .http
            .post(self.config.token_url())
            .timeout(TOKEN_TIMEOUT)
            .header(reqwest::header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(form);
        let tokens: TokenResponse = bounded_json(request)
            .await
            .ok_or(OidcError::TokenExchangeFailed)?;

        self.verify_id_token(&tokens.id_token, &login.nonce).await
    }

    pub async fn verify_id_token(
        &self,
        token: &str,
        expected_nonce: &str,
    ) -> std::result::Result<VerifiedOwner, OidcError> {
        if expected_nonce.is_empty() {
            return Err(OidcError::InvalidToken);
        }
        let (signed, sig_b64) = token.rsplit_once('.').ok_or(OidcError::InvalidToken)?;
        let (header_b64, payload_b64) = signed.split_once('.').ok_or(OidcError::InvalidToken)?;
        if header_b64.is_empty()
            || payload_b64.is_empty()
            || sig_b64.is_empty()
            || payload_b64.contains('.')
        {
            return Err(OidcError::InvalidToken);
        }

        let header_bytes = B64.decode(header_b64).map_err(|_| OidcError::InvalidToken)?;
        let header: JwtHeader =
            serde_json::from_slice(&header_bytes).map_err(|_| OidcError::InvalidToken)?;
        if header.alg != "EdDSA" {
            return Err(OidcError::InvalidToken);
        }

        let sig_bytes = B64.decode(sig_b64).map_err(|_| OidcError::InvalidToken)?;
        self.verify_jwks_signature(header.kid.as_deref(), signed.as_bytes(), &sig_bytes)
            .await?;

        let payload_bytes = B64.decode(payload_b64).map_err(|_| OidcError::InvalidToken)?;
        let claims: JwtClaims =
            serde_json::from_slice(&payload_bytes).map_err(|_| OidcError::InvalidToken)?;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| OidcError::Internal)?
            .as_secs() as f64;

        if claims.iss != self.config.issuer
            || !claims.aud.includes(&self.config.client_id)
            || (claims.aud.len() > 1 && claims.azp.as_deref() != Some(self.config.client_id.as_str()))
            || claims.azp.as_deref().is_some_and(|azp| azp != self.config.client_id)
            || !constant_time_eq_bytes(claims.nonce.as_bytes(), expected_nonce.as_bytes())
            || !claims.exp.is_finite()
            || claims.exp <= now - 30.0
            || claims.nbf.is_some_and(|nbf| !nbf.is_finite() || nbf > now + 60.0)
            || !valid_subject(&claims.sub)
        {
            return Err(OidcError::InvalidToken);
        }

        let verified_email = if claims.email_verified == Some(true) {
            claims
                .email
                .as_deref()
                .map(str::trim)
                .filter(|e| {
                    !e.is_empty()
                        && !e.bytes().any(|b| b.is_ascii_control())
                        && !e.to_ascii_lowercase().ends_with("@id.invalid")
                })
                .map(str::to_ascii_lowercase)
        } else {
            None
        };

        let sanitized_name = claims.name.as_deref().and_then(sanitize_display_name);
        let display_name = sanitized_name
            .or_else(|| verified_email.as_deref().and_then(sanitize_display_name))
            .unwrap_or_else(|| claims.sub.clone());

        let verified = VerifiedOwner {
            issuer: claims.iss,
            sub: claims.sub,
            email: verified_email,
            display_name,
        };

        if self.config.has_static_allowlist() {
            let sub_allowed = self.config.allowed_subs.iter().any(|s| s == &verified.sub);
            let email_allowed = verified
                .email
                .as_deref()
                .is_some_and(|e| self.config.allowed_emails.iter().any(|allowed| allowed == e));
            if !sub_allowed && !email_allowed {
                return Err(OidcError::UnauthorizedOwner);
            }
        } else if self.config.is_claim_mode() {
            let Some(ref store) = self.owner_store else {
                return Err(OidcError::Internal);
            };
            store.claim_or_verify(&verified).await?;
        } else {
            return Err(OidcError::UnauthorizedOwner);
        }

        Ok(verified)
    }

    async fn verify_jwks_signature(
        &self,
        kid: Option<&str>,
        signed: &[u8],
        sig_bytes: &[u8],
    ) -> std::result::Result<(), OidcError> {
        let mut cache = self.jwks.lock().await;
        let needs_refresh = cache.as_ref().is_none_or(|(fetched, keys)| {
            fetched.elapsed() >= JWKS_TTL
                || (kid.is_some() && keys.candidates(kid).next().is_none())
        });
        if needs_refresh {
            let request = self.http.get(self.config.jwks_url()).timeout(JWKS_TIMEOUT);
            let keys: Jwks = bounded_json(request).await.ok_or(OidcError::InvalidToken)?;
            *cache = Some((Instant::now(), keys));
        }
        let (_, keys) = cache.as_ref().ok_or(OidcError::InvalidToken)?;
        let valid = keys.candidates(kid).any(|x| {
            B64.decode(x).is_ok_and(|x_bytes| {
                UnparsedPublicKey::new(&ED25519, &x_bytes)
                    .verify(signed, sig_bytes)
                    .is_ok()
            })
        });
        if valid {
            Ok(())
        } else {
            Err(OidcError::InvalidToken)
        }
    }
}

/// Format the browser-bound `alex_oidc_flow` `Set-Cookie` header scoped strictly to the callback path.
pub fn build_flow_set_cookie_header(value: &str, secure: bool) -> String {
    let max_age = LOGIN_TTL.as_secs();
    if secure {
        format!(
            "{OIDC_FLOW_COOKIE_NAME}={value}; Path={OIDC_CALLBACK_PATH}; HttpOnly; SameSite=Lax; Secure; Max-Age={max_age}"
        )
    } else {
        format!(
            "{OIDC_FLOW_COOKIE_NAME}={value}; Path={OIDC_CALLBACK_PATH}; HttpOnly; SameSite=Lax; Max-Age={max_age}"
        )
    }
}

/// Format an expiring `Set-Cookie` header to clear `alex_oidc_flow` after callback handling.
pub fn build_flow_clear_cookie_header(secure: bool) -> String {
    if secure {
        format!(
            "{OIDC_FLOW_COOKIE_NAME}=; Path={OIDC_CALLBACK_PATH}; HttpOnly; SameSite=Lax; Secure; Max-Age=0"
        )
    } else {
        format!(
            "{OIDC_FLOW_COOKIE_NAME}=; Path={OIDC_CALLBACK_PATH}; HttpOnly; SameSite=Lax; Max-Age=0"
        )
    }
}

fn validate_origin_str(raw_origin: &str) -> Result<String> {
    if raw_origin.is_empty() {
        bail!("OIDC public_origin must not be empty");
    }
    if has_whitespace_or_control(raw_origin) {
        bail!("OIDC public_origin must not contain whitespace or control characters");
    }
    let origin = raw_origin.trim_end_matches('/');
    let (orig_scheme, orig_rest) = split_http_scheme(origin).ok_or_else(|| {
        anyhow::anyhow!("OIDC public_origin must start with https:// (or http:// for loopback)")
    })?;
    if orig_rest.is_empty()
        || orig_rest.contains('/')
        || orig_rest.contains('?')
        || orig_rest.contains('#')
        || orig_rest.contains('@')
    {
        bail!("OIDC public_origin must be an origin (scheme://host[:port]) without path, query, fragment, or userinfo");
    }
    let (orig_host, _orig_port) = parse_authority_host_port(orig_rest, orig_scheme)
        .ok_or_else(|| anyhow::anyhow!("OIDC public_origin has an invalid host or port"))?;
    if orig_scheme == "http" && !is_loopback_host(orig_host) {
        bail!("OIDC public_origin may use plain http:// only for loopback hosts");
    }
    Ok(origin.to_string())
}

/// Compute `(origin, redirect_uri)` from validated `public_origin` or a strict loopback `Host` header.
///
/// Never reads redirect targets from URL query parameters. When `public_origin` is `None`, only
/// loopback `Host` headers matching `bound_tcp_port` (when `Some` and non-zero) are accepted over
/// plain `http://`; `_is_secure` is intentionally ignored so an untrusted `X-Forwarded-Proto: https`
/// header cannot flip the loopback `redirect_uri` scheme. Operators behind TLS reverse proxies or on
/// non-loopback listeners MUST configure `--oidc-public-origin` (`ALEX_OIDC_PUBLIC_ORIGIN`).
pub fn compute_redirect_uri(
    public_origin: Option<&str>,
    host: Option<&str>,
    _is_secure: bool,
    bound_tcp_port: Option<u16>,
) -> std::result::Result<(String, String), OidcError> {
    if let Some(raw_orig) = public_origin {
        let orig = validate_origin_str(raw_orig).map_err(|_| OidcError::InvalidOrigin)?;
        return Ok((orig.clone(), format!("{orig}{OIDC_CALLBACK_PATH}")));
    }

    let raw_host = host
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .ok_or(OidcError::InvalidOrigin)?;
    if raw_host.contains('/')
        || raw_host.contains('@')
        || raw_host.contains('?')
        || raw_host.contains('#')
        || has_whitespace_or_control(raw_host)
    {
        return Err(OidcError::InvalidOrigin);
    }

    let (bare_host, port) =
        parse_authority_host_port(raw_host, "http").ok_or(OidcError::InvalidOrigin)?;
    if !is_loopback_host(bare_host) {
        return Err(OidcError::InvalidOrigin);
    }
    if let Some(expected_port) = bound_tcp_port.filter(|&p| p != 0)
        && port != expected_port
    {
        return Err(OidcError::InvalidOrigin);
    }

    let has_explicit_port = if let Some(rest) = raw_host.strip_prefix('[') {
        rest.find(']')
            .is_some_and(|close| rest[close + 1..].starts_with(':'))
    } else {
        raw_host.contains(':')
    };
    let lower_host = bare_host.to_ascii_lowercase();
    let origin = if has_explicit_port {
        format!("http://{lower_host}:{port}")
    } else {
        format!("http://{lower_host}")
    };
    Ok((origin.clone(), format!("{origin}{OIDC_CALLBACK_PATH}")))
}

/// Returns `true` when the `Accept` header explicitly prefers `application/json` over `text/html`.
pub fn accept_prefers_json(accept: Option<&str>) -> bool {
    let Some(header) = accept.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let mut best_json: Option<(f32, usize)> = None;
    let mut best_html: Option<(f32, usize)> = None;

    for (idx, part) in header.split(',').enumerate() {
        let mut segments = part.split(';');
        let Some(media) = segments.next().map(str::trim) else {
            continue;
        };
        let mut q = 1.0f32;
        for param in segments {
            if let Some((k, v)) = param.split_once('=')
                && k.trim().eq_ignore_ascii_case("q")
                && let Ok(parsed) = v.trim().parse::<f32>()
                && parsed.is_finite()
            {
                q = parsed.clamp(0.0, 1.0);
            }
        }
        if q <= 0.0 {
            continue;
        }
        let media_lower = media.to_ascii_lowercase();
        let is_json = media_lower == "application/json"
            || (media_lower.starts_with("application/") && media_lower.ends_with("+json"));
        let is_html = media_lower == "text/html" || media_lower == "application/xhtml+xml";
        if is_json && best_json.is_none_or(|(bq, _)| q > bq) {
            best_json = Some((q, idx));
        } else if is_html && best_html.is_none_or(|(bq, _)| q > bq) {
            best_html = Some((q, idx));
        }
    }

    match (best_json, best_html) {
        (Some(_), None) => true,
        (None, _) => false,
        (Some((jq, jidx)), Some((hq, hidx))) => jq > hq || (jq == hq && jidx < hidx),
    }
}

/// Split a comma-separated allowlist, trim entries, drop empties, optionally lowercase, and deduplicate.
pub fn split_csv(raw: &str, lowercase: bool) -> Vec<String> {
    dedup_clean(raw.split(',').map(str::to_string), lowercase)
}

fn dedup_clean(items: impl IntoIterator<Item = String>, lowercase: bool) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in items {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let normalized = if lowercase {
            trimmed.to_ascii_lowercase()
        } else {
            trimmed.to_string()
        };
        if seen.insert(normalized.clone()) {
            out.push(normalized);
        }
    }
    out
}

fn is_pending_valid_at(entry: &PendingLogin, now_ms: u64) -> bool {
    entry.created_at_ms > 0
        && entry.created_at_ms <= now_ms.saturating_add(MAX_PENDING_CLOCK_SKEW_MS)
        && now_ms.saturating_sub(entry.created_at_ms) <= LOGIN_TTL_MS
}

fn prune_expired_pending(pending: &mut VecDeque<PendingLogin>, now_ms: u64) {
    pending.retain(|entry| is_pending_valid_at(entry, now_ms));
}

fn non_empty_val(val: Option<String>) -> Option<String> {
    val.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn parse_bool_val(val: Option<String>) -> bool {
    val.map(|s| s.trim().to_ascii_lowercase())
        .is_some_and(|v| matches!(v.as_str(), "1" | "true" | "yes"))
}

fn split_http_scheme(s: &str) -> Option<(&'static str, &str)> {
    if let Some(rest) = s.strip_prefix("https://") {
        Some(("https", rest))
    } else if let Some(rest) = s.strip_prefix("http://") {
        Some(("http", rest))
    } else {
        None
    }
}

fn has_whitespace_or_control(s: &str) -> bool {
    s.bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        || s.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn random_b64url<const N: usize>() -> std::result::Result<String, OidcError> {
    let mut bytes = [0u8; N];
    aws_lc_rs::rand::fill(&mut bytes).map_err(|_| OidcError::Internal)?;
    Ok(B64.encode(bytes))
}

fn random_hex<const N: usize>() -> std::result::Result<String, OidcError> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut bytes = [0u8; N];
    aws_lc_rs::rand::fill(&mut bytes).map_err(|_| OidcError::Internal)?;
    let mut out = String::with_capacity(N * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

fn encode_query(pairs: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        percent_encode_into(k, &mut out);
        out.push('=');
        percent_encode_into(v, &mut out);
    }
    out
}

fn percent_encode_into(input: &str, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
}

fn percent_decode_form(raw: &str) -> Option<String> {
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
                    return None;
                }
                let hi = (bytes[i + 1] as char).to_digit(16)?;
                let lo = (bytes[i + 2] as char).to_digit(16)?;
                out.push(((hi << 4) | lo) as u8);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn extract_unique_state(raw_query: &str) -> std::result::Result<String, OidcError> {
    let mut state: Option<String> = None;
    for pair in raw_query.split('&').filter(|p| !p.is_empty()) {
        let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode_form(raw_k).ok_or(OidcError::InvalidState)?;
        if key == "state" {
            if state.is_some() {
                return Err(OidcError::InvalidState);
            }
            let val = percent_decode_form(raw_v).ok_or(OidcError::InvalidState)?;
            state = Some(val);
        }
    }
    state.filter(|s| !s.is_empty()).ok_or(OidcError::InvalidState)
}

#[derive(Default)]
struct CallbackParams {
    code: Option<String>,
    iss: Option<String>,
    error: Option<String>,
}

fn parse_callback_params(raw_query: &str) -> std::result::Result<CallbackParams, OidcError> {
    let mut params = CallbackParams::default();
    for pair in raw_query.split('&').filter(|p| !p.is_empty()) {
        let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode_form(raw_k).ok_or(OidcError::MissingCode)?;
        match key.as_str() {
            "code" => {
                if params.code.is_some() {
                    return Err(OidcError::MissingCode);
                }
                params.code = Some(percent_decode_form(raw_v).ok_or(OidcError::MissingCode)?);
            }
            "iss" => {
                if params.iss.is_some() {
                    return Err(OidcError::InvalidToken);
                }
                params.iss = Some(percent_decode_form(raw_v).ok_or(OidcError::InvalidToken)?);
            }
            "error" => {
                if params.error.is_some() {
                    return Err(OidcError::ProviderError);
                }
                params.error = Some(percent_decode_form(raw_v).ok_or(OidcError::ProviderError)?);
            }
            _ => {}
        }
    }
    Ok(params)
}

async fn bounded_json<T: DeserializeOwned>(request: reqwest::RequestBuilder) -> Option<T> {
    let mut response = request.send().await.ok()?;
    if !response.status().is_success()
        || response
            .content_length()
            .is_some_and(|n| n > MAX_UPSTREAM_BYTES as u64)
    {
        return None;
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if chunk.len() > MAX_UPSTREAM_BYTES.saturating_sub(bytes.len()) {
            return None;
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).ok()
}

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Value>,
}

impl Jwks {
    fn candidates<'a>(&'a self, kid: Option<&'a str>) -> impl Iterator<Item = &'a str> {
        self.keys
            .iter()
            .filter(move |key| {
                key.get("kty").and_then(Value::as_str) == Some("OKP")
                    && key.get("crv").and_then(Value::as_str) == Some("Ed25519")
                    && key.get("use").is_none_or(|v| v.as_str() == Some("sig"))
                    && key.get("alg").is_none_or(|v| v.as_str() == Some("EdDSA"))
                    && kid.is_none_or(|id| key.get("kid").and_then(Value::as_str) == Some(id))
            })
            .filter_map(|key| key.get("x").and_then(Value::as_str))
    }
}

/// When present, a typed claim must have its declared type, rejecting JSON `null`.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default, deserialize_with = "present")]
    kid: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

impl Audience {
    fn includes(&self, client: &str) -> bool {
        match self {
            Self::One(id) => id == client,
            Self::Many(ids) => ids.iter().any(|id| id == client),
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::One(_) => 1,
            Self::Many(ids) => ids.len(),
        }
    }
}

#[derive(Deserialize)]
struct JwtClaims {
    iss: String,
    aud: Audience,
    #[serde(default, deserialize_with = "present")]
    azp: Option<String>,
    nonce: String,
    exp: f64,
    #[serde(default, deserialize_with = "present")]
    nbf: Option<f64>,
    sub: String,
    #[serde(default, deserialize_with = "present")]
    email: Option<String>,
    #[serde(default, deserialize_with = "present")]
    email_verified: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    name: Option<String>,
}

fn valid_subject(sub: &str) -> bool {
    !sub.is_empty()
        && sub.len() <= 256
        && sub == sub.trim()
        && !sub.chars().any(char::is_control)
}

fn sanitize_display_name(raw: &str) -> Option<String> {
    if raw.chars().any(char::is_control) {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > 256
        || trimmed.to_ascii_lowercase().contains("@id.invalid")
    {
        return None;
    }
    Some(trimmed.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OidcOwnerRecord {
    schema: String,
    issuer: String,
    sub: String,
    display_name: String,
    claimed_at_ms: u64,
}

impl OidcOwnerRecord {
    fn validate(&self) -> Result<()> {
        if self.schema != OIDC_OWNER_SCHEMA_V1 {
            bail!(
                "unsupported oidc owner schema `{}` (expected `{OIDC_OWNER_SCHEMA_V1}`)",
                self.schema
            );
        }
        if self.issuer.is_empty() || has_whitespace_or_control(&self.issuer) {
            bail!("invalid issuer in {OIDC_OWNER_FILE_NAME}");
        }
        if !valid_subject(&self.sub) {
            bail!("invalid sub in {OIDC_OWNER_FILE_NAME}");
        }
        if self.display_name.is_empty()
            || self.display_name.chars().count() > 256
            || self.display_name.chars().any(char::is_control)
        {
            bail!("invalid display_name in {OIDC_OWNER_FILE_NAME}");
        }
        if self.claimed_at_ms == 0 {
            bail!("claimed_at_ms must be > 0 in {OIDC_OWNER_FILE_NAME}");
        }
        Ok(())
    }
}

struct OwnerClaimStore {
    alex_dir: PathBuf,
    in_process_lock: Mutex<()>,
}

impl OwnerClaimStore {
    fn new(alex_dir: PathBuf) -> Self {
        Self {
            alex_dir,
            in_process_lock: Mutex::new(()),
        }
    }

    async fn is_claim_pending(&self) -> bool {
        let alex_dir = self.alex_dir.clone();
        tokio::task::spawn_blocking(move || probe_claim_pending_sync(&alex_dir))
            .await
            .unwrap_or(false)
    }

    async fn claim_or_verify(
        &self,
        verified: &VerifiedOwner,
    ) -> std::result::Result<(), OidcError> {
        let _guard = self.in_process_lock.lock().await;
        let alex_dir = self.alex_dir.clone();
        let verified = verified.clone();
        match tokio::task::spawn_blocking(move || claim_or_verify_sync(&alex_dir, &verified)).await
        {
            Ok(res) => res,
            Err(err) => {
                eprintln!("warning: OIDC owner claim blocking task failed: {err}");
                Err(OidcError::Internal)
            }
        }
    }
}

fn verify_owner_matches(
    record: &OidcOwnerRecord,
    verified: &VerifiedOwner,
) -> std::result::Result<(), OidcError> {
    let iss_ok = constant_time_eq_bytes(record.issuer.as_bytes(), verified.issuer.as_bytes());
    let sub_ok = constant_time_eq_bytes(record.sub.as_bytes(), verified.sub.as_bytes());
    if iss_ok && sub_ok {
        Ok(())
    } else {
        Err(OidcError::UnauthorizedOwner)
    }
}

fn parse_and_validate_owner_bytes(bytes: &[u8]) -> Result<OidcOwnerRecord> {
    let record: OidcOwnerRecord =
        serde_json::from_slice(bytes).with_context(|| format!("parsing {OIDC_OWNER_FILE_NAME}"))?;
    record.validate()?;
    Ok(record)
}

fn build_owner_payload(verified: &VerifiedOwner) -> std::result::Result<Vec<u8>, OidcError> {
    let record = OidcOwnerRecord {
        schema: OIDC_OWNER_SCHEMA_V1.to_string(),
        issuer: verified.issuer.clone(),
        sub: verified.sub.clone(),
        display_name: verified.display_name.clone(),
        claimed_at_ms: utc_ms(),
    };
    if let Err(err) = record.validate() {
        eprintln!("warning: OIDC owner claim record failed validation: {err:#}");
        return Err(OidcError::Internal);
    }
    let mut payload = match serde_json::to_vec(&record) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("warning: OIDC owner claim failed serializing record: {err}");
            return Err(OidcError::Internal);
        }
    };
    payload.push(b'\n');
    if (payload.len() as u64) > MAX_OIDC_OWNER_BYTES {
        eprintln!("warning: OIDC owner claim record exceeds max size");
        return Err(OidcError::Internal);
    }
    Ok(payload)
}

#[cfg(unix)]
struct FlockGuard(std::fs::File);

#[cfg(unix)]
impl Drop for FlockGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

#[cfg(unix)]
struct TempAtGuard {
    dir_fd: RawFd,
    name: std::ffi::CString,
    active: bool,
}

#[cfg(unix)]
impl TempAtGuard {
    fn disarm(&mut self) {
        self.active = false;
    }

    fn unlink_now(&mut self) {
        if self.active {
            self.active = false;
            unsafe {
                libc::unlinkat(self.dir_fd, self.name.as_ptr(), 0);
            }
        }
    }
}

#[cfg(unix)]
impl Drop for TempAtGuard {
    fn drop(&mut self) {
        self.unlink_now();
    }
}

#[cfg(unix)]
enum ExistingOwner {
    Missing,
    Valid(OidcOwnerRecord),
}

#[cfg(unix)]
fn probe_claim_pending_sync(alex_dir: &Path) -> bool {
    let Ok(c_root) = std::ffi::CString::new(alex_dir.as_os_str().as_bytes()) else {
        return false;
    };
    let raw_root = unsafe {
        libc::open(
            c_root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_root < 0 {
        return false;
    }
    let mut dir_fd = unsafe { OwnedFd::from_raw_fd(raw_root) };

    for seg in ["runtime", "auth"] {
        let Ok(c_seg) = std::ffi::CString::new(seg.as_bytes()) else {
            return false;
        };
        let next = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c_seg.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next < 0 {
            return std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT);
        }
        dir_fd = unsafe { OwnedFd::from_raw_fd(next) };
    }

    let Ok(c_leaf) = std::ffi::CString::new(OIDC_OWNER_FILE_NAME.as_bytes()) else {
        return false;
    };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            c_leaf.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc == 0 {
        return false;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT)
}

#[cfg(unix)]
fn read_existing_owner_at_fd(auth_fd: RawFd) -> std::result::Result<ExistingOwner, OidcError> {
    let c_leaf =
        std::ffi::CString::new(OIDC_OWNER_FILE_NAME.as_bytes()).map_err(|_| OidcError::Internal)?;
    let raw_fd = unsafe {
        libc::openat(
            auth_fd,
            c_leaf.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(ExistingOwner::Missing);
        }
        eprintln!("warning: OIDC owner claim failed opening {OIDC_OWNER_FILE_NAME}: {err}");
        return Err(OidcError::Internal);
    }
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(owned.as_raw_fd(), &mut st) } != 0 {
        let err = std::io::Error::last_os_error();
        eprintln!("warning: OIDC owner claim failed fstat on {OIDC_OWNER_FILE_NAME}: {err}");
        return Err(OidcError::Internal);
    }
    if (st.st_mode as u32 & libc::S_IFMT as u32) != libc::S_IFREG as u32 {
        eprintln!("warning: OIDC owner claim refusing non-regular {OIDC_OWNER_FILE_NAME}");
        return Err(OidcError::Internal);
    }
    if st.st_size < 0 || (st.st_size as u64) > MAX_OIDC_OWNER_BYTES {
        eprintln!("warning: OIDC owner claim refusing oversized {OIDC_OWNER_FILE_NAME}");
        return Err(OidcError::Internal);
    }
    let file = std::fs::File::from(owned);
    let mut buf = Vec::with_capacity((st.st_size as usize).min(MAX_OIDC_OWNER_BYTES as usize));
    if let Err(err) = file.take(MAX_OIDC_OWNER_BYTES + 1).read_to_end(&mut buf) {
        eprintln!("warning: OIDC owner claim failed reading {OIDC_OWNER_FILE_NAME}: {err}");
        return Err(OidcError::Internal);
    }
    if (buf.len() as u64) > MAX_OIDC_OWNER_BYTES {
        eprintln!("warning: OIDC owner claim refusing oversized {OIDC_OWNER_FILE_NAME}");
        return Err(OidcError::Internal);
    }
    match parse_and_validate_owner_bytes(&buf) {
        Ok(record) => Ok(ExistingOwner::Valid(record)),
        Err(err) => {
            eprintln!("warning: OIDC owner claim invalid {OIDC_OWNER_FILE_NAME}: {err:#}");
            Err(OidcError::Internal)
        }
    }
}

#[cfg(unix)]
fn claim_or_verify_sync(
    alex_dir: &Path,
    verified: &VerifiedOwner,
) -> std::result::Result<(), OidcError> {
    if let Err(err) = ensure_dir_nofollow(alex_dir, None) {
        eprintln!("warning: OIDC owner claim failed preparing alex_dir: {err:#}");
        return Err(OidcError::Internal);
    }
    let auth_fd = match ensure_confined_dir_fd(alex_dir, &["runtime", "auth"], Some(0o700)) {
        Ok(fd) => fd,
        Err(err) => {
            eprintln!("warning: OIDC owner claim failed preparing runtime/auth: {err:#}");
            return Err(OidcError::Internal);
        }
    };
    let auth_label = alex_dir.join("runtime").join("auth");
    let lock_file = match open_regular_file_at_fd(
        auth_fd.as_raw_fd(),
        &auth_label,
        OIDC_OWNER_LOCK_NAME,
        true,
        false,
        true,
        Some(0o600),
    ) {
        Ok(f) => f,
        Err(err) => {
            eprintln!("warning: OIDC owner claim failed opening lock file: {err:#}");
            return Err(OidcError::Internal);
        }
    };
    loop {
        if unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX) } == 0 {
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        eprintln!("warning: OIDC owner claim failed acquiring flock: {err}");
        return Err(OidcError::Internal);
    }
    let _flock_guard = FlockGuard(lock_file);

    if let ExistingOwner::Valid(record) = read_existing_owner_at_fd(auth_fd.as_raw_fd())? {
        return verify_owner_matches(&record, verified);
    }

    let payload = build_owner_payload(verified)?;
    let tmp_name = format!(".oidc_owner.tmp.{}", random_hex::<16>()?);
    let c_tmp = std::ffi::CString::new(tmp_name.as_bytes()).map_err(|_| OidcError::Internal)?;
    let raw_tmp = unsafe {
        libc::openat(
            auth_fd.as_raw_fd(),
            c_tmp.as_ptr(),
            libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if raw_tmp < 0 {
        let err = std::io::Error::last_os_error();
        eprintln!("warning: OIDC owner claim failed creating temp file: {err}");
        return Err(OidcError::Internal);
    }
    let mut tmp_file = unsafe { std::fs::File::from_raw_fd(raw_tmp) };
    let mut tmp_guard = TempAtGuard {
        dir_fd: auth_fd.as_raw_fd(),
        name: c_tmp,
        active: true,
    };

    if unsafe { libc::fchmod(tmp_file.as_raw_fd(), 0o600) } != 0 {
        let err = std::io::Error::last_os_error();
        eprintln!("warning: OIDC owner claim failed fchmod on temp file: {err}");
        return Err(OidcError::Internal);
    }
    if let Err(err) = tmp_file.write_all(&payload) {
        eprintln!("warning: OIDC owner claim failed writing temp file: {err}");
        return Err(OidcError::Internal);
    }
    if let Err(err) = tmp_file.sync_all() {
        eprintln!("warning: OIDC owner claim failed syncing temp file: {err}");
        return Err(OidcError::Internal);
    }
    drop(tmp_file);

    let c_target =
        std::ffi::CString::new(OIDC_OWNER_FILE_NAME.as_bytes()).map_err(|_| OidcError::Internal)?;
    let link_rc = unsafe {
        libc::linkat(
            auth_fd.as_raw_fd(),
            tmp_guard.name.as_ptr(),
            auth_fd.as_raw_fd(),
            c_target.as_ptr(),
            0,
        )
    };
    if link_rc == 0 {
        tmp_guard.unlink_now();
        let _ = unsafe { libc::fsync(auth_fd.as_raw_fd()) };
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    tmp_guard.unlink_now();
    if err.raw_os_error() == Some(libc::EEXIST) {
        return match read_existing_owner_at_fd(auth_fd.as_raw_fd())? {
            ExistingOwner::Valid(existing) => verify_owner_matches(&existing, verified),
            ExistingOwner::Missing => {
                eprintln!(
                    "warning: OIDC owner claim saw EEXIST on linkat but {OIDC_OWNER_FILE_NAME} is missing"
                );
                Err(OidcError::Internal)
            }
        };
    }
    eprintln!("warning: OIDC owner claim failed linkat: {err}");
    Err(OidcError::Internal)
}

#[cfg(not(unix))]
fn probe_claim_pending_sync(alex_dir: &Path) -> bool {
    let Ok(root_meta) = std::fs::symlink_metadata(alex_dir) else {
        return false;
    };
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return false;
    }
    let mut cur = alex_dir.to_path_buf();
    for seg in ["runtime", "auth"] {
        cur.push(seg);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return false;
                }
            }
            Err(e) => return e.kind() == std::io::ErrorKind::NotFound,
        }
    }
    cur.push(OIDC_OWNER_FILE_NAME);
    matches!(
        std::fs::symlink_metadata(&cur),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound
    )
}

#[cfg(not(unix))]
fn read_existing_owner_path(path: &Path) -> std::result::Result<Option<OidcOwnerRecord>, OidcError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_OIDC_OWNER_BYTES
            {
                eprintln!("warning: OIDC owner claim refusing invalid {OIDC_OWNER_FILE_NAME}");
                return Err(OidcError::Internal);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            eprintln!("warning: OIDC owner claim failed stating {OIDC_OWNER_FILE_NAME}: {e}");
            return Err(OidcError::Internal);
        }
    }
    let file = std::fs::File::open(path).map_err(|e| {
        eprintln!("warning: OIDC owner claim failed opening {OIDC_OWNER_FILE_NAME}: {e}");
        OidcError::Internal
    })?;
    let mut buf = Vec::new();
    file.take(MAX_OIDC_OWNER_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| {
            eprintln!("warning: OIDC owner claim failed reading {OIDC_OWNER_FILE_NAME}: {e}");
            OidcError::Internal
        })?;
    if (buf.len() as u64) > MAX_OIDC_OWNER_BYTES {
        eprintln!("warning: OIDC owner claim refusing oversized {OIDC_OWNER_FILE_NAME}");
        return Err(OidcError::Internal);
    }
    parse_and_validate_owner_bytes(&buf)
        .map(Some)
        .map_err(|e| {
            eprintln!("warning: OIDC owner claim invalid {OIDC_OWNER_FILE_NAME}: {e:#}");
            OidcError::Internal
        })
}

#[cfg(not(unix))]
fn claim_or_verify_sync(
    alex_dir: &Path,
    verified: &VerifiedOwner,
) -> std::result::Result<(), OidcError> {
    ensure_dir_nofollow(alex_dir, None).map_err(|e| {
        eprintln!("warning: OIDC owner claim failed preparing alex_dir: {e:#}");
        OidcError::Internal
    })?;
    ensure_confined_dir(alex_dir, &["runtime", "auth"], Some(0o700)).map_err(|e| {
        eprintln!("warning: OIDC owner claim failed preparing runtime/auth: {e:#}");
        OidcError::Internal
    })?;
    let auth_dir = alex_dir.join("runtime").join("auth");
    let target = auth_dir.join(OIDC_OWNER_FILE_NAME);
    if let Some(record) = read_existing_owner_path(&target)? {
        return verify_owner_matches(&record, verified);
    }
    let payload = build_owner_payload(verified)?;
    let tmp_path = auth_dir.join(format!(".oidc_owner.tmp.{}", random_hex::<16>()?));
    let mut tmp = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| {
            eprintln!("warning: OIDC owner claim failed creating temp file: {e}");
            OidcError::Internal
        })?;
    if let Err(e) = tmp.write_all(&payload).and_then(|()| tmp.sync_all()) {
        drop(tmp);
        let _ = std::fs::remove_file(&tmp_path);
        eprintln!("warning: OIDC owner claim failed writing temp file: {e}");
        return Err(OidcError::Internal);
    }
    drop(tmp);
    match std::fs::hard_link(&tmp_path, &target) {
        Ok(()) => {
            let _ = std::fs::remove_file(&tmp_path);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = std::fs::remove_file(&tmp_path);
            match read_existing_owner_path(&target)? {
                Some(existing) => verify_owner_matches(&existing, verified),
                None => Err(OidcError::Internal),
            }
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp_path);
            eprintln!("warning: OIDC owner claim failed hard_link: {e}");
            Err(OidcError::Internal)
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OidcPendingFile {
    schema: String,
    entries: VecDeque<PendingLogin>,
}

impl OidcPendingFile {
    fn validate(&self) -> Result<()> {
        if self.schema != OIDC_PENDING_SCHEMA_V1 {
            bail!("unsupported {OIDC_PENDING_FILE_NAME} schema");
        }
        for entry in &self.entries {
            validate_pending_login(entry)?;
        }
        Ok(())
    }
}

fn validate_pending_login(entry: &PendingLogin) -> Result<()> {
    for field in [
        entry.state.as_str(),
        entry.nonce.as_str(),
        entry.code_verifier.as_str(),
        entry.flow_binding.as_str(),
        entry.redirect_uri.as_str(),
    ] {
        if field.is_empty() || field.len() > 2048 || field.chars().any(char::is_control) {
            bail!("invalid pending login entry in {OIDC_PENDING_FILE_NAME}");
        }
    }
    if entry.created_at_ms == 0 {
        bail!("created_at_ms must be > 0 in {OIDC_PENDING_FILE_NAME}");
    }
    Ok(())
}

fn parse_and_validate_pending_bytes(bytes: &[u8]) -> Result<VecDeque<PendingLogin>> {
    let parsed: OidcPendingFile = serde_json::from_slice(bytes)
        .map_err(|_| anyhow::anyhow!("malformed JSON in {OIDC_PENDING_FILE_NAME}"))?;
    parsed.validate()?;
    Ok(parsed.entries)
}

fn serialize_pending_entries(
    entries: &VecDeque<PendingLogin>,
) -> std::result::Result<Vec<u8>, OidcError> {
    let file = OidcPendingFile {
        schema: OIDC_PENDING_SCHEMA_V1.to_string(),
        entries: entries.clone(),
    };
    if file.validate().is_err() {
        eprintln!("warning: OIDC pending login store failed validation before save");
        return Err(OidcError::Internal);
    }
    let mut payload = match serde_json::to_vec(&file) {
        Ok(v) => v,
        Err(_) => {
            eprintln!("warning: OIDC pending login store failed serializing state");
            return Err(OidcError::Internal);
        }
    };
    payload.push(b'\n');
    if (payload.len() as u64) > MAX_OIDC_PENDING_BYTES {
        eprintln!("warning: OIDC pending login store exceeds max size");
        return Err(OidcError::Internal);
    }
    Ok(payload)
}

fn insert_pending_entry(entries: &mut VecDeque<PendingLogin>, login: PendingLogin, now_ms: u64) {
    prune_expired_pending(entries, now_ms);
    while entries.len() >= MAX_PENDING_LOGINS {
        entries.pop_front();
    }
    entries.push_back(login);
}

fn consume_pending_entry(
    entries: &mut VecDeque<PendingLogin>,
    state: &str,
    now_ms: u64,
) -> (Option<PendingLogin>, bool) {
    let len_before = entries.len();
    let mut matched: Option<usize> = None;
    for (idx, login) in entries.iter().enumerate() {
        if constant_time_eq_bytes(login.state.as_bytes(), state.as_bytes()) {
            matched = Some(idx);
        }
    }
    let removed = matched.and_then(|idx| entries.remove(idx));
    prune_expired_pending(entries, now_ms);
    while entries.len() > MAX_PENDING_LOGINS {
        entries.pop_front();
    }
    let mutated = removed.is_some() || entries.len() != len_before;
    let valid = removed.filter(|login| is_pending_valid_at(login, now_ms));
    (valid, mutated)
}

impl PendingLoginStore {
    async fn insert(
        &self,
        login: PendingLogin,
        now_ms: u64,
    ) -> std::result::Result<(), OidcError> {
        match self {
            Self::Memory(m) => {
                let mut pending = m.lock().await;
                insert_pending_entry(&mut pending, login, now_ms);
                Ok(())
            }
            Self::Disk {
                alex_dir,
                in_process_lock,
            } => {
                let _guard = in_process_lock.lock().await;
                let dir = alex_dir.clone();
                match tokio::task::spawn_blocking(move || {
                    insert_pending_disk_sync(&dir, login, now_ms)
                })
                .await
                {
                    Ok(res) => res,
                    Err(_) => {
                        eprintln!("warning: OIDC pending login save task failed");
                        Err(OidcError::Internal)
                    }
                }
            }
        }
    }

    async fn consume(
        &self,
        state: &str,
        now_ms: u64,
    ) -> std::result::Result<Option<PendingLogin>, OidcError> {
        match self {
            Self::Memory(m) => {
                let mut pending = m.lock().await;
                let (valid, _) = consume_pending_entry(&mut pending, state, now_ms);
                Ok(valid)
            }
            Self::Disk {
                alex_dir,
                in_process_lock,
            } => {
                let _guard = in_process_lock.lock().await;
                let dir = alex_dir.clone();
                let state = state.to_string();
                match tokio::task::spawn_blocking(move || {
                    consume_pending_disk_sync(&dir, &state, now_ms)
                })
                .await
                {
                    Ok(res) => res,
                    Err(_) => {
                        eprintln!("warning: OIDC pending login consume task failed");
                        Err(OidcError::Internal)
                    }
                }
            }
        }
    }

    #[cfg(test)]
    async fn len(&self) -> usize {
        match self {
            Self::Memory(m) => m.lock().await.len(),
            Self::Disk {
                alex_dir,
                in_process_lock,
            } => {
                let _guard = in_process_lock.lock().await;
                let dir = alex_dir.clone();
                tokio::task::spawn_blocking(move || count_pending_disk_sync(&dir))
                    .await
                    .unwrap_or(0)
            }
        }
    }

    #[cfg(test)]
    async fn last_state(&self) -> Option<String> {
        match self {
            Self::Memory(m) => m.lock().await.back().map(|l| l.state.clone()),
            Self::Disk {
                alex_dir,
                in_process_lock,
            } => {
                let _guard = in_process_lock.lock().await;
                let dir = alex_dir.clone();
                tokio::task::spawn_blocking(move || last_pending_state_disk_sync(&dir))
                    .await
                    .ok()
                    .flatten()
            }
        }
    }
}

#[cfg(unix)]
fn open_existing_auth_dir_fd(alex_dir: &Path) -> std::result::Result<Option<OwnedFd>, OidcError> {
    let c_root = std::ffi::CString::new(alex_dir.as_os_str().as_bytes())
        .map_err(|_| OidcError::Internal)?;
    let raw_root = unsafe {
        libc::open(
            c_root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_root < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        eprintln!("warning: OIDC pending store failed opening alex_dir: {err}");
        return Err(OidcError::Internal);
    }
    let mut dir_fd = unsafe { OwnedFd::from_raw_fd(raw_root) };
    for seg in ["runtime", "auth"] {
        let c_seg = std::ffi::CString::new(seg.as_bytes()).map_err(|_| OidcError::Internal)?;
        let next = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c_seg.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(None);
            }
            eprintln!("warning: OIDC pending store failed opening runtime/auth: {err}");
            return Err(OidcError::Internal);
        }
        dir_fd = unsafe { OwnedFd::from_raw_fd(next) };
    }
    Ok(Some(dir_fd))
}

#[cfg(unix)]
fn lock_pending_at_fd(auth_fd: RawFd, auth_label: &Path) -> std::result::Result<FlockGuard, OidcError> {
    let lock_file = match open_regular_file_at_fd(
        auth_fd,
        auth_label,
        OIDC_PENDING_LOCK_NAME,
        true,
        false,
        true,
        Some(0o600),
    ) {
        Ok(f) => f,
        Err(_) => {
            eprintln!("warning: OIDC pending store failed opening lock file");
            return Err(OidcError::Internal);
        }
    };
    loop {
        if unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX) } == 0 {
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        eprintln!("warning: OIDC pending store failed acquiring flock: {err}");
        return Err(OidcError::Internal);
    }
    Ok(FlockGuard(lock_file))
}

#[cfg(unix)]
fn read_pending_at_fd(
    auth_fd: RawFd,
) -> std::result::Result<Option<VecDeque<PendingLogin>>, OidcError> {
    let c_leaf = std::ffi::CString::new(OIDC_PENDING_FILE_NAME.as_bytes())
        .map_err(|_| OidcError::Internal)?;
    let raw_fd = unsafe {
        libc::openat(
            auth_fd,
            c_leaf.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        eprintln!("warning: OIDC pending store failed opening {OIDC_PENDING_FILE_NAME}: {err}");
        return Err(OidcError::Internal);
    }
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(owned.as_raw_fd(), &mut st) } != 0 {
        let err = std::io::Error::last_os_error();
        eprintln!("warning: OIDC pending store failed fstat on {OIDC_PENDING_FILE_NAME}: {err}");
        return Err(OidcError::Internal);
    }
    if (st.st_mode as u32 & libc::S_IFMT as u32) != libc::S_IFREG as u32 {
        eprintln!("warning: OIDC pending store refusing non-regular {OIDC_PENDING_FILE_NAME}");
        return Err(OidcError::Internal);
    }
    if st.st_size < 0 || (st.st_size as u64) > MAX_OIDC_PENDING_BYTES {
        eprintln!("warning: OIDC pending store refusing oversized {OIDC_PENDING_FILE_NAME}");
        return Err(OidcError::Internal);
    }
    let file = std::fs::File::from(owned);
    let mut buf = Vec::with_capacity((st.st_size as usize).min(MAX_OIDC_PENDING_BYTES as usize));
    if let Err(err) = file.take(MAX_OIDC_PENDING_BYTES + 1).read_to_end(&mut buf) {
        eprintln!("warning: OIDC pending store failed reading {OIDC_PENDING_FILE_NAME}: {err}");
        return Err(OidcError::Internal);
    }
    if (buf.len() as u64) > MAX_OIDC_PENDING_BYTES {
        eprintln!("warning: OIDC pending store refusing oversized {OIDC_PENDING_FILE_NAME}");
        return Err(OidcError::Internal);
    }
    match parse_and_validate_pending_bytes(&buf) {
        Ok(entries) => Ok(Some(entries)),
        Err(_) => {
            eprintln!("warning: OIDC pending store invalid {OIDC_PENDING_FILE_NAME}");
            Err(OidcError::Internal)
        }
    }
}

#[cfg(unix)]
fn write_pending_at_fd(
    auth_fd: RawFd,
    entries: &VecDeque<PendingLogin>,
) -> std::result::Result<(), OidcError> {
    let payload = serialize_pending_entries(entries)?;
    let tmp_name = format!(".oidc_pending.tmp.{}", random_hex::<16>()?);
    let c_tmp = std::ffi::CString::new(tmp_name.as_bytes()).map_err(|_| OidcError::Internal)?;
    let raw_tmp = unsafe {
        libc::openat(
            auth_fd,
            c_tmp.as_ptr(),
            libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if raw_tmp < 0 {
        let err = std::io::Error::last_os_error();
        eprintln!("warning: OIDC pending store failed creating temp file: {err}");
        return Err(OidcError::Internal);
    }
    let mut tmp_file = unsafe { std::fs::File::from_raw_fd(raw_tmp) };
    let mut tmp_guard = TempAtGuard {
        dir_fd: auth_fd,
        name: c_tmp,
        active: true,
    };

    if unsafe { libc::fchmod(tmp_file.as_raw_fd(), 0o600) } != 0 {
        let err = std::io::Error::last_os_error();
        eprintln!("warning: OIDC pending store failed fchmod on temp file: {err}");
        return Err(OidcError::Internal);
    }
    if let Err(err) = tmp_file.write_all(&payload) {
        eprintln!("warning: OIDC pending store failed writing temp file: {err}");
        return Err(OidcError::Internal);
    }
    if let Err(err) = tmp_file.sync_all() {
        eprintln!("warning: OIDC pending store failed syncing temp file: {err}");
        return Err(OidcError::Internal);
    }
    drop(tmp_file);

    let c_target = std::ffi::CString::new(OIDC_PENDING_FILE_NAME.as_bytes())
        .map_err(|_| OidcError::Internal)?;
    let rc = unsafe {
        libc::renameat(
            auth_fd,
            tmp_guard.name.as_ptr(),
            auth_fd,
            c_target.as_ptr(),
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        eprintln!("warning: OIDC pending store failed renaming {OIDC_PENDING_FILE_NAME}: {err}");
        return Err(OidcError::Internal);
    }
    tmp_guard.disarm();
    let _ = unsafe { libc::fsync(auth_fd) };
    Ok(())
}

#[cfg(unix)]
fn insert_pending_disk_sync(
    alex_dir: &Path,
    login: PendingLogin,
    now_ms: u64,
) -> std::result::Result<(), OidcError> {
    if ensure_dir_nofollow(alex_dir, None).is_err() {
        eprintln!("warning: OIDC pending store failed preparing alex_dir");
        return Err(OidcError::Internal);
    }
    let auth_fd = match ensure_confined_dir_fd(alex_dir, &["runtime", "auth"], Some(0o700)) {
        Ok(fd) => fd,
        Err(_) => {
            eprintln!("warning: OIDC pending store failed preparing runtime/auth");
            return Err(OidcError::Internal);
        }
    };
    let auth_label = alex_dir.join("runtime").join("auth");
    let _flock_guard = lock_pending_at_fd(auth_fd.as_raw_fd(), &auth_label)?;

    let mut entries = read_pending_at_fd(auth_fd.as_raw_fd())?.unwrap_or_default();
    insert_pending_entry(&mut entries, login, now_ms);
    write_pending_at_fd(auth_fd.as_raw_fd(), &entries)
}

#[cfg(unix)]
fn consume_pending_disk_sync(
    alex_dir: &Path,
    state: &str,
    now_ms: u64,
) -> std::result::Result<Option<PendingLogin>, OidcError> {
    let Some(auth_fd) = open_existing_auth_dir_fd(alex_dir)? else {
        return Ok(None);
    };
    let c_leaf = std::ffi::CString::new(OIDC_PENDING_FILE_NAME.as_bytes())
        .map_err(|_| OidcError::Internal)?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let stat_rc = unsafe {
        libc::fstatat(
            auth_fd.as_raw_fd(),
            c_leaf.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if stat_rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
        return Ok(None);
    }

    let auth_label = alex_dir.join("runtime").join("auth");
    let _flock_guard = lock_pending_at_fd(auth_fd.as_raw_fd(), &auth_label)?;

    let Some(mut entries) = read_pending_at_fd(auth_fd.as_raw_fd())? else {
        return Ok(None);
    };
    let (valid, mutated) = consume_pending_entry(&mut entries, state, now_ms);
    if mutated {
        write_pending_at_fd(auth_fd.as_raw_fd(), &entries)?;
    }
    Ok(valid)
}

#[cfg(all(unix, test))]
fn count_pending_disk_sync(alex_dir: &Path) -> usize {
    let Ok(Some(auth_fd)) = open_existing_auth_dir_fd(alex_dir) else {
        return 0;
    };
    read_pending_at_fd(auth_fd.as_raw_fd())
        .ok()
        .flatten()
        .map_or(0, |entries| entries.len())
}

#[cfg(all(unix, test))]
fn last_pending_state_disk_sync(alex_dir: &Path) -> Option<String> {
    let Ok(Some(auth_fd)) = open_existing_auth_dir_fd(alex_dir) else {
        return None;
    };
    read_pending_at_fd(auth_fd.as_raw_fd())
        .ok()
        .flatten()
        .and_then(|entries| entries.back().map(|l| l.state.clone()))
}

#[cfg(not(unix))]
fn read_pending_path(path: &Path) -> std::result::Result<Option<VecDeque<PendingLogin>>, OidcError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_OIDC_PENDING_BYTES
            {
                eprintln!("warning: OIDC pending store refusing invalid {OIDC_PENDING_FILE_NAME}");
                return Err(OidcError::Internal);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            eprintln!("warning: OIDC pending store failed stating {OIDC_PENDING_FILE_NAME}: {e}");
            return Err(OidcError::Internal);
        }
    }
    let file = std::fs::File::open(path).map_err(|e| {
        eprintln!("warning: OIDC pending store failed opening {OIDC_PENDING_FILE_NAME}: {e}");
        OidcError::Internal
    })?;
    let mut buf = Vec::new();
    file.take(MAX_OIDC_PENDING_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| {
            eprintln!("warning: OIDC pending store failed reading {OIDC_PENDING_FILE_NAME}: {e}");
            OidcError::Internal
        })?;
    if (buf.len() as u64) > MAX_OIDC_PENDING_BYTES {
        eprintln!("warning: OIDC pending store refusing oversized {OIDC_PENDING_FILE_NAME}");
        return Err(OidcError::Internal);
    }
    parse_and_validate_pending_bytes(&buf)
        .map(Some)
        .map_err(|_| {
            eprintln!("warning: OIDC pending store invalid {OIDC_PENDING_FILE_NAME}");
            OidcError::Internal
        })
}

#[cfg(not(unix))]
fn write_pending_path(
    auth_dir: &Path,
    entries: &VecDeque<PendingLogin>,
) -> std::result::Result<(), OidcError> {
    let payload = serialize_pending_entries(entries)?;
    let tmp_path = auth_dir.join(format!(".oidc_pending.tmp.{}", random_hex::<16>()?));
    let target = auth_dir.join(OIDC_PENDING_FILE_NAME);
    let mut tmp = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| {
            eprintln!("warning: OIDC pending store failed creating temp file: {e}");
            OidcError::Internal
        })?;
    if let Err(e) = tmp.write_all(&payload).and_then(|()| tmp.sync_all()) {
        drop(tmp);
        let _ = std::fs::remove_file(&tmp_path);
        eprintln!("warning: OIDC pending store failed writing temp file: {e}");
        return Err(OidcError::Internal);
    }
    drop(tmp);
    if let Err(e) = std::fs::rename(&tmp_path, &target) {
        let _ = std::fs::remove_file(&tmp_path);
        eprintln!("warning: OIDC pending store failed renaming {OIDC_PENDING_FILE_NAME}: {e}");
        return Err(OidcError::Internal);
    }
    Ok(())
}

#[cfg(not(unix))]
fn insert_pending_disk_sync(
    alex_dir: &Path,
    login: PendingLogin,
    now_ms: u64,
) -> std::result::Result<(), OidcError> {
    ensure_dir_nofollow(alex_dir, None).map_err(|_| OidcError::Internal)?;
    ensure_confined_dir(alex_dir, &["runtime", "auth"], Some(0o700))
        .map_err(|_| OidcError::Internal)?;
    let auth_dir = alex_dir.join("runtime").join("auth");
    let target = auth_dir.join(OIDC_PENDING_FILE_NAME);
    let mut entries = read_pending_path(&target)?.unwrap_or_default();
    insert_pending_entry(&mut entries, login, now_ms);
    write_pending_path(&auth_dir, &entries)
}

#[cfg(not(unix))]
fn consume_pending_disk_sync(
    alex_dir: &Path,
    state: &str,
    now_ms: u64,
) -> std::result::Result<Option<PendingLogin>, OidcError> {
    let auth_dir = alex_dir.join("runtime").join("auth");
    let target = auth_dir.join(OIDC_PENDING_FILE_NAME);
    let Some(mut entries) = read_pending_path(&target)? else {
        return Ok(None);
    };
    let (valid, mutated) = consume_pending_entry(&mut entries, state, now_ms);
    if mutated {
        write_pending_path(&auth_dir, &entries)?;
    }
    Ok(valid)
}

#[cfg(all(not(unix), test))]
fn count_pending_disk_sync(alex_dir: &Path) -> usize {
    let target = alex_dir
        .join("runtime")
        .join("auth")
        .join(OIDC_PENDING_FILE_NAME);
    read_pending_path(&target)
        .ok()
        .flatten()
        .map_or(0, |entries| entries.len())
}

#[cfg(all(not(unix), test))]
fn last_pending_state_disk_sync(alex_dir: &Path) -> Option<String> {
    let target = alex_dir
        .join("runtime")
        .join("auth")
        .join(OIDC_PENDING_FILE_NAME);
    read_pending_path(&target)
        .ok()
        .flatten()
        .and_then(|entries| entries.back().map(|l| l.state.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
    use serde_json::json;

    fn base_config() -> OidcConfig {
        OidcConfig {
            issuer: "https://id.automagik.si/api/auth".into(),
            client_id: "alex-local".into(),
            allowed_subs: vec!["user-alice".into()],
            allowed_emails: vec![],
            public_origin: None,
            owner_claim_enabled: false,
        }
    }

    fn sign_jwt(key: &Ed25519KeyPair, header: Value, payload: Value) -> String {
        let h = B64.encode(serde_json::to_vec(&header).unwrap());
        let p = B64.encode(serde_json::to_vec(&payload).unwrap());
        let signed = format!("{h}.{p}");
        let sig = B64.encode(key.sign(signed.as_bytes()).as_ref());
        format!("{signed}.{sig}")
    }

    async fn client_with_key(cfg: OidcConfig, kid: &str, key: &Ed25519KeyPair) -> OidcClient {
        let client = OidcClient::new(cfg).unwrap();
        let x = B64.encode(key.public_key().as_ref());
        let jwks = Jwks {
            keys: vec![json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "use": "sig",
                "alg": "EdDSA",
                "kid": kid,
                "x": x,
            })],
        };
        *client.jwks.lock().await = Some((Instant::now(), jwks));
        client
    }

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    #[test]
    fn config_validation_enforces_fail_closed_rules() {
        assert!(base_config().validate().is_ok());

        // Empty allowlists fail closed.
        let mut no_allow = base_config();
        no_allow.allowed_subs.clear();
        assert!(no_allow.validate().is_err());

        // Plaintext remote issuer rejected; loopback allowed.
        let mut http_remote = base_config();
        http_remote.issuer = "http://id.automagik.si/api/auth".into();
        assert!(http_remote.validate().is_err());

        for local in [
            "http://127.0.0.1:8787/api/auth",
            "http://localhost:8787/api/auth",
            "http://[::1]:8787/api/auth",
        ] {
            let mut c = base_config();
            c.issuer = local.into();
            assert!(c.validate().is_ok(), "expected {local} to be accepted");
        }

        // Whitespace / control chars rejected.
        let mut ws_sub = base_config();
        ws_sub.allowed_subs = vec!["alice bob".into()];
        assert!(ws_sub.validate().is_err());

        let mut ctrl_iss = base_config();
        ctrl_iss.issuer = "https://id.automagik.si/api\nauth".into();
        assert!(ctrl_iss.validate().is_err());

        // @id.invalid in allowed_emails rejected (case-insensitive).
        let mut inv_email = base_config();
        inv_email.allowed_emails = vec!["User@ID.INVALID".into()];
        assert!(inv_email.validate().is_err());

        // Query / fragment / userinfo in issuer rejected.
        let mut q_iss = base_config();
        q_iss.issuer = "https://id.automagik.si/api/auth?x=1".into();
        assert!(q_iss.validate().is_err());
        let mut user_iss = base_config();
        user_iss.issuer = "https://user@id.automagik.si/api/auth".into();
        assert!(user_iss.validate().is_err());

        // public_origin validation.
        let mut ok_orig = base_config();
        ok_orig.public_origin = Some("https://alex.example.test:8443/".into());
        assert!(ok_orig.validate().is_ok());

        let mut local_orig = base_config();
        local_orig.public_origin = Some("http://127.0.0.1:7700".into());
        assert!(local_orig.validate().is_ok());

        for bad in [
            "http://alex.example.test",
            "https://alex.example.test/path",
            "https://alex.example.test?a=1",
            "https://alex.example.test#frag",
            "https://u@alex.example.test",
            "ftp://alex.example.test",
            "https://alex.example.test:0",
        ] {
            let mut c = base_config();
            c.public_origin = Some(bad.into());
            assert!(c.validate().is_err(), "expected {bad} to be rejected");
        }
    }

    #[test]
    fn normalize_deduplicates_and_lowercases_emails() {
        let mut cfg = OidcConfig {
            issuer: "  https://id.automagik.si/api/auth/  ".into(),
            client_id: " alex-local ".into(),
            allowed_subs: vec!["sub-1".into(), " sub-1 ".into(), "".into(), "sub-2".into()],
            allowed_emails: vec!["Alice@Example.COM".into(), "alice@example.com".into()],
            public_origin: Some(" https://alex.example.test/ ".into()),
            owner_claim_enabled: false,
        };
        cfg.normalize();
        assert_eq!(cfg.issuer, "https://id.automagik.si/api/auth");
        assert_eq!(cfg.client_id, "alex-local");
        assert_eq!(cfg.allowed_subs, vec!["sub-1", "sub-2"]);
        assert_eq!(cfg.allowed_emails, vec!["alice@example.com"]);
        assert_eq!(cfg.public_origin.as_deref(), Some("https://alex.example.test"));
    }

    #[tokio::test]
    async fn pending_logins_are_bounded_single_use_and_expire() {
        let client = OidcClient::new(base_config()).unwrap();
        let mut states = Vec::new();
        for i in 0..=MAX_PENDING_LOGINS {
            let started = client
                .begin_login(format!("http://127.0.0.1:7700{OIDC_CALLBACK_PATH}"))
                .await
                .unwrap();
            assert!(
                started.authorize_url.contains("scope=openid%20profile&"),
                "unexpected scope in {} at {i}",
                started.authorize_url
            );
            assert!(!started.flow_binding.is_empty());
            let st = client.pending.last_state().await.unwrap();
            states.push(st);
        }
        assert_eq!(client.pending.len().await, MAX_PENDING_LOGINS);
        // Oldest evicted.
        assert!(client.consume_state(&states[0]).await.is_none());
        // Second succeeds once, then replay fails.
        assert!(client.consume_state(&states[1]).await.is_some());
        assert!(client.consume_state(&states[1]).await.is_none());
        // Advance past TTL: expired entry is rejected and all expired entries are pruned.
        let future_ms = utc_ms() + LOGIN_TTL_MS + 1_000;
        assert!(
            client
                .consume_state_at(&states[2], future_ms)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(client.pending.len().await, 0);
    }

    #[tokio::test]
    async fn scope_includes_email_only_when_allowed_emails_configured() {
        let mut cfg = base_config();
        cfg.allowed_emails = vec!["alice@example.com".into()];
        let client = OidcClient::new(cfg).unwrap();
        let started = client
            .begin_login(format!("http://127.0.0.1:7700{OIDC_CALLBACK_PATH}"))
            .await
            .unwrap();
        assert!(started.authorize_url.contains("scope=openid%20profile%20email&"));
    }

    #[tokio::test]
    async fn duplicate_query_params_flow_binding_and_state_consumption_on_error() {
        let client = OidcClient::new(base_config()).unwrap();
        let s1 = client
            .begin_login(format!("http://127.0.0.1:7700{OIDC_CALLBACK_PATH}"))
            .await
            .unwrap();
        let st = client.pending.last_state().await.unwrap();

        // Duplicate state rejected without consuming.
        let err = client
            .complete_callback(
                &format!("state={st}&state=other&code=abc"),
                Some(&s1.flow_binding),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err, OidcError::InvalidState);

        // Duplicate code consumes state and rejects.
        let err = client
            .complete_callback(
                &format!("state={st}&code=a&code=b"),
                Some(&s1.flow_binding),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err, OidcError::MissingCode);
        assert!(client.consume_state(&st).await.is_none());

        // Missing flow cookie consumes state and rejects.
        let _ = client
            .begin_login(format!("http://127.0.0.1:7700{OIDC_CALLBACK_PATH}"))
            .await
            .unwrap();
        let st_missing = client.pending.last_state().await.unwrap();
        let err = client
            .complete_callback(&format!("state={st_missing}&code=abc"), None, None)
            .await
            .unwrap_err();
        assert_eq!(err, OidcError::InvalidState);
        assert!(client.consume_state(&st_missing).await.is_none());

        // Mismatched flow cookie consumes state and rejects.
        let _ = client
            .begin_login(format!("http://127.0.0.1:7700{OIDC_CALLBACK_PATH}"))
            .await
            .unwrap();
        let st_wrong = client.pending.last_state().await.unwrap();
        let err = client
            .complete_callback(
                &format!("state={st_wrong}&code=abc"),
                Some("wrong-flow-cookie"),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err, OidcError::InvalidState);
        assert!(client.consume_state(&st_wrong).await.is_none());

        // Provider error consumes state.
        let s2 = client
            .begin_login(format!("http://127.0.0.1:7700{OIDC_CALLBACK_PATH}"))
            .await
            .unwrap();
        let st2 = client.pending.last_state().await.unwrap();
        let err = client
            .complete_callback(
                &format!("state={st2}&error=access_denied"),
                Some(&s2.flow_binding),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err, OidcError::ProviderError);
        assert!(client.consume_state(&st2).await.is_none());

        // RFC 9207 §2.4: mismatched `iss` takes precedence over `error`.
        let s_iss = client
            .begin_login(format!("http://127.0.0.1:7700{OIDC_CALLBACK_PATH}"))
            .await
            .unwrap();
        let st_iss = client.pending.last_state().await.unwrap();
        let err = client
            .complete_callback(
                &format!("state={st_iss}&error=access_denied&iss=https%3A%2F%2Fevil.test"),
                Some(&s_iss.flow_binding),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err, OidcError::InvalidToken);
        assert!(client.consume_state(&st_iss).await.is_none());

        // Origin mismatch consumes state.
        let s3 = client
            .begin_login(format!("http://127.0.0.1:7700{OIDC_CALLBACK_PATH}"))
            .await
            .unwrap();
        let st3 = client.pending.last_state().await.unwrap();
        let err = client
            .complete_callback(
                &format!("state={st3}&code=abc"),
                Some(&s3.flow_binding),
                Some("http://127.0.0.1:9999"),
            )
            .await
            .unwrap_err();
        assert_eq!(err, OidcError::InvalidOrigin);
        assert!(client.consume_state(&st3).await.is_none());
    }

    #[tokio::test]
    async fn id_token_verification_enforces_claims_and_owner_policy() {
        let key = Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new()).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(key.as_ref()).unwrap();
        let mut cfg = base_config();
        cfg.allowed_emails = vec!["verified@example.com".into()];
        let client = client_with_key(cfg, "k1", &key).await;
        let now = now_secs();

        // Empty expected_nonce rejected.
        let tok_empty_nonce = sign_jwt(
            &key,
            json!({"alg": "EdDSA", "kid": "k1"}),
            json!({"iss": "https://id.automagik.si/api/auth", "aud": "alex-local", "nonce": "", "exp": now + 60, "sub": "user-alice"}),
        );
        assert_eq!(client.verify_id_token(&tok_empty_nonce, "").await, Err(OidcError::InvalidToken));

        // Unicode control char in sub rejected.
        let tok_uctrl_sub = sign_jwt(
            &key,
            json!({"alg": "EdDSA", "kid": "k1"}),
            json!({"iss": "https://id.automagik.si/api/auth", "aud": "alex-local", "nonce": "n", "exp": now + 60, "sub": "user-\u{0085}alice"}),
        );
        assert_eq!(client.verify_id_token(&tok_uctrl_sub, "n").await, Err(OidcError::InvalidToken));

        // alg: none rejected.
        let tok_none = sign_jwt(
            &key,
            json!({"alg": "none"}),
            json!({"iss": "https://id.automagik.si/api/auth", "aud": "alex-local", "nonce": "n", "exp": now + 60, "sub": "user-alice"}),
        );
        assert_eq!(client.verify_id_token(&tok_none, "n").await, Err(OidcError::InvalidToken));

        // null kid rejected.
        let tok_null_kid = sign_jwt(
            &key,
            json!({"alg": "EdDSA", "kid": null}),
            json!({"iss": "https://id.automagik.si/api/auth", "aud": "alex-local", "nonce": "n", "exp": now + 60, "sub": "user-alice"}),
        );
        assert_eq!(client.verify_id_token(&tok_null_kid, "n").await, Err(OidcError::InvalidToken));

        // null azp rejected.
        let tok_null_azp = sign_jwt(
            &key,
            json!({"alg": "EdDSA", "kid": "k1"}),
            json!({"iss": "https://id.automagik.si/api/auth", "aud": "alex-local", "azp": null, "nonce": "n", "exp": now + 60, "sub": "user-alice"}),
        );
        assert_eq!(client.verify_id_token(&tok_null_azp, "n").await, Err(OidcError::InvalidToken));

        // Many aud requires matching azp.
        let tok_many_no_azp = sign_jwt(
            &key,
            json!({"alg": "EdDSA", "kid": "k1"}),
            json!({"iss": "https://id.automagik.si/api/auth", "aud": ["alex-local", "other"], "nonce": "n", "exp": now + 60, "sub": "user-alice"}),
        );
        assert_eq!(client.verify_id_token(&tok_many_no_azp, "n").await, Err(OidcError::InvalidToken));

        let tok_many_bad_azp = sign_jwt(
            &key,
            json!({"alg": "EdDSA", "kid": "k1"}),
            json!({"iss": "https://id.automagik.si/api/auth", "aud": ["alex-local", "other"], "azp": "other", "nonce": "n", "exp": now + 60, "sub": "user-alice"}),
        );
        assert_eq!(client.verify_id_token(&tok_many_bad_azp, "n").await, Err(OidcError::InvalidToken));

        let tok_many_ok_azp = sign_jwt(
            &key,
            json!({"alg": "EdDSA", "kid": "k1"}),
            json!({"iss": "https://id.automagik.si/api/auth", "aud": ["alex-local", "other"], "azp": "alex-local", "nonce": "n", "exp": now + 60, "sub": "user-alice"}),
        );
        assert!(client.verify_id_token(&tok_many_ok_azp, "n").await.is_ok());

        // Expired token rejected.
        let tok_exp = sign_jwt(
            &key,
            json!({"alg": "EdDSA", "kid": "k1"}),
            json!({"iss": "https://id.automagik.si/api/auth", "aud": "alex-local", "nonce": "n", "exp": now - 60, "sub": "user-alice"}),
        );
        assert_eq!(client.verify_id_token(&tok_exp, "n").await, Err(OidcError::InvalidToken));

        // Future nbf rejected.
        let tok_nbf = sign_jwt(
            &key,
            json!({"alg": "EdDSA", "kid": "k1"}),
            json!({"iss": "https://id.automagik.si/api/auth", "aud": "alex-local", "nonce": "n", "exp": now + 300, "nbf": now + 120, "sub": "user-alice"}),
        );
        assert_eq!(client.verify_id_token(&tok_nbf, "n").await, Err(OidcError::InvalidToken));

        // Unverified allowed email rejected.
        let tok_unverified = sign_jwt(
            &key,
            json!({"alg": "EdDSA", "kid": "k1"}),
            json!({"iss": "https://id.automagik.si/api/auth", "aud": "alex-local", "nonce": "n", "exp": now + 60, "sub": "other-sub", "email": "verified@example.com", "email_verified": false}),
        );
        assert_eq!(client.verify_id_token(&tok_unverified, "n").await, Err(OidcError::UnauthorizedOwner));

        // @id.invalid email rejected in verify_id_token even if bypassed directly into config.
        let mut client_inv = client_with_key(base_config(), "k1", &key).await;
        client_inv.config.allowed_subs.clear();
        client_inv.config.allowed_emails = vec!["abc@id.invalid".into()];
        let tok_inv = sign_jwt(
            &key,
            json!({"alg": "EdDSA", "kid": "k1"}),
            json!({"iss": "https://id.automagik.si/api/auth", "aud": "alex-local", "nonce": "n", "exp": now + 60, "sub": "other-sub", "email": "abc@id.invalid", "email_verified": true}),
        );
        assert_eq!(client_inv.verify_id_token(&tok_inv, "n").await, Err(OidcError::UnauthorizedOwner));

        // Verified allowed email succeeds and falls back display_name cleanly when name is @id.invalid.
        let tok_email_ok = sign_jwt(
            &key,
            json!({"alg": "EdDSA", "kid": "k1"}),
            json!({"iss": "https://id.automagik.si/api/auth", "aud": "alex-local", "nonce": "n", "exp": now + 60, "sub": "other-sub", "email": "Verified@Example.com", "email_verified": true, "name": "x@id.invalid"}),
        );
        let owner = client.verify_id_token(&tok_email_ok, "n").await.unwrap();
        assert_eq!(owner.sub, "other-sub");
        assert_eq!(owner.email.as_deref(), Some("verified@example.com"));
        assert_eq!(owner.display_name, "verified@example.com");
    }

    #[test]
    fn accept_header_negotiation() {
        assert!(!accept_prefers_json(None));
        assert!(accept_prefers_json(Some("application/json")));
        assert!(accept_prefers_json(Some("application/json, text/plain, */*")));
        assert!(!accept_prefers_json(Some("text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")));
        assert!(!accept_prefers_json(Some("*/*")));
        assert!(accept_prefers_json(Some("application/json;q=0.9, text/html;q=0.5")));
        assert!(!accept_prefers_json(Some("text/html;q=0.9, application/json;q=0.5")));
        assert!(!accept_prefers_json(Some("application/json;q=0")));
    }

    #[test]
    fn compute_redirect_uri_validates_host_and_origin() {
        let (orig, uri) =
            compute_redirect_uri(None, Some("127.0.0.1:7700"), false, Some(7700)).unwrap();
        assert_eq!(orig, "http://127.0.0.1:7700");
        assert_eq!(uri, format!("http://127.0.0.1:7700{OIDC_CALLBACK_PATH}"));

        // is_secure=true on loopback without public_origin still yields http:// (ignores spoofed X-Forwarded-Proto).
        let (orig, _) =
            compute_redirect_uri(None, Some("localhost:7700"), true, Some(7700)).unwrap();
        assert_eq!(orig, "http://localhost:7700");

        // Mismatched port rejected.
        assert!(compute_redirect_uri(None, Some("127.0.0.1:9999"), false, Some(7700)).is_err());

        // Non-loopback host rejected when public_origin is None (even when is_secure=true).
        assert!(compute_redirect_uri(None, Some("alex.example.test"), true, Some(7700)).is_err());
        assert!(compute_redirect_uri(None, Some("evil.test"), false, None).is_err());

        // Valid public_origin overrides Host.
        let (orig, uri) = compute_redirect_uri(
            Some("https://alex.example.test/"),
            Some("evil.test"),
            true,
            Some(7700),
        )
        .unwrap();
        assert_eq!(orig, "https://alex.example.test");
        assert_eq!(uri, format!("https://alex.example.test{OIDC_CALLBACK_PATH}"));

        // Invalid public_origin rejected even when called directly.
        assert!(compute_redirect_uri(Some("https://alex.example.test/path"), None, true, None).is_err());
        assert!(compute_redirect_uri(Some("http://alex.example.test"), None, true, None).is_err());
        assert!(compute_redirect_uri(None, Some("127.0.0.1:7700/foo"), false, Some(7700)).is_err());
        assert!(compute_redirect_uri(None, Some("user@127.0.0.1:7700"), false, Some(7700)).is_err());
        assert!(compute_redirect_uri(None, None, true, Some(7700)).is_err());
    }

    #[test]
    fn owner_claim_config_from_env_and_validation() {
        // Nothing set -> disabled, owner token login enabled.
        let (cfg, tok_enabled) = OidcConfig::from_env_with(|_| None);
        assert!(cfg.is_none());
        assert!(tok_enabled);

        // ALEX_OIDC_ENABLED=1 alone enables OIDC in claim mode with default issuer/client_id.
        let (cfg, tok_enabled) = OidcConfig::from_env_with(|k| match k {
            "ALEX_OIDC_ENABLED" => Some("1".into()),
            _ => None,
        });
        let cfg = cfg.expect("expected OIDC enabled");
        assert!(tok_enabled);
        assert!(cfg.owner_claim_enabled);
        assert!(!cfg.has_static_allowlist());
        assert!(cfg.is_claim_mode());
        assert!(cfg.validate().is_ok());

        // ALEX_OIDC_ENABLED=0 alone keeps OIDC disabled.
        let (cfg, _) = OidcConfig::from_env_with(|k| match k {
            "ALEX_OIDC_ENABLED" => Some("0".into()),
            _ => None,
        });
        assert!(cfg.is_none());

        // ALEX_OIDC_ALLOWED_SUBS alone enables OIDC in static allowlist mode.
        let (cfg, _) = OidcConfig::from_env_with(|k| match k {
            "ALEX_OIDC_ALLOWED_SUBS" => Some("sub-1".into()),
            _ => None,
        });
        let cfg = cfg.expect("expected OIDC enabled");
        assert!(!cfg.owner_claim_enabled);
        assert!(cfg.has_static_allowlist());
        assert!(!cfg.is_claim_mode());
        assert!(cfg.validate().is_ok());

        // Both ALEX_OIDC_ENABLED=true and allowlist -> static allowlist wins (is_claim_mode = false).
        let (cfg, _) = OidcConfig::from_env_with(|k| match k {
            "ALEX_OIDC_ENABLED" => Some("true".into()),
            "ALEX_OIDC_ALLOWED_EMAILS" => Some("alice@example.com".into()),
            _ => None,
        });
        let cfg = cfg.expect("expected OIDC enabled");
        assert!(cfg.owner_claim_enabled);
        assert!(cfg.has_static_allowlist());
        assert!(!cfg.is_claim_mode());
        assert!(cfg.validate().is_ok());

        // Only ALEX_OIDC_ISSUER without allowlist or ALEX_OIDC_ENABLED=1 fails closed in validate().
        let (cfg, _) = OidcConfig::from_env_with(|k| match k {
            "ALEX_OIDC_ISSUER" => Some("https://id.automagik.si/api/auth".into()),
            _ => None,
        });
        let cfg = cfg.expect("expected Some(cfg) requiring validate()");
        assert!(!cfg.owner_claim_enabled);
        assert!(!cfg.is_claim_mode());
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("--oidc-allowed-sub"), "err={err}");
        assert!(err.contains("--oidc-allowed-email"), "err={err}");
        assert!(err.contains("--oidc-enable"), "err={err}");
        assert!(err.contains("ALEX_OIDC_ENABLED=1"), "err={err}");

        // Claim mode without alex_dir fails in OidcClient::new / new_with_alex_dir.
        let mut claim_cfg = OidcConfig::default();
        claim_cfg.owner_claim_enabled = true;
        assert!(OidcClient::new(claim_cfg.clone()).is_err());
        assert!(OidcClient::new_with_alex_dir(claim_cfg, None).is_err());

        // .localhost subdomain accepted for http:// public_origin and issuer.
        let mut sub_cfg = base_config();
        sub_cfg.public_origin = Some("http://alex-hands.localhost:18088".into());
        assert!(sub_cfg.validate().is_ok());
    }

    #[tokio::test]
    async fn owner_claim_probe_does_not_create_dirs_and_fails_closed_on_symlinks() {
        let dir = std::env::temp_dir().join(format!("alex-claim-probe-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let mut cfg = OidcConfig::default();
        cfg.owner_claim_enabled = true;
        let client = OidcClient::new_with_alex_dir(cfg, Some(dir.clone())).unwrap();

        // Missing runtime/auth -> claim_pending = true, and runtime/ MUST NOT be created.
        assert!(client.is_claim_pending().await);
        assert!(!dir.join("runtime").exists());

        #[cfg(unix)]
        {
            // Symlinked runtime -> claim_pending = false (fail closed).
            let outside =
                std::env::temp_dir().join(format!("alex-claim-out-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&outside).unwrap();
            std::os::unix::fs::symlink(&outside, dir.join("runtime")).unwrap();
            assert!(!client.is_claim_pending().await);
            std::fs::remove_file(dir.join("runtime")).unwrap();

            // Regular file at runtime -> ENOTDIR -> claim_pending = false.
            std::fs::write(dir.join("runtime"), b"not-a-dir").unwrap();
            assert!(!client.is_claim_pending().await);
            std::fs::remove_file(dir.join("runtime")).unwrap();

            // Directory at oidc_owner.json -> claim_pending = false.
            std::fs::create_dir_all(dir.join("runtime/auth/oidc_owner.json")).unwrap();
            assert!(!client.is_claim_pending().await);
            let _ = std::fs::remove_dir_all(&outside);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn pending_logins_persist_across_client_restart_with_0600_cap_ttl_and_redaction() {
        let dir = std::env::temp_dir().join(format!("alex-pending-disk-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let pending_path = dir
            .join("runtime")
            .join("auth")
            .join(OIDC_PENDING_FILE_NAME);

        let client1 = OidcClient::new_with_alex_dir(base_config(), Some(dir.clone())).unwrap();
        // Construction alone does not create runtime/.
        assert!(!dir.join("runtime").exists());

        let started = client1
            .begin_login(format!("http://127.0.0.1:7700{OIDC_CALLBACK_PATH}"))
            .await
            .unwrap();
        assert!(pending_path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::symlink_metadata(&pending_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "expected 0600 on oidc_pending.json, got {mode:04o}");
            let auth_mode = std::fs::symlink_metadata(pending_path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(auth_mode, 0o700, "expected 0700 on runtime/auth, got {auth_mode:04o}");
        }
        let st1 = client1.pending.last_state().await.unwrap();
        drop(client1);

        // Brand-new OidcClient instance pointing at the same alex_dir consumes st1 once.
        let client2 = OidcClient::new_with_alex_dir(base_config(), Some(dir.clone())).unwrap();
        let consumed = client2
            .consume_state(&st1)
            .await
            .expect("pending login must survive client restart");
        assert_eq!(consumed.state, st1);
        assert_eq!(consumed.flow_binding, started.flow_binding);
        // Debug redacts all secret fields.
        let dbg = format!("{consumed:?}");
        assert!(!dbg.contains(&consumed.state), "state leaked in Debug: {dbg}");
        assert!(!dbg.contains(&consumed.nonce), "nonce leaked in Debug: {dbg}");
        assert!(
            !dbg.contains(&consumed.code_verifier),
            "code_verifier leaked in Debug: {dbg}"
        );
        assert!(
            !dbg.contains(&consumed.flow_binding),
            "flow_binding leaked in Debug: {dbg}"
        );

        // Single-use across restarts: replay fails on both client2 and fresh client3.
        assert!(client2.consume_state(&st1).await.is_none());
        let client3 = OidcClient::new_with_alex_dir(base_config(), Some(dir.clone())).unwrap();
        assert!(client3.consume_state(&st1).await.is_none());
        assert_eq!(client3.pending.len().await, 0);

        // Disk store enforces MAX_PENDING_LOGINS FIFO cap and TTL pruning.
        let mut states = Vec::new();
        for _ in 0..=MAX_PENDING_LOGINS {
            client3
                .begin_login(format!("http://127.0.0.1:7700{OIDC_CALLBACK_PATH}"))
                .await
                .unwrap();
            states.push(client3.pending.last_state().await.unwrap());
        }
        assert_eq!(client3.pending.len().await, MAX_PENDING_LOGINS);
        assert!(client3.consume_state(&states[0]).await.is_none());

        let future_ms = utc_ms() + LOGIN_TTL_MS + 1_000;
        assert!(
            client3
                .consume_state_at(&states[1], future_ms)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(client3.pending.len().await, 0);

        // Corrupt JSON fails closed without modifying the file.
        let corrupt = b"{not-valid-pending-json";
        std::fs::write(&pending_path, corrupt).unwrap();
        assert_eq!(
            client3
                .begin_login(format!("http://127.0.0.1:7700{OIDC_CALLBACK_PATH}"))
                .await,
            Err(OidcError::Internal)
        );
        assert_eq!(
            client3
                .complete_callback("state=abc&code=123", Some("flow"), None)
                .await,
            Err(OidcError::Internal)
        );
        assert_eq!(std::fs::read(&pending_path).unwrap(), corrupt);

        // Symlinked oidc_pending.json fails closed without following or overwriting target.
        #[cfg(unix)]
        {
            let outside = dir.join("outside_pending.json");
            let valid_outside = serde_json::to_vec(&json!({
                "schema": OIDC_PENDING_SCHEMA_V1,
                "entries": []
            }))
            .unwrap();
            std::fs::write(&outside, &valid_outside).unwrap();
            std::fs::remove_file(&pending_path).unwrap();
            std::os::unix::fs::symlink(&outside, &pending_path).unwrap();

            assert_eq!(
                client3
                    .begin_login(format!("http://127.0.0.1:7700{OIDC_CALLBACK_PATH}"))
                    .await,
                Err(OidcError::Internal)
            );
            assert_eq!(
                client3
                    .complete_callback("state=abc&code=123", Some("flow"), None)
                    .await,
                Err(OidcError::Internal)
            );
            assert!(
                std::fs::symlink_metadata(&pending_path)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            assert_eq!(std::fs::read(&outside).unwrap(), valid_outside);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
