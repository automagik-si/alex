//! RFC 0007 §3.1 single-origin SPA serving (`apps/web/dist`) + owner-bound secure `HttpOnly`
//! session authentication with same-origin CSRF/CSWSH protection.
//!
//! Zero external dependencies beyond `alex-serve`'s existing workspace deps (`sha2`, `uuid`, `tokio`, `libc`).

use std::collections::HashMap;
use std::io::{Read as _, Write as _};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Component, Path};

use alex_protocol::utc_ms;
use anyhow::{Context, Result, bail};
use aws_lc_rs::hmac;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, broadcast};

#[cfg(not(unix))]
use crate::identity_repo::{ensure_confined_dir, ensure_dir_nofollow};
#[cfg(unix)]
use crate::identity_repo::{ensure_confined_dir_fd, ensure_dir_nofollow, open_regular_file_at_fd};

pub const SESSION_COOKIE_NAME: &str = "alex_session";
pub const WEB_SESSION_KEY_FILE_NAME: &str = "web_session.key";
pub const WEB_SESSION_KEY_BYTES: usize = 32;
pub const SESSION_TTL_SECS: u64 = 7 * 24 * 3600;
pub const SESSION_TTL_MS: u64 = SESSION_TTL_SECS * 1000;
pub const MAX_OWNER_SESSIONS: usize = 64;
pub const MAX_STATIC_ASSET_BYTES: u64 = 16 * 1024 * 1024;

const WEB_SESSION_KEY_LOCK_NAME: &str = ".web_session.key.lock";
const SESSION_TOKEN_VERSION: &str = "v1";
const MAX_SESSION_COOKIE_BYTES: usize = 4096;
const MAX_REVOKED_SESSIONS: usize = 1024;

#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub session_digest: String,
    pub csrf_token: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub role: crate::flight_recorder::CallerRole,
    pub display_name: String,
}

#[derive(Debug, Clone)]
struct StoredSession {
    csrf_token: String,
    created_at_ms: u64,
    last_seen_ms: u64,
    expires_at_ms: u64,
    role: crate::flight_recorder::CallerRole,
    display_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionPayload {
    sid: String,
    csrf: String,
    iat: u64,
    exp: u64,
    role: crate::flight_recorder::CallerRole,
    name: String,
}

#[derive(Default)]
struct SessionStoreInner {
    sessions: HashMap<String, StoredSession>,
    /// Revoked session digests mapped to their expiry timestamp (UTC ms) so revoked
    /// HMAC-signed cookies cannot re-hydrate before they expire.
    revoked: HashMap<String, u64>,
}

/// Bounded owner session store backed by an HMAC-SHA256 signing key (persisted at
/// `<alex_dir>/runtime/auth/web_session.key` when constructed via `open_in_alex_dir`, or ephemeral
/// in-memory for unit tests without a persistent directory).
pub struct OwnerSessionStore {
    signing_key: hmac::Key,
    state: Mutex<SessionStoreInner>,
    revocations: broadcast::Sender<String>,
}

impl Default for OwnerSessionStore {
    fn default() -> Self {
        Self::new()
    }
}

impl OwnerSessionStore {
    /// Create an ephemeral in-memory session store with a fresh CSPRNG HMAC signing key.
    /// Intended for unit tests where no persistent `alex_dir` is configured.
    pub fn new() -> Self {
        let key_bytes = random_bytes::<WEB_SESSION_KEY_BYTES>()
            .expect("system CSPRNG unavailable while generating ephemeral web session key");
        Self::from_key_bytes(&key_bytes)
    }

    /// Open a persistent owner session store using `<alex_dir>/runtime/auth/web_session.key`.
    /// Creates the 32-byte key atomically (0600, write-temp-rename, `O_NOFOLLOW`) on first boot
    /// and reuses it across restarts so existing owner cookies remain valid.
    pub fn open_in_alex_dir(alex_dir: &Path) -> Result<Self> {
        let key_bytes = load_or_create_signing_key(alex_dir)?;
        Ok(Self::from_key_bytes(&key_bytes))
    }

    fn from_key_bytes(key_bytes: &[u8; WEB_SESSION_KEY_BYTES]) -> Self {
        let (revocations, _) = broadcast::channel(64);
        Self {
            signing_key: hmac::Key::new(hmac::HMAC_SHA256, key_bytes),
            state: Mutex::new(SessionStoreInner::default()),
            revocations,
        }
    }

    /// Subscribe to revoked session digests so active SSE streams close immediately on auth change.
    pub fn subscribe_revocations(&self) -> broadcast::Receiver<String> {
        self.revocations.subscribe()
    }

    /// Check whether a session digest is currently still valid and unexpired.
    pub async fn is_digest_active(&self, session_digest: &str) -> bool {
        let now = utc_ms();
        let g = self.state.lock().await;
        if g.revoked.get(session_digest).is_some_and(|&exp| exp > now) {
            return false;
        }
        g.sessions
            .get(session_digest)
            .is_some_and(|s| s.expires_at_ms > now)
    }

    /// Mint a fresh CSPRNG owner session and return `(raw_cookie_token, SessionInfo)`.
    pub async fn create(&self) -> (String, SessionInfo) {
        self.create_with_role(crate::flight_recorder::CallerRole::Owner, "Owner")
            .await
    }

    /// Mint a fresh CSPRNG session bound server-side to an explicit verified `CallerRole` and
    /// `display_name` (used by Automagik ID / RFC 0009 role-scoped logins and tests).
    pub async fn create_with_role(
        &self,
        role: crate::flight_recorder::CallerRole,
        display_name: impl Into<String>,
    ) -> (String, SessionInfo) {
        self.create_with_role_ttl(role, display_name, SESSION_TTL_MS)
            .await
    }

    #[cfg(test)]
    pub async fn create_with_role_and_ttl(
        &self,
        role: crate::flight_recorder::CallerRole,
        display_name: impl Into<String>,
        ttl_ms: u64,
    ) -> (String, SessionInfo) {
        self.create_with_role_ttl(role, display_name, ttl_ms).await
    }

    async fn create_with_role_ttl(
        &self,
        role: crate::flight_recorder::CallerRole,
        display_name: impl Into<String>,
        ttl_ms: u64,
    ) -> (String, SessionInfo) {
        let now = utc_ms();
        let display_name = sanitize_session_display_name(display_name.into());
        let sid = random_hex::<16>().expect("system CSPRNG unavailable while generating session id");
        let csrf_token =
            random_hex::<16>().expect("system CSPRNG unavailable while generating CSRF token");
        let expires_at_ms = now.saturating_add(ttl_ms);

        let payload = SessionPayload {
            sid,
            csrf: csrf_token.clone(),
            iat: now,
            exp: expires_at_ms,
            role: role.clone(),
            name: display_name.clone(),
        };
        let raw_token = self.sign_payload(&payload);
        let digest = sha256_hex(raw_token.as_bytes());

        let mut g = self.state.lock().await;
        g.sessions.retain(|_, s| s.expires_at_ms > now);
        g.revoked.retain(|_, exp| *exp > now);
        if g.sessions.len() >= MAX_OWNER_SESSIONS
            && let Some(oldest_key) = g
                .sessions
                .iter()
                .min_by_key(|(_, s)| s.last_seen_ms)
                .map(|(k, _)| k.clone())
            && let Some(evicted) = g.sessions.remove(&oldest_key)
        {
            record_revoked(&mut g.revoked, oldest_key.clone(), evicted.expires_at_ms);
            let _ = self.revocations.send(oldest_key);
        }
        g.sessions.insert(
            digest.clone(),
            StoredSession {
                csrf_token: csrf_token.clone(),
                created_at_ms: now,
                last_seen_ms: now,
                expires_at_ms,
                role: role.clone(),
                display_name: display_name.clone(),
            },
        );
        (
            raw_token,
            SessionInfo {
                session_digest: digest,
                csrf_token,
                created_at_ms: now,
                expires_at_ms,
                role,
                display_name,
            },
        )
    }

    /// Verify a raw cookie token and return its active `SessionInfo` if valid and unexpired.
    /// Signed cookies minted before a daemon restart are cryptographically verified against the
    /// persisted HMAC key and re-hydrated into the active session table automatically.
    pub async fn verify(&self, raw_token: &str) -> Option<SessionInfo> {
        let trimmed = raw_token.trim();
        let now = utc_ms();
        let payload = self.verify_signed_token(trimmed, now)?;
        let digest = sha256_hex(trimmed.as_bytes());

        let mut g = self.state.lock().await;
        g.revoked.retain(|_, exp| *exp > now);
        if g.revoked.contains_key(&digest) {
            return None;
        }
        if let Some(entry) = g.sessions.get_mut(&digest) {
            if entry.expires_at_ms <= now {
                g.sessions.remove(&digest);
                let _ = self.revocations.send(digest);
                return None;
            }
            entry.last_seen_ms = now;
            return Some(SessionInfo {
                session_digest: digest,
                csrf_token: entry.csrf_token.clone(),
                created_at_ms: entry.created_at_ms,
                expires_at_ms: entry.expires_at_ms,
                role: entry.role.clone(),
                display_name: entry.display_name.clone(),
            });
        }

        // Valid signed cookie not yet cached in memory (e.g., after daemon restart).
        g.sessions.retain(|_, s| s.expires_at_ms > now);
        if g.sessions.len() >= MAX_OWNER_SESSIONS
            && let Some(oldest_key) = g
                .sessions
                .iter()
                .min_by_key(|(_, s)| s.last_seen_ms)
                .map(|(k, _)| k.clone())
            && let Some(evicted) = g.sessions.remove(&oldest_key)
        {
            record_revoked(&mut g.revoked, oldest_key.clone(), evicted.expires_at_ms);
            let _ = self.revocations.send(oldest_key);
        }
        g.sessions.insert(
            digest.clone(),
            StoredSession {
                csrf_token: payload.csrf.clone(),
                created_at_ms: payload.iat,
                last_seen_ms: now,
                expires_at_ms: payload.exp,
                role: payload.role.clone(),
                display_name: payload.name.clone(),
            },
        );
        Some(SessionInfo {
            session_digest: digest,
            csrf_token: payload.csrf,
            created_at_ms: payload.iat,
            expires_at_ms: payload.exp,
            role: payload.role,
            display_name: payload.name,
        })
    }

    /// Revoke a session token (used on `POST /_alex/auth/logout`) and broadcast immediate revocation.
    pub async fn revoke(&self, raw_token: &str) -> bool {
        let trimmed = raw_token.trim();
        if trimmed.is_empty() {
            return false;
        }
        let now = utc_ms();
        let digest = sha256_hex(trimmed.as_bytes());
        let signed_payload = self.verify_signed_token(trimmed, now);

        let revoked_now = {
            let mut g = self.state.lock().await;
            g.revoked.retain(|_, exp| *exp > now);
            let removed = g.sessions.remove(&digest);
            let already_revoked = g.revoked.contains_key(&digest);
            let exp_ms = removed
                .as_ref()
                .map(|s| s.expires_at_ms)
                .or_else(|| signed_payload.as_ref().map(|p| p.exp));
            if let Some(exp) = exp_ms {
                record_revoked(&mut g.revoked, digest.clone(), exp);
                !already_revoked
            } else {
                false
            }
        };
        if revoked_now {
            let _ = self.revocations.send(digest);
        }
        revoked_now
    }

    fn sign_payload(&self, payload: &SessionPayload) -> String {
        let json_bytes = serde_json::to_vec(payload)
            .expect("serializing SessionPayload must not fail");
        let payload_b64 = B64.encode(&json_bytes);
        let signing_input = format!("{SESSION_TOKEN_VERSION}.{payload_b64}");
        let tag = hmac::sign(&self.signing_key, signing_input.as_bytes());
        let sig_b64 = B64.encode(tag.as_ref());
        format!("{signing_input}.{sig_b64}")
    }

    fn verify_signed_token(&self, trimmed: &str, now: u64) -> Option<SessionPayload> {
        if trimmed.is_empty()
            || trimmed.len() > MAX_SESSION_COOKIE_BYTES
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return None;
        }
        let (signing_input, sig_b64) = trimmed.rsplit_once('.')?;
        let (version, payload_b64) = signing_input.split_once('.')?;
        if version != SESSION_TOKEN_VERSION
            || payload_b64.is_empty()
            || sig_b64.is_empty()
            || payload_b64.contains('.')
        {
            return None;
        }
        let sig_bytes = B64.decode(sig_b64).ok()?;
        if sig_bytes.len() != 32 {
            return None;
        }
        hmac::verify(&self.signing_key, signing_input.as_bytes(), &sig_bytes).ok()?;
        let payload_bytes = B64.decode(payload_b64).ok()?;
        let payload: SessionPayload = serde_json::from_slice(&payload_bytes).ok()?;
        if payload.sid.is_empty()
            || payload.sid.len() > 128
            || payload.csrf.is_empty()
            || payload.csrf.len() > 128
            || payload.name.chars().count() > 256
            || payload.name.chars().any(char::is_control)
            || payload.iat > payload.exp
            || payload.exp <= now
        {
            return None;
        }
        Some(payload)
    }
}

fn record_revoked(revoked: &mut HashMap<String, u64>, digest: String, expires_at_ms: u64) {
    if revoked.len() >= MAX_REVOKED_SESSIONS
        && !revoked.contains_key(&digest)
        && let Some(earliest_key) = revoked
            .iter()
            .min_by_key(|(_, exp)| **exp)
            .map(|(k, _)| k.clone())
    {
        revoked.remove(&earliest_key);
    }
    revoked.insert(digest, expires_at_ms);
}

fn sanitize_session_display_name(raw: String) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(256)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "Owner".to_string()
    } else {
        trimmed.to_string()
    }
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    aws_lc_rs::rand::fill(&mut bytes).map_err(|_| anyhow::anyhow!("CSPRNG fill failed"))?;
    Ok(bytes)
}

fn random_hex<const N: usize>() -> Result<String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let bytes = random_bytes::<N>()?;
    let mut out = String::with_capacity(N * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

#[cfg(unix)]
struct KeyFlockGuard(std::fs::File);

#[cfg(unix)]
impl Drop for KeyFlockGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

#[cfg(unix)]
struct KeyTempAtGuard {
    dir_fd: RawFd,
    name: std::ffi::CString,
    active: bool,
}

#[cfg(unix)]
impl KeyTempAtGuard {
    fn disarm(&mut self) {
        self.active = false;
    }
}

#[cfg(unix)]
impl Drop for KeyTempAtGuard {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            unsafe {
                libc::unlinkat(self.dir_fd, self.name.as_ptr(), 0);
            }
        }
    }
}

#[cfg(unix)]
fn read_existing_signing_key_at_fd(auth_fd: RawFd) -> Result<Option<[u8; WEB_SESSION_KEY_BYTES]>> {
    let c_leaf = std::ffi::CString::new(WEB_SESSION_KEY_FILE_NAME.as_bytes())
        .context("invalid web session key filename")?;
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
        return Err(err).with_context(|| format!("opening {WEB_SESSION_KEY_FILE_NAME}"));
    }
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(owned.as_raw_fd(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("fstat {WEB_SESSION_KEY_FILE_NAME}"));
    }
    if (st.st_mode as u32 & libc::S_IFMT as u32) != libc::S_IFREG as u32 {
        bail!("refusing non-regular {WEB_SESSION_KEY_FILE_NAME}");
    }
    if st.st_size != WEB_SESSION_KEY_BYTES as libc::off_t {
        bail!(
            "invalid {WEB_SESSION_KEY_FILE_NAME} length (expected {WEB_SESSION_KEY_BYTES} bytes)"
        );
    }
    if unsafe { libc::fchmod(owned.as_raw_fd(), 0o600) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("enforcing 0600 on {WEB_SESSION_KEY_FILE_NAME}"));
    }
    let file = std::fs::File::from(owned);
    let mut buf = Vec::with_capacity(WEB_SESSION_KEY_BYTES);
    file.take((WEB_SESSION_KEY_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .with_context(|| format!("reading {WEB_SESSION_KEY_FILE_NAME}"))?;
    if buf.len() != WEB_SESSION_KEY_BYTES {
        bail!(
            "invalid {WEB_SESSION_KEY_FILE_NAME} length (expected {WEB_SESSION_KEY_BYTES} bytes)"
        );
    }
    let mut key = [0u8; WEB_SESSION_KEY_BYTES];
    key.copy_from_slice(&buf);
    if key.iter().all(|&b| b == 0) {
        bail!("refusing all-zero {WEB_SESSION_KEY_FILE_NAME}");
    }
    Ok(Some(key))
}

#[cfg(unix)]
fn load_or_create_signing_key(alex_dir: &Path) -> Result<[u8; WEB_SESSION_KEY_BYTES]> {
    ensure_dir_nofollow(alex_dir, None)?;
    let auth_fd = ensure_confined_dir_fd(alex_dir, &["runtime", "auth"], Some(0o700))?;
    if let Some(existing) = read_existing_signing_key_at_fd(auth_fd.as_raw_fd())? {
        return Ok(existing);
    }

    let auth_label = alex_dir.join("runtime").join("auth");
    let lock_file = open_regular_file_at_fd(
        auth_fd.as_raw_fd(),
        &auth_label,
        WEB_SESSION_KEY_LOCK_NAME,
        true,
        false,
        true,
        Some(0o600),
    )?;
    loop {
        if unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX) } == 0 {
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(err).context("acquiring web session key lock");
    }
    let _flock_guard = KeyFlockGuard(lock_file);

    if let Some(existing) = read_existing_signing_key_at_fd(auth_fd.as_raw_fd())? {
        return Ok(existing);
    }

    let key = random_bytes::<WEB_SESSION_KEY_BYTES>()?;
    let tmp_name = format!(".web_session.key.tmp.{}", random_hex::<16>()?);
    let c_tmp =
        std::ffi::CString::new(tmp_name.as_bytes()).context("invalid temp key filename")?;
    let raw_tmp = unsafe {
        libc::openat(
            auth_fd.as_raw_fd(),
            c_tmp.as_ptr(),
            libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if raw_tmp < 0 {
        return Err(std::io::Error::last_os_error()).context("creating temp web session key");
    }
    let mut tmp_file = unsafe { std::fs::File::from_raw_fd(raw_tmp) };
    let mut tmp_guard = KeyTempAtGuard {
        dir_fd: auth_fd.as_raw_fd(),
        name: c_tmp,
        active: true,
    };

    if unsafe { libc::fchmod(tmp_file.as_raw_fd(), 0o600) } != 0 {
        return Err(std::io::Error::last_os_error()).context("fchmod temp web session key");
    }
    tmp_file
        .write_all(&key)
        .context("writing temp web session key")?;
    tmp_file
        .sync_all()
        .context("syncing temp web session key")?;
    drop(tmp_file);

    let c_target = std::ffi::CString::new(WEB_SESSION_KEY_FILE_NAME.as_bytes())
        .context("invalid web session key filename")?;
    let rc = unsafe {
        libc::renameat(
            auth_fd.as_raw_fd(),
            tmp_guard.name.as_ptr(),
            auth_fd.as_raw_fd(),
            c_target.as_ptr(),
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("renaming {WEB_SESSION_KEY_FILE_NAME}"));
    }
    tmp_guard.disarm();
    let _ = unsafe { libc::fsync(auth_fd.as_raw_fd()) };
    Ok(key)
}

#[cfg(not(unix))]
fn load_or_create_signing_key(alex_dir: &Path) -> Result<[u8; WEB_SESSION_KEY_BYTES]> {
    ensure_dir_nofollow(alex_dir, None)?;
    ensure_confined_dir(alex_dir, &["runtime", "auth"], Some(0o700))?;
    let auth_dir = alex_dir.join("runtime").join("auth");
    let target = auth_dir.join(WEB_SESSION_KEY_FILE_NAME);
    match std::fs::symlink_metadata(&target) {
        Ok(meta) => {
            if meta.file_type().is_symlink()
                || !meta.is_file()
                || meta.len() != WEB_SESSION_KEY_BYTES as u64
            {
                bail!("invalid {WEB_SESSION_KEY_FILE_NAME}");
            }
            let buf = std::fs::read(&target)
                .with_context(|| format!("reading {WEB_SESSION_KEY_FILE_NAME}"))?;
            if buf.len() != WEB_SESSION_KEY_BYTES {
                bail!("invalid {WEB_SESSION_KEY_FILE_NAME} length");
            }
            let mut key = [0u8; WEB_SESSION_KEY_BYTES];
            key.copy_from_slice(&buf);
            if key.iter().all(|&b| b == 0) {
                bail!("refusing all-zero {WEB_SESSION_KEY_FILE_NAME}");
            }
            return Ok(key);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("stating {WEB_SESSION_KEY_FILE_NAME}")),
    }
    let key = random_bytes::<WEB_SESSION_KEY_BYTES>()?;
    let tmp_path = auth_dir.join(format!(".web_session.key.tmp.{}", random_hex::<16>()?));
    let mut tmp = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .context("creating temp web session key")?;
    if let Err(err) = tmp.write_all(&key).and_then(|()| tmp.sync_all()) {
        drop(tmp);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err).context("writing temp web session key");
    }
    drop(tmp);
    if let Err(err) = std::fs::rename(&tmp_path, &target) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err).with_context(|| format!("renaming {WEB_SESSION_KEY_FILE_NAME}"));
    }
    Ok(key)
}

/// Extract a named cookie from an HTTP `Cookie` header value.
pub fn extract_cookie<'a>(cookie_header: &'a str, name: &str) -> Option<&'a str> {
    for part in cookie_header.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim() == name
        {
            let val = v.trim();
            if !val.is_empty() {
                return Some(val);
            }
        }
    }
    None
}

/// Returns `true` if a URL query string attempts to pass credentials in query parameters
/// (explicitly forbidden by RFC 0007 §3.1). Percent-decodes parameter names so `%74oken=...`
/// cannot bypass the check; malformed percent-encoding fails closed (`true`).
pub fn has_query_token_param(raw_path: &str) -> bool {
    let Some((_, query)) = raw_path.split_once('?') else {
        return false;
    };
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let raw_k = pair.split_once('=').map(|(k, _)| k).unwrap_or(pair).trim();
        let Ok(decoded) = percent_decode_key(raw_k) else {
            return true;
        };
        let norm: String = decoded
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        if matches!(
            norm.as_str(),
            "token" | "accesstoken" | "apikey" | "auth" | "bearer" | "session" | "sessionid" | "jwt" | "secret"
        ) {
            return true;
        }
    }
    false
}

fn percent_decode_key(raw: &str) -> Result<String, ()> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(());
            }
            let hi = (bytes[i + 1] as char).to_digit(16).ok_or(())?;
            let lo = (bytes[i + 2] as char).to_digit(16).ok_or(())?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

/// Determine whether the request arrived over HTTPS.
///
/// Non-loopback hosts (and requests missing `Host`) ALWAYS fail closed to `true` so an untrusted
/// `X-Forwarded-Proto: http` header can never strip `Secure` or downgrade HTTPS Origin checks.
/// Only loopback hosts inspect the rightmost `X-Forwarded-Proto` hop for local reverse proxies.
pub fn is_secure_request(host: Option<&str>, x_forwarded_proto: Option<&str>) -> bool {
    let Some(h) = host.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    if !is_loopback_host(h) {
        return true;
    }
    x_forwarded_proto
        .and_then(|p| p.split(',').next_back())
        .map(str::trim)
        .is_some_and(|proto| proto.eq_ignore_ascii_case("https"))
}

pub fn is_loopback_host(host: &str) -> bool {
    if let Some(rest) = host.strip_prefix('[') {
        return rest
            .strip_prefix("::1]")
            .is_some_and(|after| after.is_empty() || after.starts_with(':'));
    }
    if host == "::1" {
        return true;
    }
    let bare = host.split(':').next().unwrap_or(host);
    bare.eq_ignore_ascii_case("localhost")
        || bare == "127.0.0.1"
        || is_localhost_subdomain(bare)
}

fn is_localhost_subdomain(bare: &str) -> bool {
    const SUFFIX: &str = ".localhost";
    if bare.len() > 253 || bare.len() <= SUFFIX.len() || !bare.is_ascii() {
        return false;
    }
    let (prefix, suffix) = bare.split_at(bare.len() - SUFFIX.len());
    if !suffix.eq_ignore_ascii_case(SUFFIX) {
        return false;
    }
    prefix.split('.').all(is_valid_dns_label)
}

fn is_valid_dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && bytes[0] != b'-'
        && bytes[bytes.len() - 1] != b'-'
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

/// Format an owner-bound `Set-Cookie` header for `alex_session`.
pub fn build_set_cookie_header(token: &str, secure: bool) -> String {
    if secure {
        format!(
            "{SESSION_COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age={SESSION_TTL_SECS}"
        )
    } else {
        format!(
            "{SESSION_COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL_SECS}"
        )
    }
}

/// Format an expiring `Set-Cookie` header to clear `alex_session` on logout.
pub fn build_clear_cookie_header(secure: bool) -> String {
    if secure {
        format!("{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=0")
    } else {
        format!("{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0")
    }
}

/// Validate safe-method (`GET`/`HEAD`) cookie-authenticated reads against cross-site probing.
pub fn check_safe_read_same_site(
    host: Option<&str>,
    origin: Option<&str>,
    sec_fetch_site: Option<&str>,
    is_secure: bool,
) -> bool {
    if let Some(sfs) = sec_fetch_site.map(str::trim)
        && !sfs.is_empty()
        && !sfs.eq_ignore_ascii_case("same-origin")
        && !sfs.eq_ignore_ascii_case("none")
    {
        return false;
    }
    if let Some(orig) = origin.map(str::trim).filter(|s| !s.is_empty()) {
        return origin_matches_host(orig, host, is_secure);
    }
    true
}

/// Validate same-origin for cookie-authenticated mutating HTTP requests or WebSocket upgrades.
pub fn check_same_origin(
    host: Option<&str>,
    origin: Option<&str>,
    sec_fetch_site: Option<&str>,
    csrf_header: Option<&str>,
    expected_csrf: Option<&str>,
    require_origin_for_ws: bool,
    is_secure: bool,
) -> bool {
    if let Some(sfs) = sec_fetch_site.map(str::trim)
        && !sfs.is_empty()
        && !sfs.eq_ignore_ascii_case("same-origin")
        && !sfs.eq_ignore_ascii_case("none")
    {
        return false;
    }

    if let Some(orig) = origin.map(str::trim).filter(|s| !s.is_empty()) {
        if !origin_matches_host(orig, host, is_secure) {
            return false;
        }
        // If caller also sent an explicit X-Alex-Csrf header, verify it instead of ignoring mismatches.
        if let (Some(got), Some(expected)) = (csrf_header, expected_csrf) {
            return constant_time_eq_bytes(got.as_bytes(), expected.as_bytes());
        }
        return true;
    }

    if require_origin_for_ws {
        return false;
    }

    // For non-browser HTTP clients without an Origin header, require matching X-Alex-Csrf.
    if let (Some(got), Some(expected)) = (csrf_header, expected_csrf) {
        return constant_time_eq_bytes(got.as_bytes(), expected.as_bytes());
    }
    false
}

fn origin_matches_host(origin: &str, host: Option<&str>, is_secure: bool) -> bool {
    let Some(req_host) = host.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let (scheme, authority) = if let Some(rest) = origin.strip_prefix("https://") {
        ("https", rest)
    } else if let Some(rest) = origin.strip_prefix("http://") {
        ("http", rest)
    } else {
        return false;
    };
    let expected_scheme = if is_secure { "https" } else { "http" };
    if scheme != expected_scheme {
        return false;
    }
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('@')
        || authority.contains('?')
        || authority.contains('#')
        || authority.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return false;
    }
    let Some((orig_host, orig_port)) = parse_authority_host_port(authority, scheme) else {
        return false;
    };
    let Some((req_host_part, req_port)) = parse_authority_host_port(req_host, expected_scheme) else {
        return false;
    };
    orig_port == req_port && orig_host.eq_ignore_ascii_case(req_host_part)
}

pub fn parse_authority_host_port<'a>(authority: &'a str, scheme: &str) -> Option<(&'a str, u16)> {
    let default_port = if scheme == "https" { 443 } else { 80 };
    if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = &authority[..close + 2];
        let after = &rest[close + 1..];
        if after.is_empty() {
            Some((host, default_port))
        } else if let Some(port_str) = after.strip_prefix(':') {
            let port = parse_decimal_port(port_str)?;
            Some((host, port))
        } else {
            None
        }
    } else if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return None;
        }
        let port = parse_decimal_port(port_str)?;
        Some((host, port))
    } else {
        (!authority.is_empty()).then_some((authority, default_port))
    }
}

fn parse_decimal_port(raw: &str) -> Option<u16> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = raw.parse::<u16>().ok()?;
    (port != 0).then_some(port)
}

pub fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(a, b).is_ok()
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Returns `true` if `path` belongs to the API / health / WS namespace (never served as SPA HTML).
pub fn is_api_path(path: &str) -> bool {
    path == "/v1"
        || path.starts_with("/v1/")
        || path == "/_alex"
        || path.starts_with("/_alex/")
        || path == "/health"
        || path == "/submit"
        || path == "/cancel"
        || path == "/answer-with"
}

#[derive(Debug, Clone)]
pub struct OpenedAsset {
    pub bytes: Vec<u8>,
    pub content_type: &'static str,
    pub cache_control: &'static str,
}

#[derive(Debug)]
pub enum SpaAssetOutcome {
    Serve(OpenedAsset),
    NotFound,
    Forbidden,
}

/// Open and read a safe static asset or SPA `index.html` fallback directly via FD-anchored
/// `openat(O_DIRECTORY | O_NOFOLLOW)` + `O_NOFOLLOW | O_NONBLOCK` + `S_IFREG` checks
/// (zero symlink traversal, zero symlink TOCTOU, zero FIFO blocking).
pub fn open_spa_asset(web_dir: &Path, url_path: &str) -> SpaAssetOutcome {
    if is_api_path(url_path) {
        return SpaAssetOutcome::NotFound;
    }
    let lower = url_path.to_ascii_lowercase();
    if url_path.contains('\0')
        || url_path.contains('\\')
        || url_path.contains("..")
        || lower.contains("%00")
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
    {
        return SpaAssetOutcome::Forbidden;
    }

    let rel_str = url_path.trim_start_matches('/');
    let mut segments: Vec<&str> = Vec::new();
    for seg in rel_str.split('/').filter(|s| !s.is_empty()) {
        if seg.starts_with('.') || seg.contains('%') {
            return SpaAssetOutcome::Forbidden;
        }
        let p = Path::new(seg);
        if p.components().count() != 1 || !matches!(p.components().next(), Some(Component::Normal(_))) {
            return SpaAssetOutcome::Forbidden;
        }
        segments.push(seg);
    }

    if segments.is_empty() {
        return read_index_html_confined(web_dir);
    }

    match read_confined_regular_file(web_dir, &segments) {
        ConfinedRead::Ok(bytes) => {
            let leaf = segments.last().copied().unwrap_or("");
            let content_type = mime_for_filename(leaf);
            let is_hashed_asset = segments.first().copied() == Some("assets");
            let cache_control = if is_hashed_asset {
                "public, max-age=31536000, immutable"
            } else if content_type.starts_with("text/html") {
                "no-cache"
            } else {
                "public, max-age=300"
            };
            SpaAssetOutcome::Serve(OpenedAsset {
                bytes,
                content_type,
                cache_control,
            })
        }
        ConfinedRead::Forbidden => SpaAssetOutcome::Forbidden,
        ConfinedRead::NotFound => {
            // Missing file WITH an explicit extension (e.g. /assets/missing.js) -> 404, never HTML.
            let has_ext = segments.last().is_some_and(|s| s.contains('.'));
            if has_ext {
                SpaAssetOutcome::NotFound
            } else {
                read_index_html_confined(web_dir)
            }
        }
    }
}

fn read_index_html_confined(web_dir: &Path) -> SpaAssetOutcome {
    match read_confined_regular_file(web_dir, &["index.html"]) {
        ConfinedRead::Ok(bytes) => SpaAssetOutcome::Serve(OpenedAsset {
            bytes,
            content_type: "text/html; charset=utf-8",
            cache_control: "no-cache",
        }),
        ConfinedRead::Forbidden => SpaAssetOutcome::Forbidden,
        ConfinedRead::NotFound => SpaAssetOutcome::NotFound,
    }
}

/// Open a prebuilt ESM vendor asset strictly confined inside `<web_dir>/vendor/`
/// (served on `GET /_alex/vendor/*` with `O_NOFOLLOW` + `S_IFREG`, no SPA fallback).
pub fn open_vendor_asset(web_dir: &Path, vendor_subpath: &str) -> SpaAssetOutcome {
    let lower = vendor_subpath.to_ascii_lowercase();
    if vendor_subpath.is_empty()
        || vendor_subpath.contains('\0')
        || vendor_subpath.contains('\\')
        || vendor_subpath.contains("..")
        || lower.contains("%00")
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
    {
        return SpaAssetOutcome::Forbidden;
    }

    let rel_str = vendor_subpath.trim_start_matches('/');
    let mut segments: Vec<&str> = vec!["vendor"];
    for seg in rel_str.split('/').filter(|s| !s.is_empty()) {
        if seg.starts_with('.') || seg.contains('%') {
            return SpaAssetOutcome::Forbidden;
        }
        let p = Path::new(seg);
        if p.components().count() != 1
            || !matches!(p.components().next(), Some(Component::Normal(_)))
        {
            return SpaAssetOutcome::Forbidden;
        }
        segments.push(seg);
    }

    if segments.len() <= 1 {
        return SpaAssetOutcome::NotFound;
    }

    match read_confined_regular_file(web_dir, &segments) {
        ConfinedRead::Ok(bytes) => {
            let leaf = segments.last().copied().unwrap_or("");
            let content_type = mime_for_filename(leaf);
            SpaAssetOutcome::Serve(OpenedAsset {
                bytes,
                content_type,
                cache_control: "public, max-age=31536000, immutable",
            })
        }
        ConfinedRead::Forbidden => SpaAssetOutcome::Forbidden,
        ConfinedRead::NotFound => SpaAssetOutcome::NotFound,
    }
}

enum ConfinedRead {
    Ok(Vec<u8>),
    NotFound,
    Forbidden,
}

fn read_confined_regular_file(web_dir: &Path, segments: &[&str]) -> ConfinedRead {
    let Some((&leaf, dir_segments)) = segments.split_last() else {
        return ConfinedRead::NotFound;
    };
    #[cfg(unix)]
    {
        let Ok(c_root) = std::ffi::CString::new(web_dir.as_os_str().as_bytes()) else {
            return ConfinedRead::Forbidden;
        };
        let raw_root = unsafe {
            libc::open(
                c_root.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw_root < 0 {
            let err = std::io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(libc::ENOENT) => ConfinedRead::NotFound,
                _ => ConfinedRead::Forbidden,
            };
        }
        let mut dir_fd = unsafe { OwnedFd::from_raw_fd(raw_root) };
        for seg in dir_segments {
            let Ok(c_seg) = std::ffi::CString::new(seg.as_bytes()) else {
                return ConfinedRead::Forbidden;
            };
            let next = unsafe {
                libc::openat(
                    dir_fd.as_raw_fd(),
                    c_seg.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if next < 0 {
                let err = std::io::Error::last_os_error();
                return match err.raw_os_error() {
                    Some(libc::ENOENT) | Some(libc::ENOTDIR) => ConfinedRead::NotFound,
                    _ => ConfinedRead::Forbidden,
                };
            }
            dir_fd = unsafe { OwnedFd::from_raw_fd(next) };
        }

        let Ok(c_leaf) = std::ffi::CString::new(leaf.as_bytes()) else {
            return ConfinedRead::Forbidden;
        };
        let raw_file = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c_leaf.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if raw_file < 0 {
            let err = std::io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(libc::ENOENT) => ConfinedRead::NotFound,
                Some(libc::ELOOP) | Some(libc::EACCES) | Some(libc::EPERM) => ConfinedRead::Forbidden,
                Some(libc::EISDIR) => ConfinedRead::NotFound,
                _ => ConfinedRead::Forbidden,
            };
        }
        let owned = unsafe { OwnedFd::from_raw_fd(raw_file) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(owned.as_raw_fd(), &mut st) } != 0 {
            return ConfinedRead::Forbidden;
        }
        let kind = st.st_mode as u32 & libc::S_IFMT as u32;
        if kind == libc::S_IFDIR as u32 {
            return ConfinedRead::NotFound;
        }
        if kind != libc::S_IFREG as u32 {
            return ConfinedRead::Forbidden;
        }
        if st.st_size < 0 || (st.st_size as u64) > MAX_STATIC_ASSET_BYTES {
            return ConfinedRead::Forbidden;
        }
        let mut file = std::fs::File::from(owned);
        let mut buf = Vec::with_capacity((st.st_size as usize).min(64 * 1024));
        let mut limited = std::io::Read::by_ref(&mut file).take(MAX_STATIC_ASSET_BYTES + 1);
        if limited.read_to_end(&mut buf).is_err() {
            return ConfinedRead::Forbidden;
        }
        if (buf.len() as u64) > MAX_STATIC_ASSET_BYTES {
            return ConfinedRead::Forbidden;
        }
        ConfinedRead::Ok(buf)
    }
    #[cfg(not(unix))]
    {
        let Ok(canon_root) = web_dir.canonicalize() else {
            return ConfinedRead::NotFound;
        };
        let mut p = canon_root.clone();
        for s in dir_segments {
            p.push(s);
        }
        p.push(leaf);
        let Ok(canon_file) = p.canonicalize() else {
            return ConfinedRead::NotFound;
        };
        if !canon_file.starts_with(&canon_root) {
            return ConfinedRead::Forbidden;
        }
        if canon_file.is_dir() {
            return ConfinedRead::NotFound;
        }
        if !canon_file.is_file() {
            return ConfinedRead::Forbidden;
        }
        let Ok(meta) = std::fs::metadata(&canon_file) else {
            return ConfinedRead::NotFound;
        };
        if meta.len() > MAX_STATIC_ASSET_BYTES {
            return ConfinedRead::Forbidden;
        }
        match std::fs::read(&canon_file) {
            Ok(b) => ConfinedRead::Ok(b),
            Err(_) => ConfinedRead::Forbidden,
        }
    }
}

fn mime_for_filename(name: &str) -> &'static str {
    match Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("html") | Some("htm") => "text/html; charset=utf-8",
        Some("js") | Some("mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") | Some("webmanifest") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("webp") => "image/webp",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("wasm") => "application/wasm",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn session_store_mint_verify_revoke_and_csrf_same_origin_guards() {
        let store = OwnerSessionStore::new();
        let (tok, info) = store.create().await;
        assert!(tok.starts_with("v1."), "expected v1 signed cookie token");
        assert_eq!(tok.split('.').count(), 3);

        let verified = store.verify(&tok).await.expect("valid session");
        assert_eq!(verified.csrf_token, info.csrf_token);
        assert!(store.verify("not-a-valid-token").await.is_none());
        // Tampered signature / payload rejected.
        let mut tampered = tok.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'a' { 'b' } else { 'a' });
        assert!(store.verify(&tampered).await.is_none());

        assert_eq!(
            extract_cookie(&format!("foo=1; {SESSION_COOKIE_NAME}={tok}; bar=2"), SESSION_COOKIE_NAME),
            Some(tok.as_str())
        );

        // Same-origin passes (including numeric port normalization :0443 == :443 == default); cross-site or scheme downgrade fails closed.
        assert!(check_same_origin(
            Some("alex.example.test:443"),
            Some("https://alex.example.test:0443"),
            Some("same-origin"),
            None,
            None,
            true,
            true,
        ));
        assert!(!check_same_origin(
            Some("alex.example.test"),
            Some("http://alex.example.test"),
            Some("same-origin"),
            None,
            None,
            true,
            true,
        ));
        assert!(!check_same_origin(
            Some("alex.example.test"),
            Some("https://evil.example.test"),
            Some("cross-site"),
            Some(&info.csrf_token),
            Some(&info.csrf_token),
            false,
            true,
        ));
        // Missing Origin fails WS CSWSH check, passes HTTP only with matching CSRF token.
        assert!(!check_same_origin(
            Some("127.0.0.1:7700"),
            None,
            None,
            Some(&info.csrf_token),
            Some(&info.csrf_token),
            true,
            false,
        ));
        assert!(check_same_origin(
            Some("127.0.0.1:7700"),
            None,
            None,
            Some(&info.csrf_token),
            Some(&info.csrf_token),
            false,
            false,
        ));

        // Untrusted X-Forwarded-Proto: http MUST NOT downgrade non-loopback hosts!
        let local = Some("alex.localhost:18088");
        assert!(!is_secure_request(local, Some("http")));
        assert!(is_secure_request(local, Some("https")));
        assert!(is_secure_request(Some("alex.localhost.example.org:18088"), None));
        // Dev accepts every RFC 6761 `*.localhost` name as loopback, so the Arca
        // authority above needs no special case.
        assert!(check_same_origin(local, Some("http://alex.localhost:18088"), Some("same-origin"), None, None, false, false));
        assert!(!check_same_origin(local, Some("http://alex.localhost:18089"), None, None, None, false, false));
        assert!(is_secure_request(Some("alex.example.test"), Some("http")));
        assert!(is_secure_request(Some("alex.example.test"), Some("http, http")));
        assert!(!is_secure_request(Some("127.0.0.1:7700"), None));
        assert!(is_secure_request(Some("127.0.0.1:7700"), Some("http, https")));
        assert!(!is_secure_request(Some("127.0.0.1:7700"), Some("https, http")));

        // Strict RFC 6454 scheme match: https:// origin rejected on http loopback, and http:// rejected on https.
        assert!(!check_same_origin(
            Some("127.0.0.1:7700"),
            Some("https://127.0.0.1:7700"),
            Some("same-origin"),
            None,
            None,
            false,
            false,
        ));
        // Explicit mismatched X-Alex-Csrf alongside matching Origin MUST fail closed.
        assert!(!check_same_origin(
            Some("alex.example.test"),
            Some("https://alex.example.test"),
            Some("same-origin"),
            Some("wrong-csrf"),
            Some(&info.csrf_token),
            false,
            true,
        ));

        assert!(has_query_token_param("/_alex/auth/login?token=secret"));
        assert!(has_query_token_param("/_alex/identity?%74oken=secret"));
        assert!(has_query_token_param("/v1/live?foo=1&access_token=abc"));
        assert!(!has_query_token_param("/_alex/jobs?kind=agent.install"));

        assert!(store.revoke(&tok).await);
        assert!(store.verify(&tok).await.is_none());
    }

    #[test]
    fn spa_asset_resolver_serves_assets_fallbacks_and_blocks_traversal_and_symlinks() {
        let dir = std::env::temp_dir().join(format!("alex-spa-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("assets")).unwrap();
        std::fs::write(dir.join("index.html"), "<!doctype html><div id='root'></div>").unwrap();
        std::fs::write(dir.join("assets/app-abc123.js"), "console.log('alex');").unwrap();
        std::fs::write(dir.join(".env"), "SECRET=nope").unwrap();

        match open_spa_asset(&dir, "/") {
            SpaAssetOutcome::Serve(a) => {
                assert_eq!(a.content_type, "text/html; charset=utf-8");
                assert_eq!(a.cache_control, "no-cache");
                assert!(String::from_utf8_lossy(&a.bytes).contains("root"));
            }
            other => panic!("expected Serve for /, got {other:?}"),
        }

        match open_spa_asset(&dir, "/assets/app-abc123.js") {
            SpaAssetOutcome::Serve(a) => {
                assert_eq!(a.content_type, "application/javascript; charset=utf-8");
                assert!(a.cache_control.contains("immutable"));
            }
            other => panic!("expected Serve for js asset, got {other:?}"),
        }

        // SPA client-side route falls back to index.html.
        match open_spa_asset(&dir, "/onboarding/beat-2") {
            SpaAssetOutcome::Serve(a) => assert_eq!(a.content_type, "text/html; charset=utf-8"),
            other => panic!("expected index.html fallback, got {other:?}"),
        }

        // Missing file with extension -> 404 (not index.html).
        assert!(matches!(open_spa_asset(&dir, "/assets/missing.js"), SpaAssetOutcome::NotFound));

        // API routes never resolve to SPA HTML.
        assert!(matches!(open_spa_asset(&dir, "/v1/models"), SpaAssetOutcome::NotFound));
        assert!(matches!(open_spa_asset(&dir, "/_alex/jobs"), SpaAssetOutcome::NotFound));

        // Traversal, percent-encoded traversal, and dotfiles fail closed with Forbidden.
        assert!(matches!(open_spa_asset(&dir, "/../etc/passwd"), SpaAssetOutcome::Forbidden));
        assert!(matches!(open_spa_asset(&dir, "/%2e%2e/etc/passwd"), SpaAssetOutcome::Forbidden));
        assert!(matches!(open_spa_asset(&dir, "/.env"), SpaAssetOutcome::Forbidden));
        assert!(matches!(open_spa_asset(&dir, "/%2eenv"), SpaAssetOutcome::Forbidden));

        // Symlinked file inside web_dir MUST be rejected fail-closed!
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc/hosts", dir.join("assets/leak.txt")).unwrap();
            assert!(matches!(open_spa_asset(&dir, "/assets/leak.txt"), SpaAssetOutcome::Forbidden));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn loopback_host_accepts_rfc6761_localhost_subdomains_strictly() {
        for ok in [
            "127.0.0.1",
            "127.0.0.1:7700",
            "::1",
            "[::1]",
            "[::1]:7700",
            "localhost",
            "LOCALHOST",
            "localhost:8080",
            "alex-hands.localhost",
            "alex-hands.localhost:18088",
            "a.b.LocalHost:80",
            "0.1.localhost",
            &format!("{}.localhost", "a".repeat(63)),
            // 253 total bytes: 63 + 1 + 63 + 1 + 63 + 1 + 51 + 10 = 253
            &format!(
                "{}.{}.{}.{}.localhost",
                "a".repeat(63),
                "b".repeat(63),
                "c".repeat(63),
                "d".repeat(51)
            ),
        ] {
            assert!(is_loopback_host(ok), "expected loopback host to be accepted: {ok}");
        }

        for bad in [
            "",
            "localhost.evil.com",
            ".localhost",
            "-bad.localhost",
            "bad-.localhost",
            "a..localhost",
            "foo.localhost.",
            "127.0.0.2",
            "a_b.localhost",
            "café.localhost",
            "[localhost]",
            "[alex-hands.localhost]",
            "[::1]evil",
            "evil.localhost.com",
            &format!("{}.localhost", "a".repeat(64)),
            // 254 total bytes: 63 + 1 + 63 + 1 + 63 + 1 + 52 + 10 = 254
            &format!(
                "{}.{}.{}.{}.localhost",
                "a".repeat(63),
                "b".repeat(63),
                "c".repeat(63),
                "d".repeat(52)
            ),
        ] {
            assert!(!is_loopback_host(bad), "expected host to be rejected: {bad}");
        }

        assert!(!is_secure_request(Some("alex-hands.localhost:18088"), None));
        assert!(is_secure_request(
            Some("alex-hands.localhost:18088"),
            Some("https")
        ));
        assert!(!is_secure_request(
            Some("alex-hands.localhost:18088"),
            Some("http")
        ));
        assert!(is_secure_request(Some("foo.localhost."), None));
        assert!(is_secure_request(Some("foo.localhost."), Some("http")));
        assert!(is_secure_request(Some("localhost.evil.com"), Some("http")));

        assert!(check_same_origin(
            Some("alex-hands.localhost:18088"),
            Some("http://alex-hands.localhost:18088"),
            Some("same-origin"),
            None,
            None,
            true,
            false,
        ));
        assert!(!check_same_origin(
            Some("alex-hands.localhost:18088"),
            Some("https://alex-hands.localhost:18088"),
            Some("same-origin"),
            None,
            None,
            false,
            false,
        ));
        assert!(!check_same_origin(
            Some("alex-hands.localhost:18088"),
            Some("http://alex-hands.localhost:7700"),
            Some("same-origin"),
            None,
            None,
            false,
            false,
        ));
    }

    #[tokio::test]
    async fn persistent_signing_key_survives_restart_enforces_0600_and_fails_closed() {
        let dir1 = std::env::temp_dir().join(format!("alex-websess-1-{}", uuid::Uuid::new_v4()));
        let dir2 = std::env::temp_dir().join(format!("alex-websess-2-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir1).unwrap();
        std::fs::create_dir_all(&dir2).unwrap();

        let key_path = dir1
            .join("runtime")
            .join("auth")
            .join(WEB_SESSION_KEY_FILE_NAME);

        let store1 = OwnerSessionStore::open_in_alex_dir(&dir1).unwrap();
        assert!(key_path.exists());
        let key_bytes_1 = std::fs::read(&key_path).unwrap();
        assert_eq!(key_bytes_1.len(), WEB_SESSION_KEY_BYTES);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::symlink_metadata(&key_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "expected 0600 on web_session.key, got {mode:04o}");
            let auth_mode = std::fs::symlink_metadata(key_path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(auth_mode, 0o700, "expected 0700 on runtime/auth, got {auth_mode:04o}");
        }

        let (tok, info1) = store1
            .create_with_role(crate::flight_recorder::CallerRole::Owner, "Alice Owner")
            .await;

        // Fresh store pointing at the same alex_dir reuses key and validates pre-restart cookie.
        let store2 = OwnerSessionStore::open_in_alex_dir(&dir1).unwrap();
        let key_bytes_2 = std::fs::read(&key_path).unwrap();
        assert_eq!(key_bytes_1, key_bytes_2);

        let verified = store2
            .verify(&tok)
            .await
            .expect("cookie minted before restart must remain valid");
        assert_eq!(verified.session_digest, info1.session_digest);
        assert_eq!(verified.csrf_token, info1.csrf_token);
        assert_eq!(verified.role, crate::flight_recorder::CallerRole::Owner);
        assert_eq!(verified.display_name, "Alice Owner");
        assert!(store2.is_digest_active(&verified.session_digest).await);

        // Store on a different alex_dir (different key) rejects the cookie.
        let other_store = OwnerSessionStore::open_in_alex_dir(&dir2).unwrap();
        assert!(other_store.verify(&tok).await.is_none());

        // Revoking on store2 invalidates cookie immediately and broadcasts revocation.
        let mut rev_rx = store2.subscribe_revocations();
        assert!(store2.revoke(&tok).await);
        assert_eq!(rev_rx.try_recv().unwrap(), verified.session_digest);
        assert!(!store2.is_digest_active(&verified.session_digest).await);
        assert!(store2.verify(&tok).await.is_none());
        assert!(!store2.revoke(&tok).await);

        // Corrupt key length fails closed without leaking key material.
        std::fs::write(&key_path, b"short-secret-material").unwrap();
        let err = OwnerSessionStore::open_in_alex_dir(&dir1)
            .err()
            .expect("expected corrupt key length error");
        let err_msg = format!("{err:#}");
        assert!(!err_msg.contains("short-secret-material"), "err={err_msg}");

        // All-zero key fails closed.
        std::fs::write(&key_path, [0u8; WEB_SESSION_KEY_BYTES]).unwrap();
        assert!(OwnerSessionStore::open_in_alex_dir(&dir1).is_err());

        // Symlinked key fails closed without following or overwriting target.
        #[cfg(unix)]
        {
            let outside = dir2.join("outside.key");
            std::fs::write(&outside, [0x42u8; WEB_SESSION_KEY_BYTES]).unwrap();
            std::fs::remove_file(&key_path).unwrap();
            std::os::unix::fs::symlink(&outside, &key_path).unwrap();
            assert!(OwnerSessionStore::open_in_alex_dir(&dir1).is_err());
            assert!(
                std::fs::symlink_metadata(&key_path)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            assert_eq!(std::fs::read(&outside).unwrap(), vec![0x42u8; WEB_SESSION_KEY_BYTES]);
        }

        let _ = std::fs::remove_dir_all(&dir1);
        let _ = std::fs::remove_dir_all(&dir2);
    }
}
