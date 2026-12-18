//! RFC 0007 §3.1 single-origin SPA serving (`apps/web/dist`) + owner-bound secure `HttpOnly`
//! session authentication with same-origin CSRF/CSWSH protection.
//!
//! Zero external dependencies beyond `alex-serve`'s existing workspace deps (`sha2`, `uuid`, `tokio`, `libc`).

use std::collections::HashMap;
use std::io::Read as _;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Component, Path};

use alex_protocol::utc_ms;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, broadcast};

pub const SESSION_COOKIE_NAME: &str = "alex_session";
pub const SESSION_TTL_SECS: u64 = 7 * 24 * 3600;
pub const SESSION_TTL_MS: u64 = SESSION_TTL_SECS * 1000;
pub const MAX_OWNER_SESSIONS: usize = 64;
pub const MAX_STATIC_ASSET_BYTES: u64 = 16 * 1024 * 1024;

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

/// Bounded in-memory owner session store keyed strictly by SHA-256 digest of the cookie token.
pub struct OwnerSessionStore {
    sessions: Mutex<HashMap<String, StoredSession>>,
    revocations: broadcast::Sender<String>,
}

impl Default for OwnerSessionStore {
    fn default() -> Self {
        Self::new()
    }
}

impl OwnerSessionStore {
    pub fn new() -> Self {
        let (revocations, _) = broadcast::channel(64);
        Self {
            sessions: Mutex::new(HashMap::new()),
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
        let g = self.sessions.lock().await;
        g.get(session_digest)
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
        let display_name = display_name.into();
        let raw_token = format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
        let csrf_token = uuid::Uuid::new_v4().simple().to_string();
        let digest = sha256_hex(raw_token.as_bytes());
        let expires_at_ms = now.saturating_add(ttl_ms);

        let mut g = self.sessions.lock().await;
        g.retain(|_, s| s.expires_at_ms > now);
        if g.len() >= MAX_OWNER_SESSIONS
            && let Some(oldest_key) = g
                .iter()
                .min_by_key(|(_, s)| s.last_seen_ms)
                .map(|(k, _)| k.clone())
        {
            g.remove(&oldest_key);
            let _ = self.revocations.send(oldest_key);
        }
        g.insert(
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
    pub async fn verify(&self, raw_token: &str) -> Option<SessionInfo> {
        let trimmed = raw_token.trim();
        if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let digest = sha256_hex(trimmed.as_bytes());
        let now = utc_ms();
        let mut g = self.sessions.lock().await;
        let entry = g.get_mut(&digest)?;
        if entry.expires_at_ms <= now {
            g.remove(&digest);
            let _ = self.revocations.send(digest);
            return None;
        }
        entry.last_seen_ms = now;
        Some(SessionInfo {
            session_digest: digest,
            csrf_token: entry.csrf_token.clone(),
            created_at_ms: entry.created_at_ms,
            expires_at_ms: entry.expires_at_ms,
            role: entry.role.clone(),
            display_name: entry.display_name.clone(),
        })
    }

    /// Revoke a session token (used on `POST /_alex/auth/logout`) and broadcast immediate revocation.
    pub async fn revoke(&self, raw_token: &str) -> bool {
        let trimmed = raw_token.trim();
        if trimmed.is_empty() {
            return false;
        }
        let digest = sha256_hex(trimmed.as_bytes());
        let removed = {
            let mut g = self.sessions.lock().await;
            g.remove(&digest).is_some()
        };
        if removed {
            let _ = self.revocations.send(digest);
        }
        removed
    }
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
        let mut limited = file.by_ref().take(MAX_STATIC_ASSET_BYTES + 1);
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
        assert_eq!(tok.len(), 64);

        let verified = store.verify(&tok).await.expect("valid session");
        assert_eq!(verified.csrf_token, info.csrf_token);
        assert!(store.verify("not-a-valid-token").await.is_none());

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
}
