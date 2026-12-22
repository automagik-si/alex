//! Automagik ID (OIDC Device Flow) authentication & unified `~/.alex/` state storage.
//!
//! Primary home directory: `~/.alex/` (`$ALEX_HOME`, `$ALEX_CONFIG_DIR` override for config),
//! with silent read fallback to legacy `~/.config/alex/credentials.json` (`$XDG_CONFIG_HOME/alex`)
//! and ephemeral read-only support for Arca tmpfs secrets (`/run/arca-secrets/*`).
//! Credentials are written atomically with `0600` permissions on Unix.
//!
//! Primary flow (zero `client_secret` on CLI, works locally AND over SSH):
//! 1. `POST https://llm.automagik.si/oidc/cli/device` -> `{device_code, user_code, verification_uri_complete, interval, expires_in}`
//! 2. Open `verification_uri_complete` in the user's browser (or display for SSH copy/paste)
//! 3. Poll `POST https://llm.automagik.si/oidc/cli/device/poll` with `{device_code}` until
//!    `{status: "approved", api_key, base_url, user_id, sub, name, picture, role}`

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderValue, USER_AGENT};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::alex_llm::{ALEX_USER_AGENT, DEFAULT_BASE_URL};

pub const DEFAULT_DEVICE_START_URL: &str = "https://llm.automagik.si/oidc/cli/device";
pub const DEFAULT_DEVICE_POLL_URL: &str = "https://llm.automagik.si/oidc/cli/device/poll";
pub const DEFAULT_PORTAL_URL: &str = "https://llm.automagik.si";

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Resolve the unified Alex home directory:
/// 1. `$ALEX_HOME` (if non-empty)
/// 2. `$HOME/.alex` (or `$USERPROFILE/.alex` on Windows)
pub fn alex_home_dir() -> Option<PathBuf> {
    if let Some(override_dir) = std::env::var_os("ALEX_HOME") {
        let s = override_dir.to_string_lossy();
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return Some(expand_tilde(trimmed));
        }
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)?;
    Some(home.join(".alex"))
}

/// Resolve the Alex config directory:
/// 1. `$ALEX_CONFIG_DIR` (if non-empty)
/// 2. Unified Alex home (`$ALEX_HOME` or `$HOME/.alex`)
pub fn alex_config_dir() -> Option<PathBuf> {
    if let Some(override_dir) = std::env::var_os("ALEX_CONFIG_DIR") {
        let s = override_dir.to_string_lossy();
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return Some(expand_tilde(trimmed));
        }
    }
    alex_home_dir()
}

/// Legacy pre-RFC-0001 config directory (`$XDG_CONFIG_HOME/alex` or `$HOME/.config/alex`)
/// checked silently on read so existing logins keep working seamlessly.
pub fn legacy_config_dir() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        let s = xdg.to_string_lossy();
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return Some(expand_tilde(trimmed).join("alex"));
        }
    }
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    Some(home.join(".config").join("alex"))
}

/// Read an ephemeral secret mounted read-only inside Arca tmpfs (`/run/arca-secrets/*`).
/// Returned strictly in memory and NEVER persisted into `/data` or `~/.alex/credentials.json`.
pub fn load_arca_secret(names: &[&str]) -> Option<(String, PathBuf)> {
    let root = std::env::var_os("ARCA_SECRETS_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/arca-secrets"));
    load_arca_secret_from(&root, names)
}

pub fn load_arca_secret_from(root: &Path, names: &[&str]) -> Option<(String, PathBuf)> {
    for name in names {
        let p = root.join(name);
        if let Ok(raw) = fs::read_to_string(&p) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some((trimmed.to_string(), p));
            }
        }
    }
    None
}

/// True when running under a locked policy (e.g. Fractal CX or hardened Arca container).
pub fn is_policy_locked() -> bool {
    std::env::var("ALEX_POLICY_LOCKED")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

/// True when runtime plugin installation/pairing is locked down (Fractal CX / locked Arca).
pub fn is_plugins_locked() -> bool {
    std::env::var("ALEX_PLUGINS_LOCKED")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

fn expand_tilde(raw: &str) -> PathBuf {
    if raw == "~"
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home);
    }
    if let Some(rest) = raw.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(raw)
}

pub fn credentials_path(base_dir: Option<&Path>) -> Option<PathBuf> {
    let dir = match base_dir {
        Some(d) => d.to_path_buf(),
        None => alex_config_dir()?,
    };
    Some(dir.join("credentials.json"))
}

/// `AlexCredentials::key_source` of a token issued by device login.
pub const DEVICE_KEY_SOURCE: &str = "llm_auth_gate_device";

/// On-disk credential schema at `~/.alex/credentials.json` (mode `0600`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlexCredentials {
    #[serde(default)]
    pub api_key: String,
    #[serde(default)]
    pub key_source: String,
    #[serde(default)]
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: String,
    #[serde(default)]
    pub id_token: String,
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub user_id: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub issued_at: String,
    #[serde(default)]
    pub expires_at: String,
}

impl AlexCredentials {
    pub fn trimmed_api_key(&self) -> Option<&str> {
        let k = self.api_key.trim();
        if k.is_empty() { None } else { Some(k) }
    }
}

/// Mask a secret token for safe display (NEVER prints the raw API key).
pub fn mask_secret(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return "<unset>".to_string();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 8 {
        return "****".to_string();
    }
    let prefix: String = chars[..4].iter().collect();
    let suffix: String = chars[chars.len() - 4..].iter().collect();
    format!("{prefix}…{suffix}")
}

/// Format a `SystemTime` as UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`) with zero external crates.
pub fn utc_rfc3339(now: SystemTime) -> String {
    let secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Howard Hinnant civil_from_days algorithm (exact for all proleptic Gregorian dates).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

pub fn utc_rfc3339_now() -> String {
    utc_rfc3339(SystemTime::now())
}

pub fn load_credentials_with_path(base_dir: Option<&Path>) -> Option<(AlexCredentials, PathBuf)> {
    let primary = credentials_path(base_dir)?;
    if let Ok(raw) = fs::read_to_string(&primary)
        && let Ok(creds) = serde_json::from_str::<AlexCredentials>(&raw)
    {
        return Some((creds, primary));
    }
    // Silent fallback read of legacy `~/.config/alex/credentials.json` when using default home.
    let explicit_config_env = std::env::var_os("ALEX_CONFIG_DIR")
        .is_some_and(|v| !v.to_string_lossy().trim().is_empty());
    if base_dir.is_none()
        && !explicit_config_env
        && let Some(legacy_dir) = legacy_config_dir()
    {
        let legacy = legacy_dir.join("credentials.json");
        if legacy != primary
            && let Ok(raw) = fs::read_to_string(&legacy)
            && let Ok(creds) = serde_json::from_str::<AlexCredentials>(&raw)
        {
            return Some((creds, legacy));
        }
    }
    None
}

pub fn load_credentials(base_dir: Option<&Path>) -> Option<AlexCredentials> {
    load_credentials_with_path(base_dir).map(|(c, _)| c)
}

/// Atomically write `credentials.json` with `0600` permissions on Unix (never world-readable).
pub fn save_credentials(creds: &AlexCredentials, base_dir: Option<&Path>) -> Result<PathBuf> {
    let path = credentials_path(base_dir).ok_or_else(|| anyhow!("could not determine Alex config directory (HOME unset)"))?;
    let parent = path.parent().ok_or_else(|| anyhow!("invalid credentials path {}", path.display()))?;
    fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;

    let payload = serde_json::to_string_pretty(creds)? + "\n";
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".credentials.json.tmp.{}.{seq}", std::process::id()));

    // The file is 0600 before the rename, and nothing after it can fail: an error means that the
    // old key is still in place, which callers rely on to put its endpoint back.
    write_private_file(&tmp, payload.as_bytes())?;
    fs::rename(&tmp, &path).with_context(|| format!("replacing {}", path.display()))?;
    Ok(path)
}

/// Preserve existing keys in `config.json` while updating `api_base` to the endpoint that device login returned.
pub fn save_config_api_base(api_base: &str, base_dir: Option<&Path>) -> Result<PathBuf> {
    let dir = match base_dir {
        Some(d) => d.to_path_buf(),
        None => alex_config_dir().ok_or_else(|| anyhow!("could not determine Alex config directory (HOME unset)"))?,
    };
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let path = dir.join("config.json");
    let mut map = match fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
    {
        Some(Value::Object(m)) => m,
        _ => serde_json::Map::new(),
    };
    map.insert("api_base".to_string(), json!(api_base));
    write_config(&path, map)?;
    Ok(path)
}

fn write_config(path: &Path, map: serde_json::Map<String, Value>) -> Result<()> {
    let payload = serde_json::to_string_pretty(&Value::Object(map))? + "\n";
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_file_name(format!(".config.json.tmp.{}.{seq}", std::process::id()));
    fs::write(&tmp, payload.as_bytes()).with_context(|| format!("writing {}", tmp.display()))?;
    fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))
}

/// Forget the saved `api_base`, wherever `load_config_api_base` would find one, and keep every other
/// setting. Returns the endpoint that was in use, if any.
pub fn clear_config_api_base(base_dir: Option<&Path>) -> Result<Option<String>> {
    let was = load_config_api_base(base_dir);
    let (primary, legacy) = config_dirs(base_dir);
    for path in [primary, legacy].into_iter().flatten().map(|d| d.join("config.json")) {
        if read_api_base_from_file(&path).is_some()
            && let Value::Object(mut map) = serde_json::from_str(&fs::read_to_string(&path)?)?
        {
            map.remove("api_base");
            write_config(&path, map)?;
        }
    }
    Ok(was)
}

fn read_api_base_from_file(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let val = serde_json::from_str::<Value>(&raw).ok()?;
    let s = val.get("api_base")?.as_str()?.trim();
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

fn load_config_api_base_from(primary_dir: Option<&Path>, legacy_dir: Option<&Path>) -> Option<String> {
    let primary = primary_dir.map(|d| d.join("config.json"));
    if let Some(ref p) = primary
        && let Some(url) = read_api_base_from_file(p)
    {
        return Some(url);
    }
    if let Some(ld) = legacy_dir {
        let legacy = ld.join("config.json");
        if primary.as_ref() != Some(&legacy)
            && let Some(url) = read_api_base_from_file(&legacy)
        {
            return Some(url);
        }
    }
    None
}

/// Read persisted `api_base` from `~/.alex/config.json` (or `base_dir/config.json`),
/// with silent fallback to legacy `~/.config/alex/config.json` when using the default home.
pub fn load_config_api_base(base_dir: Option<&Path>) -> Option<String> {
    let (primary, legacy) = config_dirs(base_dir);
    load_config_api_base_from(primary.as_deref(), legacy.as_deref())
}

/// Where `config.json` is looked for: the config directory, then the legacy one.
fn config_dirs(base_dir: Option<&Path>) -> (Option<PathBuf>, Option<PathBuf>) {
    let primary = match base_dir {
        Some(d) => Some(d.to_path_buf()),
        None => alex_config_dir(),
    };
    let explicit_config_env = std::env::var_os("ALEX_CONFIG_DIR")
        .is_some_and(|v| !v.to_string_lossy().trim().is_empty());
    let legacy = if base_dir.is_none() && !explicit_config_env {
        legacy_config_dir()
    } else {
        None
    };
    (primary, legacy)
}

fn env_base_url_with<F>(mut env_lookup: F) -> Option<(&'static str, String)>
where
    F: FnMut(&str) -> Option<String>,
{
    ["ALEX_BASE_URL", "AUTOMAGIK_LLM_BASE_URL", "AUTOMAGIK_LLM_GATEWAY_URL"]
        .into_iter()
        .find_map(|key| {
            let val = env_lookup(key)?;
            let trimmed = val.trim();
            (!trimmed.is_empty()).then(|| (key, trimmed.to_string()))
        })
}

/// The environment variable that sets the API base URL, if any, and its value.
pub fn env_base_url() -> Option<(&'static str, String)> {
    env_base_url_with(|k| std::env::var(k).ok())
}

fn resolve_base_url_with<F>(env_lookup: F, base_dir: Option<&Path>) -> String
where
    F: FnMut(&str) -> Option<String>,
{
    env_base_url_with(env_lookup)
        .map(|(_, url)| url)
        .or_else(|| load_config_api_base(base_dir))
        .unwrap_or_else(|| DEFAULT_BASE_URL.to_string())
}

/// Resolve the OpenAI-compatible API base URL with strict precedence:
/// `ALEX_BASE_URL` > `AUTOMAGIK_LLM_BASE_URL` > `AUTOMAGIK_LLM_GATEWAY_URL`
/// > persisted `config.json` `api_base` > `DEFAULT_BASE_URL`.
pub fn resolve_base_url(base_dir: Option<&Path>) -> String {
    resolve_base_url_with(|k| std::env::var(k).ok(), base_dir)
}

pub fn clear_credentials(base_dir: Option<&Path>) -> Result<(PathBuf, bool)> {
    let path = credentials_path(base_dir).ok_or_else(|| anyhow!("could not determine Alex config directory (HOME unset)"))?;
    let mut removed_primary = false;
    if path.is_file() {
        fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
        removed_primary = true;
    }
    let mut removed_legacy: Option<PathBuf> = None;
    let explicit_config_env = std::env::var_os("ALEX_CONFIG_DIR")
        .is_some_and(|v| !v.to_string_lossy().trim().is_empty());
    if base_dir.is_none()
        && !explicit_config_env
        && let Some(legacy_dir) = legacy_config_dir()
    {
        let legacy = legacy_dir.join("credentials.json");
        if legacy != path && legacy.is_file() {
            fs::remove_file(&legacy).with_context(|| format!("removing legacy {}", legacy.display()))?;
            removed_legacy = Some(legacy);
        }
    }
    if removed_primary {
        Ok((path, true))
    } else if let Some(legacy_path) = removed_legacy {
        Ok((legacy_path, true))
    } else {
        Ok((path, false))
    }
}

#[cfg(unix)]
fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    file.write_all(bytes).with_context(|| format!("writing {}", path.display()))?;
    file.sync_all().with_context(|| format!("syncing {}", path.display()))?;
    enforce_mode_0600(path)?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    file.write_all(bytes).with_context(|| format!("writing {}", path.display()))?;
    file.sync_all().with_context(|| format!("syncing {}", path.display()))?;
    Ok(())
}

#[cfg(unix)]
fn enforce_mode_0600(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("chmod 0600 {}", path.display()))
}

#[cfg(not(unix))]
fn enforce_mode_0600(_path: &Path) -> Result<()> {
    Ok(())
}

#[derive(Debug, Clone)]
pub struct DeviceLoginOptions {
    pub device_start_url: String,
    pub device_poll_url: String,
    pub open_browser: bool,
    pub create_account: bool,
    pub client_name: String,
    pub client_version: String,
    /// Optional lower-bound override for poll sleep interval (used by tests).
    pub min_poll_interval: Duration,
    /// Optional upper-bound override for overall deadline (used by tests).
    pub max_wait_override: Option<Duration>,
}

impl Default for DeviceLoginOptions {
    fn default() -> Self {
        let start_url = std::env::var("ALEX_DEVICE_START_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_DEVICE_START_URL.to_string());
        let poll_url = std::env::var("ALEX_DEVICE_POLL_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_DEVICE_POLL_URL.to_string());
        Self {
            device_start_url: start_url,
            device_poll_url: poll_url,
            open_browser: true,
            create_account: false,
            client_name: "alex".to_string(),
            client_version: env!("CARGO_PKG_VERSION").to_string(),
            min_poll_interval: Duration::from_secs(1),
            max_wait_override: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceLoginResult {
    pub api_key: String,
    pub base_url: String,
    pub user_id: String,
    pub subject: String,
    pub name: String,
    pub picture: String,
    pub role: String,
    pub key_source: String,
    pub issued_at: String,
}

impl DeviceLoginResult {
    pub fn into_credentials(&self) -> AlexCredentials {
        AlexCredentials {
            api_key: self.api_key.clone(),
            key_source: self.key_source.clone(),
            access_token: String::new(),
            refresh_token: String::new(),
            id_token: String::new(),
            subject: self.subject.clone(),
            user_id: self.user_id.clone(),
            role: self.role.clone(),
            issued_at: self.issued_at.clone(),
            expires_at: String::new(),
        }
    }
}

#[derive(Debug)]
pub enum DeviceLoginError {
    Unavailable { status: u16, url: String },
    Expired,
    Denied,
    TimedOut,
    Other(anyhow::Error),
}

impl fmt::Display for DeviceLoginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable { status, url } => {
                write!(f, "device login endpoint unavailable (HTTP {status}) at {url}")
            }
            Self::Expired => write!(f, "Automagik ID login code expired. Run `alex login` to try again."),
            Self::Denied => write!(f, "Automagik ID login was denied in the browser."),
            Self::TimedOut => write!(f, "Timed out waiting for Automagik ID approval. Run `alex login` again."),
            Self::Other(e) => write!(f, "{e:#}"),
        }
    }
}

impl std::error::Error for DeviceLoginError {}

pub fn portal_token_instructions(portal_url: &str) -> String {
    format!(
        "1. Open {portal_url} and sign in with Automagik ID (https://id.automagik.si).\n\
         \x20  First sign-in automatically provisions your personal `default-api-key`.\n\
         2. Copy your key and run:\n\
         \x20  alex login --api-key <your-alex-key>"
    )
}

/// Best-effort browser launcher for `http://` / `https://` URLs. Never fails login if headless/SSH.
pub fn open_browser_url(url: &str) -> bool {
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return false;
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(url)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .is_ok()
    }
    #[cfg(target_os = "linux")]
    {
        let has_gui = std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
            || std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
        if !has_gui {
            return false;
        }
        std::process::Command::new("xdg-open")
            .arg(url)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .is_ok()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = url;
        false
    }
}

fn build_auth_http_client() -> Result<reqwest::Client> {
    crate::alex_llm::build_alex_http_client(Duration::from_secs(15), Duration::from_secs(30))
        .context("building Alex auth HTTP client")
}

async fn post_json(client: &reqwest::Client, url: &str, body: &Value) -> Result<(u16, Value)> {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
    headers.insert(USER_AGENT, HeaderValue::from_static(ALEX_USER_AGENT));

    let resp = client
        .post(url)
        .headers(headers)
        .body(serde_json::to_string(body)?)
        .send()
        .await
        .with_context(|| format!("POST {url}"))?;
    let status = resp.status().as_u16();
    let raw = resp.text().await.unwrap_or_default();
    let parsed = if raw.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str::<Value>(&raw).unwrap_or_else(|_| json!({ "error": raw.chars().take(300).collect::<String>() }))
    };
    Ok((status, parsed))
}

fn str_field(v: &Value, key: &str) -> String {
    v.get(key).and_then(Value::as_str).map(str::trim).unwrap_or("").to_string()
}

/// Run the full Automagik ID device login handshake (`POST /oidc/cli/device` -> poll `/oidc/cli/device/poll`).
pub async fn run_device_login<F>(opts: &DeviceLoginOptions, mut on_prompt: F) -> std::result::Result<DeviceLoginResult, DeviceLoginError>
where
    F: FnMut(&str, &str),
{
    let client = build_auth_http_client().map_err(DeviceLoginError::Other)?;

    let mut start_body = serde_json::Map::new();
    start_body.insert("client".to_string(), json!(opts.client_name));
    start_body.insert("client_version".to_string(), json!(opts.client_version));
    if opts.create_account {
        start_body.insert("prompt".to_string(), json!("create"));
    }

    let (status, start_payload) = post_json(&client, &opts.device_start_url, &Value::Object(start_body))
        .await
        .map_err(DeviceLoginError::Other)?;

    if matches!(status, 404 | 405 | 501) {
        return Err(DeviceLoginError::Unavailable {
            status,
            url: opts.device_start_url.clone(),
        });
    }
    let device_code = str_field(&start_payload, "device_code");
    if status != 200 || device_code.is_empty() {
        return Err(DeviceLoginError::Other(anyhow!(
            "device login initiation failed (HTTP {status}): {start_payload}"
        )));
    }

    let user_code = str_field(&start_payload, "user_code");
    let verify_uri = ["verification_uri_complete", "verification_uri"]
        .into_iter()
        .map(|k| str_field(&start_payload, k))
        .find(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_PORTAL_URL.to_string());

    let raw_interval_secs = start_payload.get("interval").and_then(Value::as_f64).unwrap_or(2.0);
    let mut interval = Duration::from_secs_f64(raw_interval_secs.max(0.0)).max(opts.min_poll_interval);
    let raw_expires_secs = start_payload.get("expires_in").and_then(Value::as_f64).unwrap_or(600.0).max(30.0);
    let max_wait = opts.max_wait_override.unwrap_or_else(|| Duration::from_secs_f64(raw_expires_secs));

    on_prompt(&verify_uri, &user_code);
    if opts.open_browser {
        let _ = open_browser_url(&verify_uri);
    }

    let deadline = Instant::now() + max_wait;
    while Instant::now() < deadline {
        let sleep_for = interval.min(deadline.saturating_duration_since(Instant::now()));
        if !sleep_for.is_zero() {
            tokio::time::sleep(sleep_for).await;
        }
        let (p_status, p_payload) = post_json(&client, &opts.device_poll_url, &json!({ "device_code": device_code }))
            .await
            .map_err(DeviceLoginError::Other)?;

        let state = p_payload
            .get("status")
            .and_then(Value::as_str)
            .or_else(|| p_payload.get("error").and_then(Value::as_str))
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();

        let api_key = str_field(&p_payload, "api_key");
        if p_status == 200 && matches!(state.as_str(), "" | "approved" | "complete") && !api_key.is_empty() {
            let base_url = {
                let s = str_field(&p_payload, "base_url");
                if s.is_empty() { DEFAULT_BASE_URL.to_string() } else { s }
            };
            let sub = str_field(&p_payload, "sub");
            let uid = str_field(&p_payload, "user_id");
            let user_id = if !uid.is_empty() { uid } else { sub.clone() };
            let subject = if !sub.is_empty() { sub } else { user_id.clone() };
            return Ok(DeviceLoginResult {
                api_key,
                base_url,
                user_id,
                subject,
                name: str_field(&p_payload, "name"),
                picture: str_field(&p_payload, "picture"),
                role: str_field(&p_payload, "role"),
                key_source: DEVICE_KEY_SOURCE.to_string(),
                issued_at: utc_rfc3339_now(),
            });
        }

        if matches!(p_status, 202 | 428) || matches!(state.as_str(), "authorization_pending" | "pending") {
            continue;
        }
        if state == "slow_down" {
            interval += opts.min_poll_interval.max(Duration::from_millis(50)).min(Duration::from_secs(2));
            continue;
        }
        if p_status == 410 || matches!(state.as_str(), "expired" | "expired_token") {
            return Err(DeviceLoginError::Expired);
        }
        if p_status == 403 || matches!(state.as_str(), "denied" | "access_denied") {
            return Err(DeviceLoginError::Denied);
        }
        return Err(DeviceLoginError::Other(anyhow!(
            "unexpected response while polling device login (HTTP {p_status}): {p_payload}"
        )));
    }

    Err(DeviceLoginError::TimedOut)
}

/// Convenience helper for `--api-key` manual login.
pub fn save_direct_api_key(raw_key: &str, base_dir: Option<&Path>) -> Result<(PathBuf, AlexCredentials)> {
    let trimmed = raw_key.trim();
    if trimmed.is_empty() {
        bail!("--api-key must not be empty");
    }
    let creds = AlexCredentials {
        api_key: trimmed.to_string(),
        key_source: "direct_api_key".to_string(),
        issued_at: utc_rfc3339_now(),
        ..Default::default()
    };
    let path = save_credentials(&creds, base_dir)?;
    Ok((path, creds))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_mock_server(responses: Vec<(u16, String)>) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = Arc::clone(&seen);
        tokio::spawn(async move {
            for (status, body) in responses {
                let Ok((mut sock, _)) = listener.accept().await else { break };
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                seen_clone.lock().unwrap().push(req);
                let reason = match status {
                    200 => "OK",
                    202 => "Accepted",
                    403 => "Forbidden",
                    404 => "Not Found",
                    410 => "Gone",
                    _ => "Error",
                };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        (format!("http://{addr}"), seen)
    }

    #[test]
    fn mask_secret_hides_middle_and_short_keys() {
        assert_eq!(mask_secret(""), "<unset>");
        assert_eq!(mask_secret("   "), "<unset>");
        assert_eq!(mask_secret("short"), "****");
        assert_eq!(mask_secret("12345678"), "****");
        assert_eq!(mask_secret("sk-alex-1234567890abcd"), "sk-a…abcd");
    }

    #[test]
    fn utc_rfc3339_formats_epoch_and_known_dates() {
        assert_eq!(utc_rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        // 2026-12-06T15:30:45Z = 1796571045 seconds after epoch
        assert_eq!(utc_rfc3339(UNIX_EPOCH + Duration::from_secs(1_796_571_045)), "2026-12-06T15:30:45Z");
    }

    #[test]
    fn credentials_roundtrip_is_atomic_and_mode_0600() {
        let dir = std::env::temp_dir().join(format!("alex-auth-test-{}-{}", std::process::id(), utc_rfc3339_now()));
        let _ = fs::remove_dir_all(&dir);

        let (path, saved) = save_direct_api_key("sk-alex-secret-9999", Some(&dir)).expect("save");
        assert_eq!(saved.key_source, "direct_api_key");
        assert!(path.is_file());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "credentials.json must be strictly 0600");
        }

        let loaded = load_credentials(Some(&dir)).expect("load");
        assert_eq!(loaded.api_key, "sk-alex-secret-9999");
        assert_eq!(loaded.key_source, "direct_api_key");

        let raw: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        // Verify full schema compatibility with alex_cli/config.py.
        for key in [
            "api_key",
            "key_source",
            "access_token",
            "refresh_token",
            "id_token",
            "subject",
            "user_id",
            "role",
            "issued_at",
            "expires_at",
        ] {
            assert!(raw.get(key).is_some(), "missing expected schema key {key}");
        }

        let (_, removed) = clear_credentials(Some(&dir)).expect("clear");
        assert!(removed);
        assert!(load_credentials(Some(&dir)).is_none());
        let (_, removed_again) = clear_credentials(Some(&dir)).expect("clear2");
        assert!(!removed_again);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn device_login_handles_pending_slow_down_then_approved() {
        let (base, seen) = spawn_mock_server(vec![
            (
                200,
                json!({
                    "device_code": "dev-123",
                    "user_code": "ABCD-EFGH",
                    "verification_uri_complete": "https://id.automagik.si/device?code=ABCD-EFGH",
                    "interval": 0.01,
                    "expires_in": 60
                })
                .to_string(),
            ),
            (202, json!({ "status": "authorization_pending" }).to_string()),
            (200, json!({ "status": "slow_down" }).to_string()),
            (
                200,
                json!({
                    "status": "approved",
                    "api_key": "sk-automagik-live-token-4242",
                    "base_url": "https://llm.automagik.si/v1",
                    "user_id": "usr_felipe",
                    "sub": "sub_12345",
                    "name": "Felipe",
                    "role": "admin"
                })
                .to_string(),
            ),
        ])
        .await;

        let opts = DeviceLoginOptions {
            device_start_url: format!("{base}/oidc/cli/device"),
            device_poll_url: format!("{base}/oidc/cli/device/poll"),
            open_browser: false,
            create_account: true,
            client_name: "alex".to_string(),
            client_version: "0.2.0".to_string(),
            min_poll_interval: Duration::from_millis(5),
            max_wait_override: Some(Duration::from_secs(5)),
        };

        let mut prompted = None;
        let res = run_device_login(&opts, |uri, code| {
            prompted = Some((uri.to_string(), code.to_string()));
        })
        .await
        .expect("device login");

        assert_eq!(
            prompted,
            Some(("https://id.automagik.si/device?code=ABCD-EFGH".to_string(), "ABCD-EFGH".to_string()))
        );
        assert_eq!(res.api_key, "sk-automagik-live-token-4242");
        assert_eq!(res.user_id, "usr_felipe");
        assert_eq!(res.subject, "sub_12345");
        assert_eq!(res.role, "admin");
        assert_eq!(res.key_source, "llm_auth_gate_device");

        let reqs = seen.lock().unwrap();
        assert_eq!(reqs.len(), 4);
        assert!(reqs[0].contains("\"prompt\":\"create\""));
        assert!(reqs[1].contains("\"device_code\":\"dev-123\""));
    }

    #[tokio::test]
    async fn device_login_maps_404_410_and_403_cleanly() {
        let (base_404, _) = spawn_mock_server(vec![(404, json!({"error": "not found"}).to_string())]).await;
        let opts_404 = DeviceLoginOptions {
            device_start_url: format!("{base_404}/oidc/cli/device"),
            device_poll_url: format!("{base_404}/oidc/cli/device/poll"),
            open_browser: false,
            min_poll_interval: Duration::from_millis(5),
            ..Default::default()
        };
        assert!(matches!(run_device_login(&opts_404, |_, _| {}).await, Err(DeviceLoginError::Unavailable { status: 404, .. })));

        let (base_exp, _) = spawn_mock_server(vec![
            (200, json!({"device_code": "d1", "user_code": "U1", "interval": 0.01}).to_string()),
            (410, json!({"error": "expired_token"}).to_string()),
        ])
        .await;
        let opts_exp = DeviceLoginOptions {
            device_start_url: format!("{base_exp}/oidc/cli/device"),
            device_poll_url: format!("{base_exp}/oidc/cli/device/poll"),
            open_browser: false,
            min_poll_interval: Duration::from_millis(5),
            ..Default::default()
        };
        assert!(matches!(run_device_login(&opts_exp, |_, _| {}).await, Err(DeviceLoginError::Expired)));

        let (base_den, _) = spawn_mock_server(vec![
            (200, json!({"device_code": "d2", "user_code": "U2", "interval": 0.01}).to_string()),
            (403, json!({"error": "access_denied"}).to_string()),
        ])
        .await;
        let opts_den = DeviceLoginOptions {
            device_start_url: format!("{base_den}/oidc/cli/device"),
            device_poll_url: format!("{base_den}/oidc/cli/device/poll"),
            open_browser: false,
            min_poll_interval: Duration::from_millis(5),
            ..Default::default()
        };
        assert!(matches!(run_device_login(&opts_den, |_, _| {}).await, Err(DeviceLoginError::Denied)));
    }

    #[test]
    fn arca_secret_reads_ephemerally_from_tmpfs_dir_without_touching_home() {
        let dir = std::env::temp_dir().join(format!("alex-arca-secrets-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("automagik_llm_api_key"), "  sk-arca-ephemeral-42  \n").unwrap();

        let (secret, path) = load_arca_secret_from(&dir, &["missing", "automagik_llm_api_key"]).expect("secret");
        assert_eq!(secret, "sk-arca-ephemeral-42");
        assert_eq!(path, dir.join("automagik_llm_api_key"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_api_base_roundtrip_legacy_fallback_and_env_precedence() {
        let root = std::env::temp_dir().join(format!(
            "alex-api-base-test-{}-{}",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let primary = root.join("primary");
        let legacy = root.join("legacy");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&primary).unwrap();
        fs::create_dir_all(&legacy).unwrap();

        // 1. Empty dir -> None; resolves to DEFAULT_BASE_URL.
        assert_eq!(load_config_api_base(Some(&primary)), None);
        assert_eq!(resolve_base_url_with(|_| None, Some(&primary)), DEFAULT_BASE_URL);

        // 2. Legacy fallback works when primary has no config.json.
        save_config_api_base("https://legacy.example/v1", Some(&legacy)).unwrap();
        assert_eq!(
            load_config_api_base_from(Some(&primary), Some(&legacy)),
            Some("https://legacy.example/v1".to_string())
        );

        // 3. Primary config.json preserves sibling keys and wins over legacy.
        fs::write(primary.join("config.json"), r#"{"theme":"warm","api_base":"  "}"#).unwrap();
        // Blank primary api_base falls back to legacy.
        assert_eq!(
            load_config_api_base_from(Some(&primary), Some(&legacy)),
            Some("https://legacy.example/v1".to_string())
        );
        save_config_api_base("https://tenant.example/v1", Some(&primary)).unwrap();
        assert_eq!(
            load_config_api_base(Some(&primary)),
            Some("https://tenant.example/v1".to_string())
        );
        assert_eq!(
            load_config_api_base_from(Some(&primary), Some(&legacy)),
            Some("https://tenant.example/v1".to_string())
        );
        let saved_raw: Value =
            serde_json::from_str(&fs::read_to_string(primary.join("config.json")).unwrap()).unwrap();
        assert_eq!(saved_raw["theme"], "warm");

        // 4. Precedence: ALEX_BASE_URL > AUTOMAGIK_LLM_BASE_URL > AUTOMAGIK_LLM_GATEWAY_URL > config.json > DEFAULT_BASE_URL.
        assert_eq!(
            resolve_base_url_with(|_| None, Some(&primary)),
            "https://tenant.example/v1"
        );
        assert_eq!(
            resolve_base_url_with(
                |k| match k {
                    "ALEX_BASE_URL" => Some("   ".to_string()),
                    "AUTOMAGIK_LLM_GATEWAY_URL" => Some("https://gw.example/v1".to_string()),
                    _ => None,
                },
                Some(&primary),
            ),
            "https://gw.example/v1"
        );
        assert_eq!(
            resolve_base_url_with(
                |k| match k {
                    "AUTOMAGIK_LLM_BASE_URL" => Some("https://llm.example/v1".to_string()),
                    "AUTOMAGIK_LLM_GATEWAY_URL" => Some("https://gw.example/v1".to_string()),
                    _ => None,
                },
                Some(&primary),
            ),
            "https://llm.example/v1"
        );
        assert_eq!(
            resolve_base_url_with(
                |k| match k {
                    "ALEX_BASE_URL" => Some("https://alex.example/v1".to_string()),
                    "AUTOMAGIK_LLM_BASE_URL" => Some("https://llm.example/v1".to_string()),
                    _ => None,
                },
                Some(&primary),
            ),
            "https://alex.example/v1"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
