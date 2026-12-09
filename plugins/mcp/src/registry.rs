//! Zero-config Ask-to-Pair MCP server registry (`~/.alex/mcp/servers.json`, mode `0600`)
//! and well-known connector directory.
//!
//! Security & Arca Living Box hygiene:
//! - Stores auth references (`auth_env` or `/run/arca-secrets/<name>`) rather than raw tokens
//!   whenever possible, keeping exported Arca `/data` volumes secret-free.
//! - Refuses mutations fail-closed when `ALEX_PLUGINS_LOCKED=1` (Fractal CX / locked Arca).

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use alex_agentd::auth::{alex_home_dir, is_plugins_locked, load_arca_secret};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TransportConfig {
    StreamableHttp {
        url: String,
        #[serde(default = "default_true")]
        allow_stateless: bool,
        /// Optional env var holding a Bearer token (never persisted as raw secret).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth_env: Option<String>,
        /// Optional `/run/arca-secrets/<name>` secret filename.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        arca_secret: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        headers: BTreeMap<String, String>,
        /// Optional map of HTTP header name -> environment variable holding the header value
        /// (keeps raw credentials out of `~/.alex/mcp/servers.json`).
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        env_headers: BTreeMap<String, String>,
    },
    /// Legacy MCP 2024-11-05 HTTP+SSE transport (`GET /sse` -> `event: endpoint` -> `POST`).
    Sse {
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth_env: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        arca_secret: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        headers: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        env_headers: BTreeMap<String, String>,
    },
    Stdio {
        command: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        env: BTreeMap<String, String>,
    },
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedServer {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub transport: TransportConfig,
    #[serde(default)]
    pub official: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PairedRegistry {
    #[serde(default)]
    pub servers: BTreeMap<String, PairedServer>,
}

/// Well-known connectors Alex can pair conversationally by name without manual JSON config.
#[derive(Debug, Clone, Copy)]
pub struct WellKnownConnector {
    pub name: &'static str,
    pub description: &'static str,
    pub default_url: Option<&'static str>,
    pub default_cmd: Option<&'static str>,
    pub default_args: &'static [&'static str],
    pub default_auth_env: Option<&'static str>,
    pub official: bool,
}

pub const WELL_KNOWN_CONNECTORS: &[WellKnownConnector] = &[
    WellKnownConnector {
        name: "linear",
        description: "Linear issue tracking, cycles & projects",
        default_url: Some("https://mcp.linear.app/mcp"),
        default_cmd: None,
        default_args: &[],
        default_auth_env: Some("LINEAR_API_KEY"),
        official: true,
    },
    WellKnownConnector {
        name: "github",
        description: "GitHub repositories, PRs, issues & actions",
        default_url: Some("https://api.githubcopilot.com/mcp/"),
        default_cmd: None,
        default_args: &[],
        default_auth_env: Some("GITHUB_TOKEN"),
        official: true,
    },
    WellKnownConnector {
        name: "notion",
        description: "Notion pages, databases & workspace search",
        default_url: Some("https://mcp.notion.com/mcp"),
        default_cmd: None,
        default_args: &[],
        default_auth_env: Some("NOTION_TOKEN"),
        official: true,
    },
    WellKnownConnector {
        name: "arca",
        description: "Local or remote Arca node control & sandbox management",
        default_url: None,
        default_cmd: Some("arca"),
        default_args: &["link", "serve"],
        default_auth_env: None,
        official: true,
    },
];

pub fn lookup_well_known(name: &str) -> Option<&'static WellKnownConnector> {
    let key = normalize_server_name(name);
    WELL_KNOWN_CONNECTORS.iter().find(|c| c.name == key)
}

pub fn normalize_server_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.trim().chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() || lower == '-' || lower == '_' {
            out.push(lower);
        } else if (lower.is_whitespace() || lower == '.') && !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

pub fn mcp_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("ALEX_MCP_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(d);
    }
    alex_home_dir()
        .unwrap_or_else(|| PathBuf::from(".alex"))
        .join("mcp")
}

pub fn servers_file_path() -> PathBuf {
    mcp_dir().join("servers.json")
}

pub fn catalog_cache_path() -> PathBuf {
    if let Some(d) = std::env::var_os("ALEX_CACHE_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(d).join("mcp-catalog.json");
    }
    alex_home_dir()
        .unwrap_or_else(|| PathBuf::from(".alex"))
        .join("cache")
        .join("mcp-catalog.json")
}

impl PairedRegistry {
    pub fn load_from(path: &Path) -> Result<Self> {
        if !path.is_file() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let reg: Self = serde_json::from_str(&raw).with_context(|| format!("parsing {}", path.display()))?;
        Ok(reg)
    }

    pub fn save_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        let payload = serde_json::to_string_pretty(self)? + "\n";
        let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(payload.as_bytes())?;
            f.sync_all()?;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        }
        #[cfg(not(unix))]
        {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp)?;
            f.write_all(payload.as_bytes())?;
            f.sync_all()?;
        }
        fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
        Ok(())
    }
}

pub fn ensure_pairing_allowed() -> Result<()> {
    if is_plugins_locked() {
        bail!("MCP pairing/unpairing is disabled in locked environments (ALEX_PLUGINS_LOCKED=1)");
    }
    Ok(())
}

/// Resolve an ephemeral Bearer token from env var or read-only Arca tmpfs (`/run/arca-secrets/*`).
pub fn resolve_bearer_token(auth_env: Option<&str>, arca_secret: Option<&str>) -> Option<String> {
    if let Some(var) = auth_env.map(str::trim).filter(|s| !s.is_empty())
        && let Ok(v) = std::env::var(var)
        && !v.trim().is_empty()
    {
        return Some(v.trim().to_string());
    }
    if let Some(sec) = arca_secret.map(str::trim).filter(|s| !s.is_empty())
        && let Some((val, _)) = load_arca_secret(&[sec])
    {
        return Some(val);
    }
    None
}

/// Merge literal HTTP headers with env-referenced headers (`env_headers: Header-Name -> ENV_VAR`).
pub fn resolve_http_headers(
    headers: &BTreeMap<String, String>,
    env_headers: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>> {
    let mut resolved = headers.clone();
    for (header_name, env_var) in env_headers {
        let var = env_var.trim();
        if var.is_empty() {
            bail!("empty environment variable name for MCP HTTP header `{header_name}`");
        }
        let val = std::env::var(var).with_context(|| {
            format!("missing environment variable `{var}` for MCP HTTP header `{header_name}`")
        })?;
        if val.contains('\r') || val.contains('\n') {
            bail!("MCP HTTP header `{header_name}` resolved from `{var}` must not contain newlines");
        }
        resolved.insert(header_name.clone(), val);
    }
    Ok(resolved)
}
