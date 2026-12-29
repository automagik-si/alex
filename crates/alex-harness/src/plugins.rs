//! Monorepo plugin registry, Ed25519/SHA-256 verified auto-unlock, and KV-safe capability index (RFC 0001 §6).
//!
//! Core stays completely free of plugin crates (`rmcp`, audio, microVM, etc.).
//! Plugins are standalone executables (`~/.alex/plugins/alex-<name>`) discovered via:
//! 1. `~/.alex/plugins/alex-<name>` (`$ALEX_PLUGINS_DIR` or `$ALEX_HOME/plugins`)
//! 2. Sibling next to the current `alex` binary (seamless local dev & pre-baked Arca images)
//! 3. `PATH` fallback (`alex-<name>`)

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use alex_agentd::alex_llm::build_alex_http_client;
use alex_agentd::auth::{alex_home_dir, is_plugins_locked};
use anyhow::{Context, Result, anyhow, bail};
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Official Automagik release signing public keys (32-byte Ed25519 keys, hex-encoded).
/// Populated automatically at release build time via `ALEX_BUILTIN_PLUGIN_PUBKEY_HEX`
/// (derived from `secrets.ALEX_PLUGIN_SIGNING_KEY_PEM` in `.github/workflows/release.yml`),
/// plus any statically pinned rotation keys here and runtime overrides via `ALEX_PLUGIN_PUBKEY_HEX`.
pub const OFFICIAL_RELEASE_PUBKEYS_HEX: &[&str] = &[
    // Official Automagik v0.5.0+ Ed25519 release signing public key (private key stored solely
    // in GitHub Actions secret `ALEX_PLUGIN_SIGNING_KEY_PEM`).
    "ae73b07a86b79f5da3d8a13f446e6ab001a5337697fa1c5fce6d4e37a2c05368",
];
pub const COMPILE_TIME_PLUGIN_PUBKEYS_HEX: Option<&str> = option_env!("ALEX_BUILTIN_PLUGIN_PUBKEY_HEX");

pub const DEFAULT_PLUGIN_RELEASE_BASE: &str =
    "https://github.com/automagik-si/alex/releases/latest/download";

/// Metadata for an official monorepo plugin in `plugins/`.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct OfficialPluginSpec {
    pub name: &'static str,
    pub binary: &'static str,
    pub summary: &'static str,
    pub subcommands: &'static [&'static str],
    /// True while the subcommands still have a transitional built-in implementation in Core.
    pub builtin_transition: bool,
}

pub const OFFICIAL_PLUGINS: &[OfficialPluginSpec] = &[
    OfficialPluginSpec {
        name: "mcp",
        binary: "alex-mcp",
        summary: "Zero-config Ask-to-Pair external tools & MCP servers (rmcp 3.x, KV-safe partial disclosure)",
        subcommands: &["mcp"],
        builtin_transition: false,
    },
    OfficialPluginSpec {
        name: "sandbox",
        binary: "alex-sandbox",
        summary: "Two-tier sandbox: 0ms OS guardrails + Arca-compatible portable microVM Living Boxes",
        subcommands: &["sandbox"],
        builtin_transition: false,
    },
    OfficialPluginSpec {
        name: "serve",
        binary: "alex-serve",
        summary: "Persistent daemon / app-server + Coworker & Fractal CX multi-session hosting",
        subcommands: &["serve", "daemon", "app-server"],
        builtin_transition: false,
    },
    OfficialPluginSpec {
        name: "bridges",
        binary: "alex-bridges",
        summary: "Local compatibility proxies for official external CLIs (codex, claude)",
        subcommands: &["bridges", "codex", "claude"],
        builtin_transition: false,
    },
    OfficialPluginSpec {
        name: "voice",
        binary: "alex-voice",
        summary: "Live mic/speaker audio, AEC, Realtime voice + async disposable `task` delegation",
        subcommands: &["voice"],
        builtin_transition: false,
    },
    OfficialPluginSpec {
        name: "bench",
        binary: "alex-bench",
        summary: "Unified Alex-Bench scientific evaluator (eval_http, voice_realtime, harbor_tb4)",
        subcommands: &["bench"],
        builtin_transition: false,
    },
    OfficialPluginSpec {
        name: "workflow",
        binary: "alex-workflow",
        summary: "Dynamic semi-deterministic 6-primitive JS workflows (embedded QuickJS-NG, zero external runtime)",
        subcommands: &["workflow", "workflows"],
        builtin_transition: false,
    },
    OfficialPluginSpec {
        name: "dataguard",
        binary: "alex-dataguard",
        summary: "Invisible PII/secret DataGuard & composable System-1 Lego wave pipeline (RFC 0003)",
        subcommands: &["dataguard", "guard", "system1"],
        builtin_transition: false,
    },
    OfficialPluginSpec {
        name: "simworld",
        binary: "alex-simworld",
        summary: "Pluggable 5-method JSON-RPC WorldProvider Gym, offline shadow-replay & Evolution v1 CLI (RFC 0004)",
        subcommands: &["simworld"],
        builtin_transition: false,
    },
    OfficialPluginSpec {
        name: "vault",
        binary: "alex-vault",
        summary: "Sovereign Post-Quantum secret vault & agent broker (alex-pqc-v1: FIPS 203/204/205, AES-256-GCM-SIV Merkle manifest)",
        subcommands: &["vault"],
        builtin_transition: false,
    },
];

/// Official plugins that Alex releases do not include yet: they run only from a local build.
const UNPUBLISHED_PLUGINS: &[&str] = &["vault"];

impl OfficialPluginSpec {
    /// True when Alex releases include this plugin, so it can be downloaded.
    pub fn is_published(&self) -> bool {
        !UNPUBLISHED_PLUGINS.contains(&self.name)
    }
}

pub fn lookup_official_plugin(name_or_cmd: &str) -> Option<&'static OfficialPluginSpec> {
    let key = name_or_cmd.trim().to_ascii_lowercase();
    OFFICIAL_PLUGINS
        .iter()
        .find(|p| p.name == key || p.subcommands.contains(&key.as_str()))
}

/// Validate a plugin name strictly (`[a-z0-9][a-z0-9_-]{0,31}`): blocks path traversal & shell meta.
pub fn is_safe_plugin_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
}

/// Unified plugins directory: `$ALEX_PLUGINS_DIR`, else `~/.alex/plugins` (`$ALEX_HOME/plugins`).
pub fn plugins_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("ALEX_PLUGINS_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(d);
    }
    alex_home_dir()
        .unwrap_or_else(|| PathBuf::from(".alex"))
        .join("plugins")
}

/// Path to the cached MCP tool catalog written by `plugins/mcp/` (`~/.alex/cache/mcp-catalog.json`).
pub fn mcp_catalog_cache_path() -> PathBuf {
    if let Some(d) = std::env::var_os("ALEX_CACHE_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(d).join("mcp-catalog.json");
    }
    alex_home_dir()
        .unwrap_or_else(|| PathBuf::from(".alex"))
        .join("cache")
        .join("mcp-catalog.json")
}

/// Path to the paired MCP server registry (`~/.alex/mcp/servers.json` or `$ALEX_MCP_DIR/servers.json`).
pub fn mcp_servers_file_path() -> PathBuf {
    if let Some(d) = std::env::var_os("ALEX_MCP_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(d).join("servers.json");
    }
    alex_home_dir()
        .unwrap_or_else(|| PathBuf::from(".alex"))
        .join("mcp")
        .join("servers.json")
}

/// Resolve an installed plugin executable `alex-<name>`:
/// 1. `~/.alex/plugins/alex-<name>`
/// 2. Sibling executable next to the running `alex` binary (local dev builds / pre-baked Arca images)
/// 3. `PATH` lookup
pub fn resolve_plugin_binary(name: &str) -> Option<PathBuf> {
    resolve_plugin_binary_in(&plugins_dir(), name)
}

pub fn resolve_plugin_binary_in(dir: &Path, name: &str) -> Option<PathBuf> {
    if !is_safe_plugin_name(name) {
        return None;
    }
    let bin_name = format!("alex-{name}{}", std::env::consts::EXE_SUFFIX);

    let in_plugins = dir.join(&bin_name);
    if is_executable_file(&in_plugins) {
        return Some(in_plugins);
    }

    if let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        let sibling = exe_dir.join(&bin_name);
        if is_executable_file(&sibling) {
            return Some(sibling);
        }
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        for entry in std::env::split_paths(&path_var) {
            let candidate = entry.join(&bin_name);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Status row reported by `alex plugins list [--json]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginStatusEntry {
    pub name: String,
    pub binary: String,
    pub summary: String,
    pub official: bool,
    pub installed: bool,
    /// False when the plugin is neither installed nor included in Alex releases.
    #[serde(default)]
    pub available: bool,
    pub path: Option<String>,
    pub builtin_transition: bool,
}

pub fn list_plugins_status() -> Vec<PluginStatusEntry> {
    list_plugins_status_in(&plugins_dir())
}

pub fn list_plugins_status_in(dir: &Path) -> Vec<PluginStatusEntry> {
    let mut entries = Vec::new();
    let mut seen = BTreeMap::<String, ()>::new();
    for spec in OFFICIAL_PLUGINS {
        let resolved = resolve_plugin_binary_in(dir, spec.name);
        seen.insert(spec.name.to_string(), ());
        entries.push(PluginStatusEntry {
            name: spec.name.to_string(),
            binary: spec.binary.to_string(),
            summary: spec.summary.to_string(),
            official: true,
            installed: resolved.is_some(),
            available: resolved.is_some() || spec.is_published(),
            path: resolved.map(|p| p.display().to_string()),
            builtin_transition: spec.builtin_transition,
        });
    }
    // Discover any third-party plugins installed directly in `~/.alex/plugins/alex-<name>`.
    if let Ok(rd) = fs::read_dir(dir) {
        let mut custom = Vec::new();
        for entry in rd.flatten() {
            let p = entry.path();
            if !is_executable_file(&p) {
                continue;
            }
            let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let trimmed = fname.strip_suffix(std::env::consts::EXE_SUFFIX).unwrap_or(fname);
            let Some(plugin_name) = trimmed.strip_prefix("alex-") else {
                continue;
            };
            if is_safe_plugin_name(plugin_name) && !seen.contains_key(plugin_name) {
                custom.push((plugin_name.to_string(), fname.to_string(), p));
            }
        }
        custom.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, binary, p) in custom {
            entries.push(PluginStatusEntry {
                name,
                binary,
                summary: "Installed third-party plugin".to_string(),
                official: false,
                installed: true,
                available: true,
                path: Some(p.display().to_string()),
                builtin_transition: false,
            });
        }
    }
    entries
}

/// Remove a locally installed plugin from `~/.alex/plugins/alex-<name>`.
pub fn remove_plugin_in(dir: &Path, name: &str) -> Result<(PathBuf, bool)> {
    if !is_safe_plugin_name(name) {
        bail!("invalid plugin name `{name}` (expected lowercase letters, digits, '-' or '_')");
    }
    let path = dir.join(format!("alex-{name}{}", std::env::consts::EXE_SUFFIX));
    if path.is_file() {
        fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
        Ok((path, true))
    } else {
        Ok((path, false))
    }
}

/// Cached MCP catalog summary read directly from disk (<0.2ms, zero subprocess spawn).
#[derive(Debug, Clone, Deserialize)]
struct CachedCatalogFile {
    #[serde(default)]
    servers: BTreeMap<String, CachedServerSummary>,
}

#[derive(Debug, Clone, Deserialize)]
struct CachedServerSummary {
    #[serde(default)]
    description: String,
    #[serde(default)]
    tools: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize)]
struct PairedServersFile {
    #[serde(default)]
    servers: BTreeMap<String, PairedServerSummary>,
}

#[derive(Debug, Clone, Deserialize)]
struct PairedServerSummary {
    #[serde(default)]
    description: String,
}

/// Build the compact ~100–150 token `<available_capabilities>` block for Turn-1 user context.
///
/// Prefix-cache invariant:
/// - Lives strictly in the first user message (never mutating `message[0]` or `tools[]`).
/// - Returns `None` when `ALEX_PLUGINS_LOCKED=1` AND no MCP servers are paired (zero tokens in
///   locked Meeseeks / benchmark containers).
pub fn format_available_capabilities_index(
    plugins_root: &Path,
    mcp_cache_path: &Path,
    plugins_locked: bool,
) -> Option<String> {
    format_available_capabilities_index_with_servers(plugins_root, mcp_cache_path, None, plugins_locked)
}

/// Same as `format_available_capabilities_index`, also surfacing servers registered in
/// `~/.alex/mcp/servers.json` whose catalog has not been cached yet (lazy discovery via `tool_search`).
pub fn format_available_capabilities_index_with_servers(
    plugins_root: &Path,
    mcp_cache_path: &Path,
    mcp_servers_path: Option<&Path>,
    plugins_locked: bool,
) -> Option<String> {
    let mut paired_lines = Vec::new();
    let mut seen_servers = BTreeMap::<String, ()>::new();
    if let Ok(raw) = fs::read_to_string(mcp_cache_path)
        && let Ok(cat) = serde_json::from_str::<CachedCatalogFile>(&raw)
    {
        for (server, info) in cat.servers {
            seen_servers.insert(server.clone(), ());
            let desc = info.description.trim();
            if desc.is_empty() {
                paired_lines.push(format!("- `{server}` ({} tools — use `tool_search`)", info.tools.len()));
            } else {
                paired_lines.push(format!(
                    "- `{server}` ({} tools): {} (use `tool_search`)",
                    info.tools.len(),
                    desc.chars().take(90).collect::<String>()
                ));
            }
        }
    }
    if let Some(servers_path) = mcp_servers_path
        && let Ok(raw) = fs::read_to_string(servers_path)
        && let Ok(reg) = serde_json::from_str::<PairedServersFile>(&raw)
    {
        for (server, info) in reg.servers {
            if seen_servers.contains_key(&server) {
                continue;
            }
            let desc = info.description.trim();
            if desc.is_empty() {
                paired_lines.push(format!("- `{server}` (paired MCP server — use `tool_search`)"));
            } else {
                paired_lines.push(format!(
                    "- `{server}`: {} (use `tool_search`)",
                    desc.chars().take(90).collect::<String>()
                ));
            }
        }
    }

    if plugins_locked && paired_lines.is_empty() {
        return None;
    }

    let mut out = Vec::new();
    out.push("<available_capabilities>".to_string());
    if !paired_lines.is_empty() {
        out.push("Paired external tools (discover schemas via `tool_search`, execute via `tool_call`):".to_string());
        out.extend(paired_lines);
    }
    if !plugins_locked {
        out.push("Unlockable official plugins (auto-unlock via `unlock_plugin`, or pair any external MCP tool by asking):".to_string());
        for p in OFFICIAL_PLUGINS {
            let installed = resolve_plugin_binary_in(plugins_root, p.name).is_some();
            if !installed && !p.is_published() {
                continue;
            }
            let state = if installed {
                "unlocked"
            } else if p.builtin_transition {
                "built-in"
            } else {
                "unlockable"
            };
            out.push(format!("- `{}` [{}]: {}", p.name, state, p.summary));
        }
    }
    out.push("</available_capabilities>".to_string());
    Some(out.join("\n"))
}

/// True when the agent loop should expose the static KV-preserving capability meta-tools
/// (`unlock_plugin`, `tool_search`, `tool_call`).
pub fn has_paired_mcp_tools(mcp_cache_path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(mcp_cache_path) else {
        return false;
    };
    let Ok(cat) = serde_json::from_str::<CachedCatalogFile>(&raw) else {
        return false;
    };
    !cat.servers.is_empty()
}

/// True when either the MCP tool catalog cache OR `~/.alex/mcp/servers.json` contains a paired server.
pub fn has_paired_mcp_servers(mcp_cache_path: &Path, mcp_servers_path: &Path) -> bool {
    if has_paired_mcp_tools(mcp_cache_path) {
        return true;
    }
    let Ok(raw) = fs::read_to_string(mcp_servers_path) else {
        return false;
    };
    let Ok(reg) = serde_json::from_str::<PairedServersFile>(&raw) else {
        return false;
    };
    !reg.servers.is_empty()
}

/// Verify an Ed25519 signature (`sig_bytes`, 64 bytes raw or 128-char hex) over `message`
/// against one or more 32-byte Ed25519 public keys (hex-encoded). Fail-closed!
pub fn verify_ed25519_signature(
    message: &[u8],
    sig_raw_or_hex: &[u8],
    pubkeys_hex: &[String],
) -> Result<()> {
    if pubkeys_hex.is_empty() {
        bail!("no trusted Ed25519 release public key configured (fail-closed refusal)");
    }
    let sig_bytes = decode_fixed_raw_or_hex(sig_raw_or_hex, 64)
        .context("invalid Ed25519 signature encoding (expected 64 raw bytes or 128 hex chars)")?;

    for pk_hex in pubkeys_hex {
        let Ok(pk_bytes) = decode_hex_bytes(pk_hex.trim()) else {
            continue;
        };
        if pk_bytes.len() != 32 {
            continue;
        }
        let key = UnparsedPublicKey::new(&ED25519, &pk_bytes);
        if key.verify(message, &sig_bytes).is_ok() {
            return Ok(());
        }
    }
    bail!("Ed25519 signature verification failed against all trusted release keys (fail-closed)")
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Parse `<64-hex>  <filename>` lines from `SHA256SUMS.txt` and return the expected hash for `asset_name`.
pub fn lookup_sha256_in_sums(sums_text: &str, asset_name: &str) -> Option<String> {
    for line in sums_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let hash = parts.next()?;
        let name = parts.next()?.trim_start_matches('*');
        if name == asset_name && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn decode_fixed_raw_or_hex(input: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    if input.len() == expected_len {
        return Ok(input.to_vec());
    }
    let s = std::str::from_utf8(input).context("signature is neither raw bytes nor UTF-8 hex")?;
    let decoded = decode_hex_bytes(s.trim())?;
    if decoded.len() != expected_len {
        bail!("expected {expected_len} bytes, got {}", decoded.len());
    }
    Ok(decoded)
}

fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        bail!("odd-length hex string");
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => bail!("invalid hex byte 0x{b:02x}"),
    }
}

#[derive(Debug, Clone)]
pub struct UnlockOptions {
    pub plugins_dir: PathBuf,
    pub release_base_url: String,
    pub target_triple: String,
    pub trusted_pubkeys_hex: Vec<String>,
    pub plugins_locked: bool,
}

impl Default for UnlockOptions {
    fn default() -> Self {
        let mut keys: Vec<String> = OFFICIAL_RELEASE_PUBKEYS_HEX
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        if let Some(baked) = COMPILE_TIME_PLUGIN_PUBKEYS_HEX {
            for k in baked.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if !keys.iter().any(|existing| existing.eq_ignore_ascii_case(k)) {
                    keys.push(k.to_string());
                }
            }
        }
        if let Ok(extra) = std::env::var("ALEX_PLUGIN_PUBKEY_HEX") {
            for k in extra.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if !keys.iter().any(|existing| existing.eq_ignore_ascii_case(k)) {
                    keys.push(k.to_string());
                }
            }
        }
        let release_base_url = std::env::var("ALEX_PLUGINS_BASE_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_PLUGIN_RELEASE_BASE.to_string());
        Self {
            plugins_dir: plugins_dir(),
            release_base_url,
            target_triple: current_target_triple().to_string(),
            trusted_pubkeys_hex: keys,
            plugins_locked: is_plugins_locked(),
        }
    }
}

pub fn current_target_triple() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => "x86_64-unknown-linux-musl",
        ("linux", "aarch64") => "aarch64-unknown-linux-gnu",
        ("macos", "aarch64") => "aarch64-apple-darwin",
        ("macos", "x86_64") => "x86_64-apple-darwin",
        _ => "x86_64-unknown-linux-musl",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnlockOutcome {
    AlreadyInstalled(PathBuf),
    Unlocked { path: PathBuf, sha256: String, bytes: usize },
}

/// Ensure an official plugin is installed locally; if missing, download, verify Ed25519 + SHA-256
/// fail-closed, and atomically install mode `0755` into `~/.alex/plugins/alex-<name>`.
pub async fn ensure_official_plugin_unlocked(name: &str, opts: &UnlockOptions) -> Result<UnlockOutcome> {
    if !is_safe_plugin_name(name) {
        bail!("invalid plugin name `{name}`");
    }
    let Some(spec) = lookup_official_plugin(name) else {
        bail!("`{name}` is not in the official signed plugin catalog");
    };
    if let Some(existing) = resolve_plugin_binary_in(&opts.plugins_dir, spec.name) {
        return Ok(UnlockOutcome::AlreadyInstalled(existing));
    }
    if !spec.is_published() {
        bail!("`{}` is not available yet: Alex releases do not include it", spec.name);
    }
    if opts.plugins_locked {
        bail!(
            "cannot unlock `{}`: runtime plugin downloads are disabled (ALEX_PLUGINS_LOCKED=1)",
            spec.name
        );
    }
    if opts.trusted_pubkeys_hex.is_empty() {
        bail!(
            "cannot download `{}`: no trusted Ed25519 release public key is configured (fail-closed). \
             Install locally with `cargo build --release --bin {}` into `~/.alex/plugins/`, or set `ALEX_PLUGIN_PUBKEY_HEX` once release signing is provisioned.",
            spec.name,
            spec.binary
        );
    }

    let base = opts.release_base_url.trim_end_matches('/');
    let asset_name = format!(
        "alex-{}-{}{}",
        spec.name,
        opts.target_triple,
        std::env::consts::EXE_SUFFIX
    );
    let client = build_alex_http_client(Duration::from_secs(10), Duration::from_secs(60))?;

    let sums_url = format!("{base}/SHA256SUMS.txt");
    let sig_url = format!("{base}/SHA256SUMS.sig");
    let bin_url = format!("{base}/{asset_name}");

    let sums_resp = client.get(&sums_url).send().await.with_context(|| format!("GET {sums_url}"))?;
    if !sums_resp.status().is_success() {
        bail!(
            "official plugin `{}` release manifest unavailable (HTTP {} at {sums_url}); build locally with `cargo build --release --bin {}`",
            spec.name,
            sums_resp.status(),
            spec.binary
        );
    }
    let sums_bytes = sums_resp.bytes().await.context("reading SHA256SUMS.txt")?;

    let sig_resp = client.get(&sig_url).send().await.with_context(|| format!("GET {sig_url}"))?;
    if !sig_resp.status().is_success() {
        bail!(
            "missing Ed25519 signature `SHA256SUMS.sig` (HTTP {} at {sig_url}) — fail-closed refusal",
            sig_resp.status()
        );
    }
    let sig_bytes = sig_resp.bytes().await.context("reading SHA256SUMS.sig")?;
    verify_ed25519_signature(&sums_bytes, &sig_bytes, &opts.trusted_pubkeys_hex)?;

    let sums_text = std::str::from_utf8(&sums_bytes).context("SHA256SUMS.txt is not valid UTF-8")?;
    let expected_sha = lookup_sha256_in_sums(sums_text, &asset_name)
        .ok_or_else(|| anyhow!("asset `{asset_name}` missing from signed SHA256SUMS.txt"))?;

    let bin_resp = client.get(&bin_url).send().await.with_context(|| format!("GET {bin_url}"))?;
    if !bin_resp.status().is_success() {
        bail!("failed to download `{asset_name}` (HTTP {} at {bin_url})", bin_resp.status());
    }
    let bin_bytes = bin_resp.bytes().await.context("reading plugin binary")?;
    if bin_bytes.is_empty() {
        bail!("downloaded plugin `{asset_name}` is empty");
    }
    let actual_sha = sha256_hex(&bin_bytes);
    if actual_sha != expected_sha {
        bail!(
            "SHA-256 mismatch for `{asset_name}`: expected {expected_sha}, got {actual_sha} (fail-closed)"
        );
    }

    fs::create_dir_all(&opts.plugins_dir)
        .with_context(|| format!("creating {}", opts.plugins_dir.display()))?;
    let dst = opts
        .plugins_dir
        .join(format!("alex-{}{}", spec.name, std::env::consts::EXE_SUFFIX));
    atomic_install_plugin(&dst, &bin_bytes)?;
    Ok(UnlockOutcome::Unlocked {
        path: dst,
        sha256: actual_sha,
        bytes: bin_bytes.len(),
    })
}

fn atomic_install_plugin(dst: &Path, bytes: &[u8]) -> Result<()> {
    let parent = dst.parent().ok_or_else(|| anyhow!("invalid plugin path {}", dst.display()))?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".plugin.tmp.{}.{seq}", std::process::id()));
    let write_res = (|| -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o755)
                .open(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))?;
        }
        #[cfg(not(unix))]
        {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, dst)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

/// Run an installed plugin binary inheriting stdio (direct CLI passthrough: `alex <plugin> <args...>`).
///
/// On Unix, replaces the current `alex` process image in-place via `exec()` so parent supervisors
/// (such as DSH, Arca, systemd, or terminals) deliver `SIGTERM`/`SIGINT`/stdin-EOF/TTY signals
/// directly to the plugin with zero wrapper process and identical PID.
pub async fn run_plugin_passthrough(bin: &Path, args: &[String]) -> Result<i32> {
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::process::CommandExt;
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
        let mut cmd = std::process::Command::new(bin);
        cmd.args(args);
        if let Some(home) = alex_home_dir() {
            cmd.env("ALEX_HOME", home);
        }
        cmd.env("ALEX_PLUGINS_DIR", plugins_dir());
        let err = cmd.exec();
        Err(anyhow::Error::new(err)).with_context(|| format!("exec plugin {}", bin.display()))
    }
    #[cfg(not(unix))]
    {
        let mut cmd = tokio::process::Command::new(bin);
        cmd.args(args)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        if let Some(home) = alex_home_dir() {
            cmd.env("ALEX_HOME", home);
        }
        cmd.env("ALEX_PLUGINS_DIR", plugins_dir());
        let status = cmd
            .status()
            .await
            .with_context(|| format!("executing plugin {}", bin.display()))?;
        Ok(status.code().unwrap_or(1))
    }
}

/// Run a plugin command capturing stdout/stderr with a hard timeout (used by Core meta-tools).
pub async fn run_plugin_capture(
    bin: &Path,
    args: &[String],
    timeout: Duration,
) -> Result<(i32, String, String)> {
    let mut cmd = tokio::process::Command::new(bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(home) = alex_home_dir() {
        cmd.env("ALEX_HOME", home);
    }
    cmd.env("ALEX_PLUGINS_DIR", plugins_dir());

    let output = tokio::time::timeout(timeout, cmd.output())
        .await
        .map_err(|_| anyhow!("plugin `{}` timed out after {}s", bin.display(), timeout.as_secs()))?
        .with_context(|| format!("spawning plugin {}", bin.display()))?;
    let code = output.status.code().unwrap_or(1);
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    Ok((code, stdout, stderr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn hex_encode(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    #[test]
    fn plugin_name_validation_rejects_traversal_and_shell_chars() {
        assert!(is_safe_plugin_name("mcp"));
        assert!(is_safe_plugin_name("sandbox-v2"));
        assert!(is_safe_plugin_name("voice_1"));
        assert!(!is_safe_plugin_name(""));
        assert!(!is_safe_plugin_name("../evil"));
        assert!(!is_safe_plugin_name("a/b"));
        assert!(!is_safe_plugin_name("UPPER"));
        assert!(!is_safe_plugin_name("-leading"));
        assert!(!is_safe_plugin_name("bad;cmd"));
    }

    #[test]
    fn ed25519_verification_succeeds_on_valid_sig_and_fails_closed_on_tamper() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_hex = hex_encode(kp.public_key().as_ref());

        let msg = b"deadbeef  alex-mcp-x86_64-unknown-linux-musl\n";
        let sig = kp.sign(msg);
        assert!(verify_ed25519_signature(msg, sig.as_ref(), std::slice::from_ref(&pub_hex)).is_ok());
        assert!(verify_ed25519_signature(msg, hex_encode(sig.as_ref()).as_bytes(), std::slice::from_ref(&pub_hex)).is_ok());

        // Tampered message fails closed!
        assert!(verify_ed25519_signature(b"tampered", sig.as_ref(), std::slice::from_ref(&pub_hex)).is_err());
        // Missing trusted keys fails closed!
        assert!(verify_ed25519_signature(msg, sig.as_ref(), &[]).is_err());

        // Built-in official release public key(s) must be valid 32-byte lowercase Ed25519 hex.
        assert!(!OFFICIAL_RELEASE_PUBKEYS_HEX.is_empty());
        for key in OFFICIAL_RELEASE_PUBKEYS_HEX {
            assert_eq!(key.len(), 64, "official Ed25519 pubkey must be 64 hex chars");
            assert!(key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
            assert_eq!(decode_hex_bytes(key).expect("valid 32-byte pubkey").len(), 32);
        }
    }

    #[test]
    fn capabilities_index_is_empty_when_locked_without_paired_tools_and_lists_cached_servers() {
        let dir = std::env::temp_dir().join(format!("alex-plug-idx-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cache = dir.join("mcp-catalog.json");

        assert!(format_available_capabilities_index(&dir, &cache, true).is_none());

        let unlocked = format_available_capabilities_index(&dir, &cache, false).expect("index");
        assert!(unlocked.contains("<available_capabilities>"));
        assert!(unlocked.contains("`mcp`"));
        assert!(unlocked.contains("`sandbox`"));
        assert!(!unlocked.contains("`vault`"), "vault cannot be unlocked yet");

        fs::write(
            &cache,
            r#"{"servers":{"linear":{"description":"Issue tracking","tools":[{"name":"list_issues"}]}}}"#,
        )
        .unwrap();
        let locked_with_paired = format_available_capabilities_index(&dir, &cache, true).expect("paired");
        assert!(locked_with_paired.contains("`linear` (1 tools)"));
        assert!(!locked_with_paired.contains("Unlockable official plugins"));

        // Paired server present only in servers.json (not yet cached in mcp-catalog.json) is still surfaced!
        let servers = dir.join("servers.json");
        fs::write(
            &servers,
            r#"{"servers":{"linear":{"description":"Duplicate"},"claims":{"description":"Harbor MCP server (sse)"}}}"#,
        )
        .unwrap();
        assert!(has_paired_mcp_servers(&dir.join("missing-cache.json"), &servers));
        let with_servers =
            format_available_capabilities_index_with_servers(&dir, &cache, Some(&servers), true)
                .expect("paired with servers");
        assert!(with_servers.contains("`linear` (1 tools)"));
        assert!(with_servers.contains("`claims`: Harbor MCP server (sse) (use `tool_search`)"));
        assert_eq!(with_servers.matches("`linear`").count(), 1, "cached server must not duplicate");

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn signed_plugin_auto_unlock_verifies_ed25519_and_sha256_and_respects_lock() {
        let dir = std::env::temp_dir().join(format!("alex-plug-unlock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_hex = hex_encode(kp.public_key().as_ref());

        let payload = b"#!/bin/sh\necho '{\"ok\":true}'\n";
        let asset_name = "alex-sandbox-test-triple";
        let sums = format!("{}  {asset_name}\n", sha256_hex(payload));
        let sig = kp.sign(sums.as_bytes()).as_ref().to_vec();

        // 1. Locked environment refuses download fail-closed.
        let locked_opts = UnlockOptions {
            plugins_dir: dir.clone(),
            release_base_url: "http://127.0.0.1:1".into(),
            target_triple: "test-triple".into(),
            trusted_pubkeys_hex: vec![pub_hex.clone()],
            plugins_locked: true,
        };
        let err = ensure_official_plugin_unlocked("sandbox", &locked_opts)
            .await
            .expect_err("must fail closed when locked");
        assert!(format!("{err:#}").contains("ALEX_PLUGINS_LOCKED"));

        // 2. Live mock server serves signed SHA256SUMS.txt + SHA256SUMS.sig + binary.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let sums_b = sums.into_bytes();
        let sig_b = sig.clone();
        let bin_b = payload.to_vec();
        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((mut s, _)) = listener.accept().await else { break };
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/");
                let (code, body): (u16, &[u8]) = match path {
                    "/SHA256SUMS.txt" => (200, &sums_b),
                    "/SHA256SUMS.sig" => (200, &sig_b),
                    "/alex-sandbox-test-triple" => (200, &bin_b),
                    _ => (404, b"not found"),
                };
                let hdr = format!(
                    "HTTP/1.1 {code} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(hdr.as_bytes()).await;
                let _ = s.write_all(body).await;
                let _ = s.shutdown().await;
            }
        });

        let opts = UnlockOptions {
            plugins_dir: dir.clone(),
            release_base_url: format!("http://{addr}"),
            target_triple: "test-triple".into(),
            trusted_pubkeys_hex: vec![pub_hex],
            plugins_locked: false,
        };
        let outcome = ensure_official_plugin_unlocked("sandbox", &opts).await.expect("unlock");
        match outcome {
            UnlockOutcome::Unlocked { path, bytes, .. } => {
                assert_eq!(bytes, payload.len());
                assert!(is_executable_file(&path));
            }
            other => panic!("expected Unlocked, got {other:?}"),
        }
        // Second call resolves locally immediately with zero network!
        let second = ensure_official_plugin_unlocked("sandbox", &opts).await.expect("cached");
        assert!(matches!(second, UnlockOutcome::AlreadyInstalled(_)));

        let (_, removed) = remove_plugin_in(&dir, "sandbox").unwrap();
        assert!(removed);

        let _ = server.await;
        let _ = fs::remove_dir_all(&dir);
    }
}
