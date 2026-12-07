//! Fail-closed, pure-Rust self-updater (`alex update`).
//!
//! Supports:
//! - `alex update` (default): latest **stable** GitHub Release (`v*`)
//! - `alex update --edge`: latest rolling **`edge`** pre-release built from `main`
//! - `alex update --version <TAG>`: specific release tag (e.g. `v0.2.1`)
//! - `alex update --check [--json]`: strictly read-only version & asset check
//!
//! Security & reliability invariants:
//! 1. **Fail-closed SHA-256 verification:** refuses to touch disk if `SHA256SUMS.txt` is missing,
//!    lacks an entry for the target archive, or fails byte-for-byte SHA-256 verification.
//! 2. **Path-traversal guard:** extracts ONLY the expected binaries (`alex`, `alex-bench`, `alex-agentd`)
//!    by exact filename, rejecting any nested or traversal tar entries.
//! 3. **Atomic in-place replacement (zero `ETXTBSY`, never writes through symlinks):** stages each
//!    binary to a temporary file with mode `0755` + `sync_all()`, atomically `rename()`s into `<prefix>`,
//!    and refreshes the compatibility symlink `alex-harness -> alex`.

use std::collections::HashMap;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use flate2::read::GzDecoder;
use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderMap, HeaderValue, USER_AGENT};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::alex_llm::ALEX_USER_AGENT;

pub const DEFAULT_GITHUB_REPO: &str = "automagik-si/alex";
pub const DEFAULT_GITHUB_API_BASE: &str = "https://api.github.com";
pub const EMBEDDED_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const EMBEDDED_GIT_SHA: &str = env!("ALEX_GIT_SHA");
pub const RELEASE_BINS: &[&str] = &["alex", "alex-bench", "alex-agentd"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateChannel {
    Stable,
    Edge,
    Version(String),
}

impl UpdateChannel {
    pub fn label(&self) -> String {
        match self {
            Self::Stable => "stable".to_string(),
            Self::Edge => "edge".to_string(),
            Self::Version(v) => format!("version:{v}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct UpdateOptions {
    pub channel: UpdateChannel,
    pub check_only: bool,
    pub force: bool,
    pub prefix: Option<PathBuf>,
    pub repo_slug: String,
    pub api_base: String,
    pub target_override: Option<String>,
    pub current_version: String,
    pub current_git_sha: String,
}

impl Default for UpdateOptions {
    fn default() -> Self {
        let repo_slug = std::env::var("ALEX_GITHUB_REPO")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_GITHUB_REPO.to_string());
        Self {
            channel: UpdateChannel::Stable,
            check_only: false,
            force: false,
            prefix: None,
            repo_slug,
            api_base: DEFAULT_GITHUB_API_BASE.to_string(),
            target_override: None,
            current_version: EMBEDDED_VERSION.to_string(),
            current_git_sha: EMBEDDED_GIT_SHA.to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCheckResult {
    pub channel: String,
    pub repo: String,
    pub target: String,
    pub current_version: String,
    pub current_git_sha: String,
    pub latest_tag: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_commit_sha: Option<String>,
    pub asset_name: String,
    pub asset_url: String,
    pub checksums_url: String,
    pub update_available: bool,
    pub install_dir: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateOutcome {
    pub check: UpdateCheckResult,
    pub updated: bool,
    pub sha256: Option<String>,
    pub installed_binaries: Vec<String>,
    pub compat_symlink: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GhRelease {
    tag_name: String,
    #[serde(default)]
    target_commitish: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

#[derive(Debug, Deserialize)]
struct GhAsset {
    name: String,
    browser_download_url: String,
}

#[derive(Debug, Deserialize)]
struct GhGitRef {
    object: GhGitObject,
}

#[derive(Debug, Deserialize)]
struct GhGitObject {
    sha: String,
}

/// Detect the release target triple for the compiled OS & CPU architecture.
pub fn current_target_triple() -> Result<&'static str> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        Ok("x86_64-unknown-linux-gnu")
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        Ok("aarch64-unknown-linux-gnu")
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        Ok("aarch64-apple-darwin")
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        Ok("x86_64-apple-darwin")
    }
    #[cfg(not(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
    )))]
    {
        bail!(
            "prebuilt binaries are not supported on {}/{}",
            std::env::consts::OS,
            std::env::consts::ARCH
        )
    }
}

/// Resolve the target install directory:
/// 1. Explicit `--prefix`
/// 2. `$ALEX_INSTALL_DIR`
/// 3. Directory of the running `alex` executable (unless running from a Cargo `target/` checkout,
///    in which case fall back to `~/.local/bin` so dev checkouts aren't clobbered accidentally).
pub fn resolve_install_dir(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = explicit {
        return Ok(p.to_path_buf());
    }
    if let Some(env_dir) = std::env::var_os("ALEX_INSTALL_DIR") {
        let s = env_dir.to_string_lossy();
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        let parent_str = parent.to_string_lossy();
        let in_cargo_target = parent_str.ends_with("/target/release")
            || parent_str.ends_with("/target/debug")
            || parent_str.ends_with("\\target\\release")
            || parent_str.ends_with("\\target\\debug");
        if !in_cargo_target {
            return Ok(parent.to_path_buf());
        }
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| anyhow!("cannot determine install directory (pass --prefix DIR)"))?;
    Ok(home.join(".local").join("bin"))
}

/// Parse a semver tuple `(major, minor, patch)` from `"0.2.1"` or `"v0.2.1"`.
pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches('v');
    let core = trimmed.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Extract a 40-char hex git SHA mentioned in edge release notes (e.g. `` `main` commit `<sha>` ``).
pub fn extract_commit_sha_from_notes(body: &str) -> Option<String> {
    for token in body.split(|c: char| !c.is_ascii_hexdigit()) {
        if token.len() == 40 && token.chars().all(|c| c.is_ascii_hexdigit()) {
            return Some(token.to_ascii_lowercase());
        }
    }
    None
}

/// Parse `SHA256SUMS.txt` and look up the expected lowercase hex SHA-256 for `asset_name`.
pub fn lookup_sha256(sums_text: &str, asset_name: &str) -> Option<String> {
    for line in sums_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let hash = parts.next()?;
        let name = parts.next()?.trim_start_matches('*');
        if name == asset_name && hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    format!("{digest:x}")
}

fn build_http_client() -> Result<reqwest::Client> {
    crate::alex_llm::build_alex_http_client(Duration::from_secs(15), Duration::from_secs(120))
        .context("building Alex updater HTTP client")
}

fn api_headers(api_base: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(USER_AGENT, HeaderValue::from_static(ALEX_USER_AGENT));
    headers.insert(ACCEPT, HeaderValue::from_static("application/vnd.github+json"));
    if api_base == DEFAULT_GITHUB_API_BASE
        && let Some(token) = std::env::var("GH_TOKEN")
            .ok()
            .or_else(|| std::env::var("GITHUB_TOKEN").ok())
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
        && let Ok(val) = HeaderValue::from_str(&format!("Bearer {token}"))
    {
        headers.insert(AUTHORIZATION, val);
    }
    headers
}

fn download_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(USER_AGENT, HeaderValue::from_static(ALEX_USER_AGENT));
    headers
}

fn normalize_version_tag(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed == "edge" || trimmed.starts_with('v') {
        trimmed.to_string()
    } else {
        format!("v{trimmed}")
    }
}

/// Read-only check against GitHub Releases to inspect the latest version & target asset.
pub async fn check_for_update(opts: &UpdateOptions) -> Result<UpdateCheckResult> {
    let client = build_http_client()?;
    let target = match &opts.target_override {
        Some(t) => t.clone(),
        None => current_target_triple()?.to_string(),
    };
    let install_dir = resolve_install_dir(opts.prefix.as_deref())?;
    let api_base = opts.api_base.trim_end_matches('/');

    let release_url = match &opts.channel {
        UpdateChannel::Stable => format!("{api_base}/repos/{}/releases/latest", opts.repo_slug),
        UpdateChannel::Edge => format!("{api_base}/repos/{}/releases/tags/edge", opts.repo_slug),
        UpdateChannel::Version(tag) => {
            let norm = normalize_version_tag(tag);
            format!("{api_base}/repos/{}/releases/tags/{norm}", opts.repo_slug)
        }
    };

    let resp = client
        .get(&release_url)
        .headers(api_headers(api_base))
        .send()
        .await
        .with_context(|| format!("fetching release metadata from {release_url}"))?;
    let status = resp.status();
    let raw = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        bail!(
            "failed to query release metadata ({status}) at {release_url}: {}",
            raw.chars().take(240).collect::<String>()
        );
    }
    let release: GhRelease = serde_json::from_str(&raw).context("parsing GitHub release JSON")?;

    let primary_asset = format!("alex-{}-{target}.tar.gz", release.tag_name);
    let legacy_asset = format!("alex-harness-{}-{target}.tar.gz", release.tag_name);
    let asset = release
        .assets
        .iter()
        .find(|a| a.name == primary_asset)
        .or_else(|| release.assets.iter().find(|a| a.name == legacy_asset))
        .ok_or_else(|| {
            anyhow!(
                "no prebuilt archive for target `{target}` in release `{}` (expected `{primary_asset}`)",
                release.tag_name
            )
        })?;
    let checksums = release
        .assets
        .iter()
        .find(|a| a.name == "SHA256SUMS.txt")
        .ok_or_else(|| {
            anyhow!(
                "release `{}` is missing required `SHA256SUMS.txt` (fail-closed refusal)",
                release.tag_name
            )
        })?;

    let mut latest_commit_sha = release
        .body
        .as_deref()
        .and_then(extract_commit_sha_from_notes)
        .or_else(|| {
            let tc = release.target_commitish.trim();
            (tc.len() == 40 && tc.chars().all(|c| c.is_ascii_hexdigit())).then(|| tc.to_ascii_lowercase())
        });

    if matches!(opts.channel, UpdateChannel::Edge) && latest_commit_sha.is_none() {
        let ref_url = format!("{api_base}/repos/{}/git/ref/tags/edge", opts.repo_slug);
        if let Ok(r) = client.get(&ref_url).headers(api_headers(api_base)).send().await
            && r.status().is_success()
            && let Ok(parsed) = r.json_or_text().await
            && !parsed.object.sha.is_empty()
        {
            latest_commit_sha = Some(parsed.object.sha.to_ascii_lowercase());
        }
    }

    let update_available = match &opts.channel {
        UpdateChannel::Stable => match (parse_semver(&opts.current_version), parse_semver(&release.tag_name)) {
            (Some(cur), Some(lat)) => lat > cur,
            _ => release.tag_name.trim_start_matches('v') != opts.current_version.trim_start_matches('v'),
        },
        UpdateChannel::Edge => match &latest_commit_sha {
            Some(remote_sha) => {
                let local = opts.current_git_sha.trim().to_ascii_lowercase();
                local == "unknown" || !remote_sha.starts_with(&local) && !local.starts_with(remote_sha)
            }
            None => true,
        },
        UpdateChannel::Version(requested) => {
            let req_norm = normalize_version_tag(requested);
            req_norm.trim_start_matches('v') != opts.current_version.trim_start_matches('v')
        }
    };

    Ok(UpdateCheckResult {
        channel: opts.channel.label(),
        repo: opts.repo_slug.clone(),
        target,
        current_version: opts.current_version.clone(),
        current_git_sha: opts.current_git_sha.clone(),
        latest_tag: release.tag_name,
        latest_commit_sha,
        asset_name: asset.name.clone(),
        asset_url: asset.browser_download_url.clone(),
        checksums_url: checksums.browser_download_url.clone(),
        update_available,
        install_dir: install_dir.display().to_string(),
    })
}

trait ParseGhGitRef {
    async fn json_or_text(self) -> Result<GhGitRef>;
}

impl ParseGhGitRef for reqwest::Response {
    async fn json_or_text(self) -> Result<GhGitRef> {
        let txt = self.text().await?;
        Ok(serde_json::from_str(&txt)?)
    }
}

/// Download, verify SHA-256 fail-closed, extract safely, and atomically install `alex`,
/// `alex-bench`, `alex-agentd`, plus compatibility symlink `alex-harness -> alex`.
pub async fn run_update(opts: &UpdateOptions) -> Result<UpdateOutcome> {
    let check = check_for_update(opts).await?;
    if opts.check_only || (!check.update_available && !opts.force) {
        return Ok(UpdateOutcome {
            check,
            updated: false,
            sha256: None,
            installed_binaries: Vec::new(),
            compat_symlink: None,
        });
    }

    let client = build_http_client()?;

    // 1. Download SHA256SUMS.txt first (fail-closed if missing or malformed).
    let sums_resp = client
        .get(&check.checksums_url)
        .headers(download_headers())
        .send()
        .await
        .with_context(|| format!("downloading {}", check.checksums_url))?;
    if !sums_resp.status().is_success() {
        bail!(
            "failed to download SHA256SUMS.txt ({}) from {} (fail-closed refusal)",
            sums_resp.status(),
            check.checksums_url
        );
    }
    let sums_text = sums_resp.text().await.context("reading SHA256SUMS.txt")?;
    let expected_sha = lookup_sha256(&sums_text, &check.asset_name).ok_or_else(|| {
        anyhow!(
            "SHA256SUMS.txt does not contain a valid SHA-256 entry for `{}` (fail-closed refusal)",
            check.asset_name
        )
    })?;

    // 2. Download tarball and verify SHA-256 BEFORE touching disk.
    let asset_resp = client
        .get(&check.asset_url)
        .headers(download_headers())
        .send()
        .await
        .with_context(|| format!("downloading {}", check.asset_url))?;
    if !asset_resp.status().is_success() {
        bail!("failed to download {} ({})", check.asset_name, asset_resp.status());
    }
    let tarball_bytes = asset_resp.bytes().await.context("reading release tarball bytes")?;
    let actual_sha = sha256_hex(&tarball_bytes);
    if actual_sha != expected_sha {
        bail!(
            "SHA-256 mismatch for {} (expected {}, got {}) — aborting without modifying disk",
            check.asset_name,
            expected_sha,
            actual_sha
        );
    }

    // 3. Extract strictly expected binaries into memory first (rejects traversal & partial archives).
    let extracted = extract_release_binaries(&tarball_bytes)?;

    // 4. Atomically install binaries into `<install_dir>` with mode 0755 and refresh `alex-harness -> alex`.
    let install_dir = PathBuf::from(&check.install_dir);
    fs::create_dir_all(&install_dir)
        .with_context(|| format!("creating install directory {}", install_dir.display()))?;

    let mut installed_binaries = Vec::with_capacity(RELEASE_BINS.len());
    for bin_name in RELEASE_BINS {
        let Some(bytes) = extracted.get(*bin_name) else {
            if *bin_name == "alex" {
                bail!("expected required binary `alex` missing in verified archive");
            }
            continue;
        };
        let dst = install_dir.join(bin_name);
        atomic_install_executable(&dst, bytes)?;
        installed_binaries.push(dst.display().to_string());
    }

    let compat_symlink = install_compat_symlink(&install_dir)?;

    Ok(UpdateOutcome {
        check,
        updated: true,
        sha256: Some(actual_sha),
        installed_binaries,
        compat_symlink,
    })
}

fn extract_release_binaries(tarball_bytes: &[u8]) -> Result<HashMap<String, Vec<u8>>> {
    let gz = GzDecoder::new(Cursor::new(tarball_bytes));
    let mut archive = tar::Archive::new(gz);
    let mut found: HashMap<String, Vec<u8>> = HashMap::new();

    for entry in archive.entries().context("reading tar.gz entries")? {
        let mut entry = entry.context("reading tar entry")?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let raw_name = {
            let path = entry.path().context("reading tar entry path")?;
            // Security invariant: reject traversal / multi-component paths; accept only top-level binary names.
            let mut comps = path.components();
            let first = comps.next();
            let second = comps.next();
            if second.is_some() {
                continue;
            }
            let Some(std::path::Component::Normal(os_name)) = first else {
                continue;
            };
            os_name.to_string_lossy().into_owned()
        };
        let target_name = if raw_name == "alex-harness" { "alex" } else { raw_name.as_str() };
        if !RELEASE_BINS.contains(&target_name) {
            continue;
        }
        let mut buf = Vec::new();
        entry
            .read_to_end(&mut buf)
            .with_context(|| format!("extracting `{raw_name}` from archive"))?;
        if buf.is_empty() {
            bail!("archive entry `{raw_name}` is empty");
        }
        // Prefer canonical `alex` over legacy `alex-harness` if both ever appeared.
        if raw_name == "alex" || !found.contains_key(target_name) {
            found.insert(target_name.to_string(), buf);
        }
    }

    if !found.contains_key("alex") {
        bail!("release archive is missing required binary `alex`");
    }
    Ok(found)
}

fn atomic_install_executable(dst: &Path, bytes: &[u8]) -> Result<()> {
    let parent = dst.parent().ok_or_else(|| anyhow!("invalid destination {}", dst.display()))?;
    let file_name = dst.file_name().and_then(|n| n.to_str()).unwrap_or("alex");
    let tmp = parent.join(format!(".{file_name}.update.{}.tmp", std::process::id()));

    let write_res = (|| -> Result<()> {
        let mut f = open_executable_tmp(&tmp)?;
        f.write_all(bytes).with_context(|| format!("writing {}", tmp.display()))?;
        f.sync_all().with_context(|| format!("syncing {}", tmp.display()))?;
        set_mode_0755(&tmp)?;
        fs::rename(&tmp, dst).with_context(|| format!("replacing {}", dst.display()))?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

#[cfg(unix)]
fn open_executable_tmp(path: &Path) -> Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o755)
        .open(path)
        .with_context(|| format!("creating temp binary {}", path.display()))
}

#[cfg(not(unix))]
fn open_executable_tmp(path: &Path) -> Result<fs::File> {
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .with_context(|| format!("creating temp binary {}", path.display()))
}

#[cfg(unix)]
fn set_mode_0755(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
        .with_context(|| format!("chmod 0755 {}", path.display()))
}

#[cfg(not(unix))]
fn set_mode_0755(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn install_compat_symlink(install_dir: &Path) -> Result<Option<String>> {
    use std::os::unix::fs::symlink;
    let link_path = install_dir.join("alex-harness");
    let tmp_link = install_dir.join(format!(".alex-harness.link.{}.tmp", std::process::id()));
    let _ = fs::remove_file(&tmp_link);
    symlink("alex", &tmp_link).with_context(|| format!("creating compat symlink {}", tmp_link.display()))?;
    fs::rename(&tmp_link, &link_path).with_context(|| format!("updating compat symlink {}", link_path.display()))?;
    Ok(Some(link_path.display().to_string()))
}

#[cfg(not(unix))]
fn install_compat_symlink(_install_dir: &Path) -> Result<Option<String>> {
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use serde_json::json;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn make_mock_tarball(version_marker: &str) -> Vec<u8> {
        let enc = GzEncoder::new(Vec::new(), Compression::default());
        let mut tar = tar::Builder::new(enc);
        for bin in RELEASE_BINS {
            let content = format!("#!/bin/sh\necho \"{bin} {version_marker}\"\n");
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            tar.append_data(&mut header, bin, content.as_bytes()).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn semver_and_sha256_parsing_work_accurately() {
        assert_eq!(parse_semver("0.2.0"), Some((0, 2, 0)));
        assert_eq!(parse_semver("v0.10.1"), Some((0, 10, 1)));
        assert!(parse_semver("v0.10.0") > parse_semver("v0.2.9"));
        assert_eq!(parse_semver("edge"), None);

        let sums = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef  alex-v0.2.1-x86_64-unknown-linux-gnu.tar.gz\n";
        assert_eq!(
            lookup_sha256(sums, "alex-v0.2.1-x86_64-unknown-linux-gnu.tar.gz").as_deref(),
            Some("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef")
        );
        assert!(lookup_sha256(sums, "other.tar.gz").is_none());

        let notes = "Rolling build from `main` commit `0123456789abcdef0123456789abcdef01234567` (Linux + macOS)";
        assert_eq!(
            extract_commit_sha_from_notes(notes).as_deref(),
            Some("0123456789abcdef0123456789abcdef01234567")
        );
    }

    #[tokio::test]
    async fn stable_update_verifies_sha256_replaces_atomically_preserves_compat_symlink_and_skips_when_current() {
        let dir = std::env::temp_dir().join(format!("alex-updater-ok-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // Pre-existing older binary in prefix.
        fs::write(dir.join("alex"), b"old-binary").unwrap();

        let target = "x86_64-unknown-linux-gnu";
        let asset_name = format!("alex-v0.2.1-{target}.tar.gz");
        let tarball = make_mock_tarball("0.2.1");
        let sum = sha256_hex(&tarball);
        let sums_txt = format!("{sum}  {asset_name}\n");

        // Pre-bind to construct full URLs in release JSON.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        // Use a live route server and compute URL dynamically via a placeholder-free setup:
        let (base, hits) = {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let bound = listener.local_addr().unwrap();
            let base_url = format!("http://{bound}");
            let release_json = json!({
                "tag_name": "v0.2.1",
                "assets": [
                    { "name": asset_name, "browser_download_url": format!("{base_url}/dl/{asset_name}") },
                    { "name": "SHA256SUMS.txt", "browser_download_url": format!("{base_url}/dl/SHA256SUMS.txt") }
                ]
            })
            .to_string();
            let routes = vec![
                ("/repos/automagik-si/alex/releases/latest".to_string(), 200u16, "application/json".to_string(), release_json.into_bytes()),
                (format!("/dl/{asset_name}"), 200, "application/octet-stream".to_string(), tarball),
                ("/dl/SHA256SUMS.txt".to_string(), 200, "text/plain".to_string(), sums_txt.into_bytes()),
            ];
            let hits = Arc::new(Mutex::new(Vec::new()));
            let hits_c = Arc::clone(&hits);
            tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else { break };
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        continue;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/").to_string();
                    hits_c.lock().unwrap().push(path.clone());
                    let matched = routes.iter().find(|(p, _, _, _)| *p == path);
                    let (status, ct, body): (u16, &str, &[u8]) = match matched {
                        Some((_, st, ct, body)) => (*st, ct.as_str(), body.as_slice()),
                        None => (404, "text/plain", b"not found"),
                    };
                    let reason = if status == 200 { "OK" } else { "Not Found" };
                    let hdr = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(body).await;
                }
            });
            let _ = addr;
            (base_url, hits)
        };

        // 1. --check must NOT touch disk or download tarball!
        let check_opts = UpdateOptions {
            channel: UpdateChannel::Stable,
            check_only: true,
            force: false,
            prefix: Some(dir.clone()),
            repo_slug: "automagik-si/alex".into(),
            api_base: base.clone(),
            target_override: Some(target.into()),
            current_version: "0.2.0".into(),
            current_git_sha: "aaaaaaa".into(),
        };
        let chk = run_update(&check_opts).await.unwrap();
        assert!(!chk.updated);
        assert!(chk.check.update_available);
        assert_eq!(fs::read(dir.join("alex")).unwrap(), b"old-binary");

        // 2. Real update downloads, verifies SHA-256, replaces all 3 bins, creates alex-harness -> alex symlink!
        let mut apply_opts = check_opts.clone();
        apply_opts.check_only = false;
        let out = run_update(&apply_opts).await.unwrap();
        assert!(out.updated);
        assert_eq!(out.sha256.as_deref(), Some(sum.as_str()));
        assert_eq!(out.installed_binaries.len(), 3);
        assert!(String::from_utf8_lossy(&fs::read(dir.join("alex")).unwrap()).contains("alex 0.2.1"));
        assert!(String::from_utf8_lossy(&fs::read(dir.join("alex-bench")).unwrap()).contains("alex-bench 0.2.1"));
        assert!(String::from_utf8_lossy(&fs::read(dir.join("alex-agentd")).unwrap()).contains("alex-agentd 0.2.1"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join("alex")).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
            assert_eq!(fs::read_link(dir.join("alex-harness")).unwrap(), PathBuf::from("alex"));
        }

        // 3. Running again when current_version == 0.2.1 skips download completely!
        let hits_before = hits.lock().unwrap().len();
        apply_opts.current_version = "0.2.1".into();
        let skip = run_update(&apply_opts).await.unwrap();
        assert!(!skip.updated);
        assert!(!skip.check.update_available);
        assert_eq!(hits.lock().unwrap().len(), hits_before + 1, "must only hit release metadata API when up-to-date");

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn checksum_mismatch_fails_closed_without_touching_disk() {
        let dir = std::env::temp_dir().join(format!("alex-updater-badsha-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("alex"), b"original-untouched").unwrap();

        let target = "aarch64-apple-darwin";
        let asset_name = format!("alex-edge-{target}.tar.gz");
        let tarball = make_mock_tarball("edge-bad");
        let bad_sums = format!("0000000000000000000000000000000000000000000000000000000000000000  {asset_name}\n");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bound = listener.local_addr().unwrap();
        let base = format!("http://{bound}");
        let release_json = json!({
            "tag_name": "edge",
            "body": "Rolling build from `main` commit `ffffffffffffffffffffffffffffffffffffffff`",
            "assets": [
                { "name": asset_name, "browser_download_url": format!("{base}/dl/{asset_name}") },
                { "name": "SHA256SUMS.txt", "browser_download_url": format!("{base}/dl/SHA256SUMS.txt") }
            ]
        })
        .to_string();
        let routes = vec![
            ("/repos/automagik-si/alex/releases/tags/edge".to_string(), 200u16, "application/json".to_string(), release_json.into_bytes()),
            (format!("/dl/{asset_name}"), 200, "application/octet-stream".to_string(), tarball),
            ("/dl/SHA256SUMS.txt".to_string(), 200, "text/plain".to_string(), bad_sums.into_bytes()),
        ];
        tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((mut sock, _)) = listener.accept().await else { break };
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/").to_string();
                let matched = routes.iter().find(|(p, _, _, _)| *p == path);
                let (status, ct, body): (u16, &str, &[u8]) = match matched {
                    Some((_, st, ct, body)) => (*st, ct.as_str(), body.as_slice()),
                    None => (404, "text/plain", b"not found"),
                };
                let hdr = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(body).await;
            }
        });

        let opts = UpdateOptions {
            channel: UpdateChannel::Edge,
            check_only: false,
            force: false,
            prefix: Some(dir.clone()),
            repo_slug: "automagik-si/alex".into(),
            api_base: base,
            target_override: Some(target.into()),
            current_version: "0.2.0".into(),
            current_git_sha: "1111111111111111111111111111111111111111".into(),
        };
        let err = run_update(&opts).await.expect_err("must fail closed on SHA-256 mismatch");
        assert!(format!("{err:#}").contains("SHA-256 mismatch"), "{err:#}");
        assert_eq!(fs::read(dir.join("alex")).unwrap(), b"original-untouched");
        assert!(!dir.join("alex-bench").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_release_binaries_accepts_core_only_alex_tarball() {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut tar = tar::Builder::new(&mut enc);
            let data = b"#!/bin/sh\necho alex 0.5.0\n";
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            tar.append_data(&mut header, "alex", &data[..]).unwrap();
            tar.finish().unwrap();
        }
        let tarball = enc.finish().unwrap();
        let found = extract_release_binaries(&tarball).expect("core-only tarball must succeed");
        assert!(found.contains_key("alex"));
        assert_eq!(found.len(), 1);
    }
}
