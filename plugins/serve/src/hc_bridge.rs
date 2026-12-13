//! RFC 0007 §3.5 `herdr-core` (`hc`) digest-verified installer, isolated daemon runtime,
//! framed `hc connect` client, and `WSS /_alex/jobs/terminal/:id` inspector bridge.
//!
//! Wire parity with `herdr-core` generation 1 framed protocol:
//! - Line 0: JSON-RPC `hello` (`{"framed":true,"generation":1}`) -> JSON-RPC reply line
//! - Subsequent frames: 9-byte little-endian header `[i32 channel][u8 kind][i32 length]` + payload
//!   - `kind = 0`: DATA (channel 0 = JSON-RPC calls/replies, channel > 0 = terminal bytes)
//!   - `kind = 1`: CREDIT (4-byte little-endian `u32` bytes consumed)
//!   - `kind = 2`: CLOSE (detach stream without killing the underlying terminal)
//!   - `kind = 3`: RESIZE (4-byte little-endian `[u16 cols][u16 rows]`)
//!   - `kind = 4`: FOCUS
//!
//! Security & lifecycle invariants:
//! - Installer verifies exact SHA-256 digest of the `.tar.gz` before `tar` ever touches it.
//! - Isolated socket under `<alex_dir>/runtime/daemon/hc.sock` (never touches host user `hc`).
//! - WebSocket inspector defaults to `observe: true` (read-only watch); explicit `take_over`
//!   enables input/resize; closing the inspector detaches cleanly while the terminal keeps running.
//! - Sign-in terminals (`auth_mode = true`) attach with `history: 0` so OAuth codes never replay
//!   or persist into traces/jobs.

use std::collections::HashMap;
use std::fs;
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::Role;

use crate::identity_repo::{AlexVolumeLayout, ensure_confined_dir, ensure_dir_nofollow};

pub const HC_PINNED_VERSION: &str = "0.1.23";
pub const HC_DEFAULT_RELEASES_URL: &str = "https://releases.herdr.dev";
pub const MAX_HC_DOWNLOAD_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_HC_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_INSPECTOR_HISTORY_LINES: u32 = 1000;
pub const DEFAULT_COLS: u16 = 120;
pub const DEFAULT_ROWS: u16 = 36;

pub const FRAME_KIND_DATA: u8 = 0;
pub const FRAME_KIND_CREDIT: u8 = 1;
pub const FRAME_KIND_CLOSE: u8 = 2;
pub const FRAME_KIND_RESIZE: u8 = 3;
pub const FRAME_KIND_FOCUS: u8 = 4;

#[derive(Debug, Clone, Copy)]
pub struct PinnedHcArtifact {
    pub target: &'static str,
    pub rel_path: &'static str,
    pub sha256: &'static str,
}

/// Pinned `herdr-core` `0.1.23` release artifacts & SHA-256 digests (`releases.herdr.dev`).
pub const PINNED_HC_ARTIFACTS: &[PinnedHcArtifact] = &[
    PinnedHcArtifact {
        target: "linux-x86_64",
        rel_path: "core/0.1.23/herdr-core-linux-x86_64.tar.gz",
        sha256: "c2779a183d8dae5183e08a3492b7fcb24e95d5da26386428365a884a9c02066d",
    },
    PinnedHcArtifact {
        target: "linux-aarch64",
        rel_path: "core/0.1.23/herdr-core-linux-aarch64.tar.gz",
        sha256: "7ea2d4a3ed1d5b8b93331f72666aabf6e219dc73c1791a84ab4ff4a6ef93483d",
    },
    PinnedHcArtifact {
        target: "macos-aarch64",
        rel_path: "core/0.1.23/herdr-core-macos-aarch64.tar.gz",
        sha256: "42627cb9328d181b80aaa82f64e4f404fd7df12f9f8c723269d7208d5ea76d09",
    },
    PinnedHcArtifact {
        target: "macos-x86_64",
        rel_path: "core/0.1.23/herdr-core-macos-x86_64.tar.gz",
        sha256: "e0fb56a1ed6209bfff082ad78344e2b5847fbe3122db55df355d5bbb4c2a8e33",
    },
];

pub fn host_hc_target() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Some("linux-x86_64"),
        ("linux", "aarch64") => Some("linux-aarch64"),
        ("macos", "aarch64") => Some("macos-aarch64"),
        ("macos", "x86_64") => Some("macos-x86_64"),
        _ => None,
    }
}

pub fn pinned_artifact_for_target(target: &str) -> Option<PinnedHcArtifact> {
    PINNED_HC_ARTIFACTS.iter().copied().find(|a| a.target == target)
}

/// Encode one framed `herdr-core` message (`[i32 channel_le][u8 kind][i32 len_le][payload]`).
pub fn encode_hc_frame(channel: u32, kind: u8, payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > MAX_HC_FRAME_BYTES {
        bail!("hc frame payload exceeds {MAX_HC_FRAME_BYTES} byte limit");
    }
    let ch = i32::try_from(channel).context("hc channel overflows i32")?;
    let len = i32::try_from(payload.len()).context("hc payload length overflows i32")?;
    let mut out = Vec::with_capacity(9 + payload.len());
    out.extend_from_slice(&ch.to_le_bytes());
    out.push(kind);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decode one 9-byte little-endian `herdr-core` frame header `(channel, kind, length)`.
pub fn decode_hc_header(hdr: &[u8; 9]) -> Result<(u32, u8, usize)> {
    let ch = i32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let kind = hdr[4];
    let len = i32::from_le_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]);
    if ch < 0 {
        bail!("invalid negative hc channel {ch}");
    }
    if len < 0 || (len as usize) > MAX_HC_FRAME_BYTES {
        bail!("invalid hc frame length {len}");
    }
    Ok((ch as u32, kind, len as usize))
}

/// Digest-verified installer for `herdr-core` (`hc`) into `<alex_dir>/runtime/tools/`.
#[derive(Debug, Clone)]
pub struct HcInstaller {
    pub releases_base_url: String,
    pub override_sha256: Option<String>,
}

impl Default for HcInstaller {
    fn default() -> Self {
        let releases_base_url = std::env::var("HERDR_RELEASES_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| HC_DEFAULT_RELEASES_URL.to_string());
        Self {
            releases_base_url,
            override_sha256: None,
        }
    }
}

impl HcInstaller {
    /// Ensure a working `herdr-core` (`hc`) binary is installed under `<alex_dir>/runtime/tools/`.
    /// Reuses an existing valid binary in `runtime/tools/` (never re-downloads unnecessarily).
    pub async fn ensure_installed(&self, layout: &AlexVolumeLayout) -> Result<PathBuf> {
        ensure_dir_nofollow(&layout.root, None)?;
        ensure_confined_dir(&layout.root, &["runtime"], None)?;
        ensure_confined_dir(&layout.root, &["runtime", "tools"], None)?;

        let core_path = layout.tools_dir.join("herdr-core");
        if verify_existing_hc_binary(&core_path).await {
            return Ok(core_path);
        }

        let target = host_hc_target().context("unsupported host OS/arch for herdr-core")?;
        let artifact = pinned_artifact_for_target(target)
            .with_context(|| format!("no pinned herdr-core artifact for `{target}`"))?;
        let expected_sha = self
            .override_sha256
            .as_deref()
            .unwrap_or(artifact.sha256);

        let url = build_verified_release_url(&self.releases_base_url, artifact.rel_path)?;
        self.download_verify_and_install(&url, expected_sha, &layout.tools_dir)
            .await
    }

    pub async fn download_verify_and_install(
        &self,
        url: &str,
        expected_sha256: &str,
        tools_dir: &Path,
    ) -> Result<PathBuf> {
        if expected_sha256.len() != 64 || !expected_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("invalid expected sha256 digest for herdr-core");
        }
        alex_agentd::alex_llm::install_pq_provider();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(120))
            .build()
            .context("building reqwest client for herdr-core download")?;
        let mut resp = client
            .get(url)
            .send()
            .await
            .with_context(|| format!("downloading herdr-core from {url}"))?;
        if !resp.status().is_success() {
            bail!("herdr-core download returned HTTP {}", resp.status());
        }

        let mut tarball = Vec::new();
        while let Some(chunk) = resp.chunk().await.context("reading herdr-core archive chunk")? {
            if tarball.len().saturating_add(chunk.len()) > MAX_HC_DOWNLOAD_BYTES {
                bail!("herdr-core archive exceeds {MAX_HC_DOWNLOAD_BYTES} byte limit");
            }
            tarball.extend_from_slice(&chunk);
        }

        let actual_sha = sha256_hex(&tarball);
        if !constant_time_eq_str(&actual_sha, &expected_sha256.to_ascii_lowercase()) {
            bail!(
                "herdr-core SHA-256 mismatch (expected {expected_sha256}, got {actual_sha}); refusing unpack"
            );
        }

        install_verified_tarball_bytes(&tarball, tools_dir).await
    }
}

fn build_verified_release_url(base: &str, rel_path: &str) -> Result<String> {
    let trimmed = base.trim().trim_end_matches('/');
    if trimmed.contains('@')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        bail!("HERDR_RELEASES_URL contains forbidden characters");
    }
    let is_https = trimmed.starts_with("https://");
    let is_loopback_http = trimmed.starts_with("http://127.0.0.1:")
        || trimmed == "http://127.0.0.1"
        || trimmed.starts_with("http://[::1]:");
    if !is_https && !is_loopback_http {
        bail!("HERDR_RELEASES_URL must use https:// (or loopback http://127.0.0.1 for local tests)");
    }
    Ok(format!("{trimmed}/{rel_path}"))
}

async fn verify_existing_hc_binary(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    let out = Command::new(path)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await;
    matches!(out, Ok(o) if o.status.success() && String::from_utf8_lossy(&o.stdout).starts_with("hc "))
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn install_verified_tarball_bytes(tarball: &[u8], tools_dir: &Path) -> Result<PathBuf> {
    ensure_dir_nofollow(tools_dir, None)?;
    let stage_dir = tools_dir.join(format!(".hc-stage-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&stage_dir).with_context(|| format!("creating hc staging dir {}", stage_dir.display()))?;
    #[cfg(unix)]
    fs::set_permissions(&stage_dir, fs::Permissions::from_mode(0o700))?;
    let _guard = TempDirGuard(stage_dir.clone());

    let archive_path = stage_dir.join("herdr-core.tar.gz");
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&archive_path)?;
        f.write_all(tarball)?;
        f.sync_all()?;
    }

    // Extract ONLY `herdr-core` with ownership/permission stripping so malicious archive modes cannot survive.
    let tar_out = Command::new("tar")
        .args(["-xzf"])
        .arg(&archive_path)
        .args(["-C"])
        .arg(&stage_dir)
        .args(["--no-same-owner", "--no-same-permissions", "herdr-core"])
        .stdin(Stdio::null())
        .output()
        .await
        .context("running tar to unpack verified herdr-core archive")?;
    if !tar_out.status.success() {
        bail!(
            "tar extraction of herdr-core failed: {}",
            String::from_utf8_lossy(&tar_out.stderr).trim()
        );
    }

    let extracted = stage_dir.join("herdr-core");
    let meta = fs::symlink_metadata(&extracted).context("inspecting extracted herdr-core")?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!("extracted herdr-core is not a regular file");
    }
    #[cfg(unix)]
    fs::set_permissions(&extracted, fs::Permissions::from_mode(0o755))?;

    // Smoke-check extracted binary before moving it into place.
    let ver = Command::new(&extracted)
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .await
        .context("running extracted herdr-core --version")?;
    if !ver.status.success() || !String::from_utf8_lossy(&ver.stdout).starts_with("hc ") {
        bail!(
            "extracted herdr-core failed version smoke check: {}",
            String::from_utf8_lossy(&ver.stderr).trim()
        );
    }

    let final_core = tools_dir.join("herdr-core");
    let final_hc = tools_dir.join("hc");
    if final_core.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink()) {
        bail!("refusing to overwrite symlink at {}", final_core.display());
    }
    if final_hc.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink()) {
        bail!("refusing to overwrite symlink at {}", final_hc.display());
    }

    // Stage an atomic sibling copy for `hc` so both `herdr-core` and `hc` resolve cleanly on PATH.
    let hc_tmp = stage_dir.join("hc.bin");
    fs::copy(&extracted, &hc_tmp).context("copying herdr-core -> hc")?;
    #[cfg(unix)]
    fs::set_permissions(&hc_tmp, fs::Permissions::from_mode(0o755))?;

    fs::rename(&extracted, &final_core).context("installing herdr-core atomically")?;
    fs::rename(&hc_tmp, &final_hc).context("installing hc atomically")?;
    Ok(final_core)
}

/// Isolated `herdr-core` runtime scoped strictly to one `/alex` volume (`runtime/daemon/hc.sock`).
#[derive(Debug, Clone)]
pub struct HcRuntime {
    pub layout: AlexVolumeLayout,
    pub installer: HcInstaller,
    server_lock: Arc<Mutex<()>>,
}

impl HcRuntime {
    pub fn new(layout: AlexVolumeLayout) -> Self {
        Self {
            layout,
            installer: HcInstaller::default(),
            server_lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn socket_path(&self) -> PathBuf {
        self.layout.daemon_dir.join("hc.sock")
    }

    pub fn state_dir(&self) -> PathBuf {
        self.layout.daemon_dir.join("hc-state")
    }

    pub fn config_dir(&self) -> PathBuf {
        self.layout.daemon_dir.join("hc-config")
    }

    /// Resolve a usable `herdr-core` binary: prefers `<alex_dir>/runtime/tools/herdr-core`,
    /// falling back to `HERDR_HC` / system `hc` if already present before triggering download.
    pub async fn resolve_bin_no_download(&self) -> Option<PathBuf> {
        let local = self.layout.tools_dir.join("herdr-core");
        if verify_existing_hc_binary(&local).await {
            return Some(local);
        }
        let local_hc = self.layout.tools_dir.join("hc");
        if verify_existing_hc_binary(&local_hc).await {
            return Some(local_hc);
        }
        if let Ok(env_bin) = std::env::var("HERDR_HC") {
            let p = PathBuf::from(env_bin.trim());
            if verify_existing_hc_binary(&p).await {
                return Some(p);
            }
        }
        // Check PATH for preinstalled `hc` (e.g. host dev or container with preinstalled hc).
        if let Some(path_var) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let candidate = dir.join("hc");
                if verify_existing_hc_binary(&candidate).await {
                    return Some(candidate);
                }
            }
        }
        None
    }

    pub async fn ensure_binary(&self) -> Result<PathBuf> {
        if let Some(bin) = self.resolve_bin_no_download().await {
            return Ok(bin);
        }
        self.installer.ensure_installed(&self.layout).await
    }

    fn apply_isolated_env(&self, cmd: &mut Command) {
        cmd.env("HC_SOCKET", self.socket_path())
            .env("XDG_STATE_HOME", self.state_dir())
            .env("XDG_CONFIG_HOME", self.config_dir());
    }

    /// Ensure this volume's isolated `herdr-core` server is running on `<alex_dir>/runtime/daemon/hc.sock`.
    pub async fn ensure_server_running(&self) -> Result<PathBuf> {
        let _guard = self.server_lock.lock().await;
        let bin = self.ensure_binary().await?;
        ensure_confined_dir(&self.layout.root, &["runtime", "daemon"], Some(0o700))?;
        ensure_confined_dir(&self.layout.root, &["runtime", "daemon", "hc-state"], Some(0o700))?;
        ensure_confined_dir(&self.layout.root, &["runtime", "daemon", "hc-config"], Some(0o700))?;

        let mut status_cmd = Command::new(&bin);
        status_cmd
            .args(["server", "status", "--json"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        self.apply_isolated_env(&mut status_cmd);
        if let Ok(st) = status_cmd.status().await
            && st.success()
        {
            return Ok(bin);
        }

        let mut start_cmd = Command::new(&bin);
        start_cmd
            .args(["server", "start"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        self.apply_isolated_env(&mut start_cmd);
        let out = start_cmd.output().await.context("starting isolated herdr-core server")?;
        if !out.status.success() {
            bail!(
                "herdr-core server start failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(bin)
    }

    pub async fn stop_server(&self) -> Result<()> {
        let Some(bin) = self.resolve_bin_no_download().await else {
            return Ok(());
        };
        let mut stop_cmd = Command::new(&bin);
        stop_cmd
            .args(["server", "stop"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        self.apply_isolated_env(&mut stop_cmd);
        let _ = stop_cmd.status().await;
        Ok(())
    }

    /// Open a framed `hc connect` connection to this volume's isolated `herdr-core` server.
    pub async fn connect_framed(&self) -> Result<HcFramedClient> {
        let bin = self.ensure_server_running().await?;
        HcFramedClient::connect(&bin, &self.socket_path(), &self.state_dir(), &self.config_dir()).await
    }

    /// Spawn a live PTY terminal inside the isolated `herdr-core` server and return its address (e.g. `t1`).
    pub async fn spawn_terminal(
        &self,
        argv: &[String],
        cwd: &Path,
        env_vars: &HashMap<String, String>,
        labels: &HashMap<String, String>,
        keep: bool,
    ) -> Result<String> {
        let mut client = self.connect_framed().await?;
        let params = json!({
            "argv": argv,
            "cwd": cwd.to_string_lossy(),
            "env": env_vars,
            "labels": labels,
            "keep": keep,
            "no_notify": true,
        });
        let result = client.call("terminal.run", params).await?;
        client.close().await;
        let addr = result
            .get("address")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .context("herdr-core terminal.run response missing address")?;
        Ok(addr.to_string())
    }

    pub async fn kill_terminal(&self, terminal_id: &str) -> Result<()> {
        let mut client = self.connect_framed().await?;
        let res = client.call("terminal.kill", json!({ "terminal": terminal_id })).await;
        client.close().await;
        res.map(|_| ())
    }
}

/// Live framed `hc connect` client speaking generation 1 binary framing over stdin/stdout.
pub struct HcFramedClient {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
    early_frames: HashMap<u32, Vec<(u8, Vec<u8>)>>,
}

impl HcFramedClient {
    pub async fn connect(
        bin: &Path,
        socket_path: &Path,
        state_dir: &Path,
        config_dir: &Path,
    ) -> Result<Self> {
        let mut child = Command::new(bin)
            .arg("connect")
            .env("HC_SOCKET", socket_path)
            .env("XDG_STATE_HOME", state_dir)
            .env("XDG_CONFIG_HOME", config_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("spawning `{} connect`", bin.display()))?;

        let mut stdin = child.stdin.take().context("missing hc connect stdin")?;
        let stdout_raw = child.stdout.take().context("missing hc connect stdout")?;
        let mut stdout = BufReader::new(stdout_raw);

        let hello_line = format!(
            "{}\n",
            json!({
                "jsonrpc": "2.0",
                "id": 0,
                "method": "hello",
                "params": { "framed": true, "generation": 1 }
            })
        );
        stdin.write_all(hello_line.as_bytes()).await?;
        stdin.flush().await?;

        let mut reply_line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(10), stdout.read_line(&mut reply_line))
            .await
            .context("timed out waiting for herdr-core hello")??;
        if n == 0 {
            bail!("herdr-core closed connection before hello");
        }
        let reply: Value = serde_json::from_str(reply_line.trim()).context("parsing herdr-core hello JSON")?;
        if let Some(err) = reply.get("error") {
            bail!("herdr-core refused hello: {err}");
        }
        let result = reply.get("result").context("herdr-core hello missing result")?;
        if result.get("framed").and_then(Value::as_bool) != Some(true)
            || result.get("generation").and_then(Value::as_u64) != Some(1)
        {
            bail!("herdr-core does not speak framed protocol generation 1");
        }

        Ok(Self {
            child,
            stdin,
            stdout,
            next_id: 1,
            early_frames: HashMap::new(),
        })
    }

    pub async fn write_frame(&mut self, channel: u32, kind: u8, payload: &[u8]) -> Result<()> {
        let encoded = encode_hc_frame(channel, kind, payload)?;
        self.stdin.write_all(&encoded).await?;
        self.stdin.flush().await?;
        Ok(())
    }

    pub async fn read_frame(&mut self) -> Result<(u32, u8, Vec<u8>)> {
        let mut hdr = [0u8; 9];
        self.stdout.read_exact(&mut hdr).await.context("reading hc frame header")?;
        let (ch, kind, len) = decode_hc_header(&hdr)?;
        let mut payload = vec![0u8; len];
        if len > 0 {
            self.stdout.read_exact(&mut payload).await.context("reading hc frame payload")?;
        }
        Ok((ch, kind, payload))
    }

    /// Issue a JSON-RPC call over channel 0 and buffer any early attach frames that arrive
    /// concurrently before the channel 0 reply.
    pub async fn call(&mut self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let req = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }))?;
        self.write_frame(0, FRAME_KIND_DATA, &req).await?;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                bail!("herdr-core call `{method}` timed out");
            }
            let (ch, kind, payload) = tokio::time::timeout(remaining, self.read_frame())
                .await
                .with_context(|| format!("herdr-core call `{method}` timed out"))??;
            if ch == 0 && kind == FRAME_KIND_DATA {
                let msg: Value = serde_json::from_slice(&payload).context("parsing hc channel 0 JSON")?;
                if msg.get("id").and_then(Value::as_u64) == Some(id) {
                    if let Some(err) = msg.get("error") {
                        let m = err
                            .get("message")
                            .and_then(Value::as_str)
                            .unwrap_or("herdr-core refused call");
                        bail!("herdr-core `{method}` error: {m}");
                    }
                    return Ok(msg.get("result").cloned().unwrap_or(Value::Null));
                }
            } else if ch > 0 {
                // Buffer early frames that raced the attach response (bounded to 64 frames/channel).
                let entry = self.early_frames.entry(ch).or_default();
                if entry.len() < 64 {
                    entry.push((kind, payload));
                }
            }
        }
    }

    pub async fn attach(
        &mut self,
        terminal: &str,
        cols: u16,
        rows: u16,
        history: u32,
        observe: bool,
    ) -> Result<(u32, Vec<(u8, Vec<u8>)>)> {
        let res = self
            .call(
                "terminal.attach",
                json!({
                    "terminal": terminal,
                    "cols": cols,
                    "rows": rows,
                    "history": history,
                    "observe": observe,
                    "resize_notifications": true,
                }),
            )
            .await?;
        let ch = res
            .get("channel")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .context("terminal.attach response missing channel")?;
        let early = self.early_frames.remove(&ch).unwrap_or_default();
        Ok((ch, early))
    }

    pub async fn send_credit(&mut self, channel: u32, bytes: usize) -> Result<()> {
        if bytes == 0 {
            return Ok(());
        }
        let n = u32::try_from(bytes).unwrap_or(u32::MAX);
        self.write_frame(channel, FRAME_KIND_CREDIT, &n.to_le_bytes()).await
    }

    pub async fn send_input(&mut self, channel: u32, data: &[u8]) -> Result<()> {
        self.write_frame(channel, FRAME_KIND_DATA, data).await
    }

    pub async fn send_resize(&mut self, channel: u32, cols: u16, rows: u16) -> Result<()> {
        let mut payload = [0u8; 4];
        payload[0..2].copy_from_slice(&cols.to_le_bytes());
        payload[2..4].copy_from_slice(&rows.to_le_bytes());
        self.write_frame(channel, FRAME_KIND_RESIZE, &payload).await
    }

    pub async fn detach(&mut self, channel: u32) -> Result<()> {
        self.write_frame(channel, FRAME_KIND_CLOSE, &[]).await
    }

    pub async fn close(mut self) {
        let _ = self.stdin.shutdown().await;
        let _ = self.child.start_kill();
        let _ = tokio::time::timeout(Duration::from_secs(2), self.child.wait()).await;
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum WsClientControl {
    TakeOver {
        #[serde(default)]
        cols: Option<u16>,
        #[serde(default)]
        rows: Option<u16>,
    },
    Release,
    Input {
        data: String,
    },
    Resize {
        cols: u16,
        rows: u16,
    },
    Detach,
}

#[derive(Debug, Serialize)]
struct WsAttachedEvent<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    terminal_id: &'a str,
    observe: bool,
    cols: u16,
    rows: u16,
    auth_mode: bool,
}

/// Serve `WSS /_alex/jobs/terminal/:id` bridging `xterm.js` <-> `hc connect -> terminal.attach`.
///
/// Defaults strictly to `observe: true` (read-only watch). Input and resize frames are refused
/// until the owner explicitly sends `{"type":"take_over"}`. Closing the WebSocket detaches cleanly
/// without terminating the underlying `herdr-core` terminal.
pub async fn serve_job_terminal_websocket<S>(
    runtime: Arc<HcRuntime>,
    mut stream: S,
    ws_key: &str,
    terminal_id: String,
    auth_mode: bool,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let accept = compute_ws_accept(ws_key);
    let handshake = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    if stream.write_all(handshake.as_bytes()).await.is_err() {
        return;
    }
    let _ = stream.flush().await;
    let mut ws = WebSocketStream::from_raw_socket(stream, Role::Server, None).await;

    let mut client = match runtime.connect_framed().await {
        Ok(c) => c,
        Err(e) => {
            let _ = ws
                .send(Message::Text(
                    json!({ "type": "error", "message": format!("failed to connect to terminal runtime: {e:#}") })
                        .to_string()
                        .into(),
                ))
                .await;
            let _ = ws.close(None).await;
            return;
        }
    };

    let mut observe = true;
    let mut cols = DEFAULT_COLS;
    let mut rows = DEFAULT_ROWS;
    // Auth terminals strictly attach with history=0 so sign-in prompts/codes never replay.
    let initial_history = if auth_mode { 0 } else { DEFAULT_INSPECTOR_HISTORY_LINES };

    let (mut channel, early) = match client.attach(&terminal_id, cols, rows, initial_history, observe).await {
        Ok(v) => v,
        Err(e) => {
            let _ = ws
                .send(Message::Text(
                    json!({ "type": "error", "message": format!("terminal attach failed: {e:#}") })
                        .to_string()
                        .into(),
                ))
                .await;
            client.close().await;
            let _ = ws.close(None).await;
            return;
        }
    };

    let attached_msg = serde_json::to_string(&WsAttachedEvent {
        kind: "attached",
        terminal_id: &terminal_id,
        observe,
        cols,
        rows,
        auth_mode,
    })
    .unwrap_or_else(|_| "{\"type\":\"attached\"}".into());
    if ws.send(Message::Text(attached_msg.into())).await.is_err() {
        let _ = client.detach(channel).await;
        client.close().await;
        return;
    }

    // Flush any early frames captured alongside the attach reply.
    for (kind, payload) in early {
        if !forward_hc_frame_to_ws(&mut ws, &mut client, channel, kind, payload).await {
            let _ = client.detach(channel).await;
            client.close().await;
            let _ = ws.close(None).await;
            return;
        }
    }

    loop {
        tokio::select! {
            hc_res = client.read_frame() => {
                match hc_res {
                    Ok((ch, kind, payload)) => {
                        if ch != channel {
                            continue;
                        }
                        if !forward_hc_frame_to_ws(&mut ws, &mut client, channel, kind, payload).await {
                            break;
                        }
                    }
                    Err(_) => {
                        let _ = ws
                            .send(Message::Text(
                                json!({ "type": "closed", "reason": "runtime_disconnected" })
                                    .to_string()
                                    .into(),
                            ))
                            .await;
                        break;
                    }
                }
            }
            ws_msg = ws.next() => {
                match ws_msg {
                    Some(Ok(Message::Text(txt))) => {
                        let Ok(ctrl) = serde_json::from_str::<WsClientControl>(txt.as_str()) else {
                            let _ = ws
                                .send(Message::Text(
                                    json!({ "type": "error", "message": "invalid terminal control frame" })
                                        .to_string()
                                        .into(),
                                ))
                                .await;
                            continue;
                        };
                        match ctrl {
                            WsClientControl::TakeOver { cols: c, rows: r } => {
                                if let Some(v) = c {
                                    cols = v.clamp(10, 500);
                                }
                                if let Some(v) = r {
                                    rows = v.clamp(4, 200);
                                }
                                if observe {
                                    let _ = client.detach(channel).await;
                                    match client.attach(&terminal_id, cols, rows, 0, false).await {
                                        Ok((new_ch, new_early)) => {
                                            channel = new_ch;
                                            observe = false;
                                            let msg = serde_json::to_string(&WsAttachedEvent {
                                                kind: "attached",
                                                terminal_id: &terminal_id,
                                                observe,
                                                cols,
                                                rows,
                                                auth_mode,
                                            })
                                            .unwrap_or_default();
                                            if ws.send(Message::Text(msg.into())).await.is_err() {
                                                break;
                                            }
                                            for (k, p) in new_early {
                                                if !forward_hc_frame_to_ws(&mut ws, &mut client, channel, k, p).await {
                                                    break;
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            let _ = ws
                                                .send(Message::Text(
                                                    json!({ "type": "error", "message": format!("take_over failed: {e:#}") })
                                                        .to_string()
                                                        .into(),
                                                ))
                                                .await;
                                        }
                                    }
                                }
                            }
                            WsClientControl::Release => {
                                if !observe {
                                    let _ = client.detach(channel).await;
                                    match client.attach(&terminal_id, cols, rows, 0, true).await {
                                        Ok((new_ch, new_early)) => {
                                            channel = new_ch;
                                            observe = true;
                                            let msg = serde_json::to_string(&WsAttachedEvent {
                                                kind: "attached",
                                                terminal_id: &terminal_id,
                                                observe,
                                                cols,
                                                rows,
                                                auth_mode,
                                            })
                                            .unwrap_or_default();
                                            if ws.send(Message::Text(msg.into())).await.is_err() {
                                                break;
                                            }
                                            for (k, p) in new_early {
                                                if !forward_hc_frame_to_ws(&mut ws, &mut client, channel, k, p).await {
                                                    break;
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            let _ = ws
                                                .send(Message::Text(
                                                    json!({ "type": "error", "message": format!("release failed: {e:#}") })
                                                        .to_string()
                                                        .into(),
                                                ))
                                                .await;
                                        }
                                    }
                                }
                            }
                            WsClientControl::Input { data } => {
                                if observe {
                                    let _ = ws
                                        .send(Message::Text(
                                            json!({ "type": "error", "message": "read-only observe mode; send take_over first" })
                                                .to_string()
                                                .into(),
                                        ))
                                        .await;
                                } else if client.send_input(channel, data.as_bytes()).await.is_err() {
                                    break;
                                }
                            }
                            WsClientControl::Resize { cols: c, rows: r } => {
                                if observe {
                                    let _ = ws
                                        .send(Message::Text(
                                            json!({ "type": "error", "message": "read-only observe mode; send take_over first" })
                                                .to_string()
                                                .into(),
                                        ))
                                        .await;
                                } else {
                                    cols = c.clamp(10, 500);
                                    rows = r.clamp(4, 200);
                                    if client.send_resize(channel, cols, rows).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            WsClientControl::Detach => {
                                break;
                            }
                        }
                    }
                    Some(Ok(Message::Binary(bin))) => {
                        if observe {
                            let _ = ws
                                .send(Message::Text(
                                    json!({ "type": "error", "message": "read-only observe mode; send take_over first" })
                                        .to_string()
                                        .into(),
                                ))
                                .await;
                        } else if client.send_input(channel, &bin).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Ping(p))) => {
                        if ws.send(Message::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    Some(Ok(Message::Frame(_))) => {}
                }
            }
        }
    }

    let _ = client.detach(channel).await;
    client.close().await;
    let _ = ws.close(None).await;
}

async fn forward_hc_frame_to_ws<S: AsyncRead + AsyncWrite + Unpin>(
    ws: &mut WebSocketStream<S>,
    client: &mut HcFramedClient,
    channel: u32,
    kind: u8,
    payload: Vec<u8>,
) -> bool {
    match kind {
        FRAME_KIND_DATA => {
            let n = payload.len();
            if ws.send(Message::Binary(payload.into())).await.is_err() {
                return false;
            }
            if client.send_credit(channel, n).await.is_err() {
                return false;
            }
            true
        }
        FRAME_KIND_RESIZE => ws
            .send(Message::Text(json!({ "type": "resized" }).to_string().into()))
            .await
            .is_ok(),
        FRAME_KIND_CLOSE => {
            let reason = serde_json::from_slice::<Value>(&payload)
                .ok()
                .and_then(|v| v.get("reason").and_then(Value::as_str).map(String::from))
                .unwrap_or_else(|| "closed".into());
            let _ = ws
                .send(Message::Text(
                    json!({ "type": "closed", "reason": reason }).to_string().into(),
                ))
                .await;
            false
        }
        _ => true,
    }
}

fn compute_ws_accept(ws_key: &str) -> String {
    tokio_tungstenite::tungstenite::handshake::derive_accept_key(ws_key.trim().as_bytes())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn constant_time_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn hc_frame_codec_roundtrip_and_bounds() {
        let encoded = encode_hc_frame(7, FRAME_KIND_DATA, b"hello").expect("encode");
        assert_eq!(encoded.len(), 14);
        let hdr: [u8; 9] = encoded[..9].try_into().unwrap();
        let (ch, kind, len) = decode_hc_header(&hdr).expect("decode");
        assert_eq!((ch, kind, len), (7, FRAME_KIND_DATA, 5));
        assert_eq!(&encoded[9..], b"hello");

        // Negative channel and oversized length fail closed.
        let mut bad_ch = [0u8; 9];
        bad_ch[0..4].copy_from_slice(&(-1i32).to_le_bytes());
        assert!(decode_hc_header(&bad_ch).is_err());

        let mut bad_len = [0u8; 9];
        bad_len[5..9].copy_from_slice(&((MAX_HC_FRAME_BYTES as i32) + 1).to_le_bytes());
        assert!(decode_hc_header(&bad_len).is_err());
    }

    #[tokio::test]
    async fn hc_installer_verifies_sha256_before_unpacking() {
        let tmp = std::env::temp_dir().join(format!("alex-hc-inst-{}", uuid::Uuid::new_v4()));
        let src_dir = tmp.join("src");
        let tools_dir = tmp.join("tools");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&tools_dir).unwrap();

        // Create a tiny fake `herdr-core` executable script and tar.gz it.
        let fake_bin = src_dir.join("herdr-core");
        fs::write(&fake_bin, "#!/bin/sh\necho 'hc 0.1.23-test'\n").unwrap();
        #[cfg(unix)]
        fs::set_permissions(&fake_bin, fs::Permissions::from_mode(0o755)).unwrap();
        let tgz_path = tmp.join("hc.tar.gz");
        let status = std::process::Command::new("tar")
            .args(["-czf"])
            .arg(&tgz_path)
            .args(["-C"])
            .arg(&src_dir)
            .arg("herdr-core")
            .status()
            .unwrap();
        assert!(status.success());
        let tgz_bytes = fs::read(&tgz_path).unwrap();
        let good_sha = sha256_hex(&tgz_bytes);
        let bad_sha = "0".repeat(64);

        // Serve tarball over loopback HTTP for offline deterministic verification.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let served = Arc::new(tgz_bytes);
        let srv_bytes = Arc::clone(&served);
        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((mut s, _)) = listener.accept().await {
                    let mut req_buf = [0u8; 1024];
                    let _ = s.read(&mut req_buf).await;
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        srv_bytes.len()
                    );
                    let _ = s.write_all(hdr.as_bytes()).await;
                    let _ = s.write_all(&srv_bytes).await;
                    let _ = s.shutdown().await;
                }
            }
        });

        let installer = HcInstaller {
            releases_base_url: format!("http://{addr}"),
            override_sha256: None,
        };
        let url = format!("http://{addr}/hc.tar.gz");

        // Mismatched SHA-256 MUST fail closed before unpacking anything!
        assert!(
            installer
                .download_verify_and_install(&url, &bad_sha, &tools_dir)
                .await
                .is_err()
        );
        assert!(!tools_dir.join("herdr-core").exists());

        // Exact SHA-256 succeeds and installs both `herdr-core` and `hc`!
        let installed = installer
            .download_verify_and_install(&url, &good_sha, &tools_dir)
            .await
            .expect("verified install");
        assert!(installed.is_file());
        assert!(tools_dir.join("hc").is_file());
        assert!(verify_existing_hc_binary(&installed).await);

        let _ = srv.await;
        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn hc_runtime_isolated_pty_observe_takeover_and_detach_proof() {
        let tmp = std::env::temp_dir().join(format!("alex-hc-live-{}", uuid::Uuid::new_v4()));
        let layout = AlexVolumeLayout::new(tmp.clone());
        layout.ensure_dirs().unwrap();
        let rt = HcRuntime::new(layout);

        // Skip gracefully if `hc` is not preinstalled in this offline CI environment.
        if rt.resolve_bin_no_download().await.is_none() {
            let _ = fs::remove_dir_all(&tmp);
            return;
        }

        let tid = rt
            .spawn_terminal(
                &["/bin/sh".into(), "-c".into(), "echo ALEX_HC_LIVE_OK && cat".into()],
                &tmp,
                &HashMap::new(),
                &HashMap::from([("owner".into(), "alex-test".into())]),
                false,
            )
            .await
            .expect("spawn isolated terminal");

        let mut client = rt.connect_framed().await.expect("connect framed");
        let (ch1, early1) = client.attach(&tid, 80, 24, 100, true).await.expect("observe attach");
        let mut saw_banner = early1
            .iter()
            .any(|(k, p)| *k == FRAME_KIND_DATA && String::from_utf8_lossy(p).contains("ALEX_HC_LIVE_OK"));
        if !saw_banner {
            for _ in 0..8 {
                let (ch, k, p) = client.read_frame().await.expect("read frame");
                if ch == ch1 && k == FRAME_KIND_DATA {
                    client.send_credit(ch1, p.len()).await.unwrap();
                    if String::from_utf8_lossy(&p).contains("ALEX_HC_LIVE_OK") {
                        saw_banner = true;
                        break;
                    }
                }
            }
        }
        assert!(saw_banner, "expected observed terminal output");
        client.detach(ch1).await.expect("detach observe");

        // Reattach with observe=false (Take Over), send input, verify echo, detach, and verify terminal stays live!
        let (ch2, _) = client.attach(&tid, 100, 30, 0, false).await.expect("takeover attach");
        client.send_input(ch2, b"TAKEOVER_ECHO_77\n").await.expect("send input");
        let mut saw_echo = false;
        for _ in 0..8 {
            let (ch, k, p) = client.read_frame().await.expect("read takeover frame");
            if ch == ch2 && k == FRAME_KIND_DATA {
                client.send_credit(ch2, p.len()).await.unwrap();
                if String::from_utf8_lossy(&p).contains("TAKEOVER_ECHO_77") {
                    saw_echo = true;
                    break;
                }
            }
        }
        assert!(saw_echo, "expected takeover input echo");
        client.detach(ch2).await.expect("detach takeover");

        let info = client.call("terminal.get", json!({ "terminal": tid })).await.expect("terminal.get");
        assert_eq!(info.get("state").and_then(Value::as_str), Some("live"));
        client.close().await;

        let _ = rt.kill_terminal(&tid).await;
        let _ = rt.stop_server().await;
        let _ = fs::remove_dir_all(&tmp);
    }
}
