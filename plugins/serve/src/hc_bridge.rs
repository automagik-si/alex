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
//! - Installer verifies exact SHA-256 digest of the `.tar.gz` before `tar` ever touches it,
//!   anchors staging & installation to a confined `tools_dir` FD (`openat`/`renameat`), and
//!   persists `.herdr-core.sha256` LAST so cached binaries are digest-verified BEFORE execution.
//! - Isolated socket under `<alex_dir>/runtime/daemon/hc.sock` (never touches host user `hc`),
//!   launched with `.env_clear()` + minimal clean env so daemon secrets never leak into PTYs.
//! - Cancel-safe framed reader task (`mpsc::channel`) so `tokio::select!` never drops partial frames.
//! - WebSocket inspector defaults to `observe: true` (read-only watch); explicit `take_over`
//!   enables input/resize; closing the inspector detaches cleanly while the terminal keeps running.
//! - Sign-in terminals (`auth_mode = true`) attach with `history: 0` so OAuth codes never replay
//!   or persist into traces/jobs.

use std::collections::HashMap;
use std::fs;
use std::io::{Read as _, Write as _};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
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
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};

use crate::identity_repo::{AlexVolumeLayout, ensure_confined_dir, ensure_dir_nofollow};
#[cfg(unix)]
use crate::identity_repo::ensure_confined_dir_fd;

pub const HC_PINNED_VERSION: &str = "0.1.23";
pub const HC_DEFAULT_RELEASES_URL: &str = "https://releases.herdr.dev";
pub const MAX_HC_DOWNLOAD_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_HC_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_EARLY_FRAME_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_EARLY_FRAMES_PER_CHANNEL: usize = 256;
pub const MAX_WS_TERMINAL_MESSAGE_BYTES: usize = 256 * 1024;
pub const DEFAULT_INSPECTOR_HISTORY_LINES: u32 = 1000;
pub const DEFAULT_COLS: u16 = 120;
pub const DEFAULT_ROWS: u16 = 36;
const HC_DIGEST_MARKER: &str = ".herdr-core.sha256";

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
    pub binary_sha256: &'static str,
}

/// Pinned `herdr-core` `0.1.23` release artifacts & independently pinned archive + executable
/// SHA-256 digests (`releases.herdr.dev`).
pub const PINNED_HC_ARTIFACTS: &[PinnedHcArtifact] = &[
    PinnedHcArtifact {
        target: "linux-x86_64",
        rel_path: "core/0.1.23/herdr-core-linux-x86_64.tar.gz",
        sha256: "c2779a183d8dae5183e08a3492b7fcb24e95d5da26386428365a884a9c02066d",
        binary_sha256: "10efdba04b80f46be9c13a68fc28f9293084456f778f60c49f1ed0e4e6eedbee",
    },
    PinnedHcArtifact {
        target: "linux-aarch64",
        rel_path: "core/0.1.23/herdr-core-linux-aarch64.tar.gz",
        sha256: "7ea2d4a3ed1d5b8b93331f72666aabf6e219dc73c1791a84ab4ff4a6ef93483d",
        binary_sha256: "87417ce9148f3d6fe9e9da0db11e8f43281d5b4e7ec499cb23a940b16d203054",
    },
    PinnedHcArtifact {
        target: "macos-aarch64",
        rel_path: "core/0.1.23/herdr-core-macos-aarch64.tar.gz",
        sha256: "42627cb9328d181b80aaa82f64e4f404fd7df12f9f8c723269d7208d5ea76d09",
        binary_sha256: "afd6f11c0ba7cc84ed69b5dd4eced3d997d72e8db2ed527b8bacc1fa5064f66d",
    },
    PinnedHcArtifact {
        target: "macos-x86_64",
        rel_path: "core/0.1.23/herdr-core-macos-x86_64.tar.gz",
        sha256: "e0fb56a1ed6209bfff082ad78344e2b5847fbe3122db55df355d5bbb4c2a8e33",
        binary_sha256: "0827660faee1324331b96013bdf6f9aed57b5e802fd9d344ab5933c9230c0f2a",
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

/// Verify that `hc --version` output begins with exact `hc <HC_PINNED_VERSION>` followed by
/// whitespace, end-of-line, or `-` (prerelease/test tag).
pub fn version_output_matches_pinned(stdout: &str) -> bool {
    let first = stdout.lines().next().unwrap_or("").trim();
    let expected = format!("hc {HC_PINNED_VERSION}");
    let Some(rest) = first.strip_prefix(&expected) else {
        return false;
    };
    rest.is_empty()
        || rest.starts_with('-')
        || rest.starts_with('+')
        || rest.starts_with(' ')
}

/// Digest-verified installer for `herdr-core` (`hc`) into `<alex_dir>/runtime/tools/`.
#[derive(Debug, Clone)]
pub struct HcInstaller {
    pub releases_base_url: String,
    pub override_sha256: Option<String>,
    pub override_binary_sha256: Option<String>,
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
            override_binary_sha256: None,
        }
    }
}

const TRUSTED_SYSTEM_PATH: &str = "/usr/bin:/bin";

fn resolve_trusted_tar_bin() -> Result<PathBuf> {
    for candidate in ["/usr/bin/tar", "/bin/tar"] {
        let p = Path::new(candidate);
        if p.symlink_metadata().is_ok_and(|m| m.is_file() || m.file_type().is_symlink()) && p.is_file() {
            return Ok(p.to_path_buf());
        }
    }
    bail!("trusted system tar binary not found in /usr/bin/tar or /bin/tar");
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Verified handle to an executable `herdr-core` binary.
///
/// - On Linux, backed by an immutable kernel-sealed `memfd_create` descriptor
///   (`F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`) created directly from the
///   SHA-256-verified bytes in memory, executed via `/proc/self/fd/<fd>` — zero in-place
///   mutation or pathname reopen race is possible.
/// - On non-Linux Unix (macOS), backed by a private `0o500` (read+exec, non-writable) copy
///   inside a `0o700` per-handle directory created directly from the verified bytes and removed
///   on drop.
#[derive(Debug)]
pub struct VerifiedHcBinary {
    pub path: PathBuf,
    #[cfg(target_os = "linux")]
    sealed_fd: Option<OwnedFd>,
    #[cfg(not(target_os = "linux"))]
    immutable_exec_path: Option<PathBuf>,
    #[cfg(not(target_os = "linux"))]
    _immutable_guard: Option<TempDirGuard>,
}

impl VerifiedHcBinary {
    pub fn from_external_path(path: PathBuf) -> Self {
        Self {
            path,
            #[cfg(target_os = "linux")]
            sealed_fd: None,
            #[cfg(not(target_os = "linux"))]
            immutable_exec_path: None,
            #[cfg(not(target_os = "linux"))]
            _immutable_guard: None,
        }
    }

    /// Materialize an immutable, non-writable verified executable handle directly from
    /// SHA-256-verified bytes in memory.
    pub fn from_verified_bytes(path: PathBuf, verified_bytes: &[u8]) -> Result<Self> {
        #[cfg(target_os = "linux")]
        {
            let cname = std::ffi::CString::new("herdr-core-verified").expect("static cstr");
            let fd = unsafe {
                libc::memfd_create(
                    cname.as_ptr(),
                    libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
                )
            };
            if fd < 0 {
                bail!("memfd_create failed: {}", std::io::Error::last_os_error());
            }
            let mut file = unsafe { fs::File::from_raw_fd(fd) };
            file.write_all(verified_bytes)
                .context("writing verified herdr-core bytes to memfd")?;
            if unsafe { libc::fchmod(file.as_raw_fd(), 0o500) } != 0 {
                bail!("fchmod(memfd, 0500) failed: {}", std::io::Error::last_os_error());
            }
            let seals = libc::F_SEAL_WRITE
                | libc::F_SEAL_SHRINK
                | libc::F_SEAL_GROW
                | libc::F_SEAL_SEAL;
            if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0 {
                bail!("sealing herdr-core memfd failed: {}", std::io::Error::last_os_error());
            }
            Ok(Self {
                path,
                sealed_fd: Some(OwnedFd::from(file)),
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let run_dir = std::env::temp_dir().join(format!("alex-hc-ro-{}", uuid::Uuid::new_v4()));
            fs::create_dir(&run_dir).context("creating private immutable hc exec dir")?;
            #[cfg(unix)]
            fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700))?;
            let guard = TempDirGuard(run_dir.clone());
            let exec_file = run_dir.join("herdr-core");
            {
                let mut f = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&exec_file)?;
                f.write_all(verified_bytes)?;
                f.sync_all()?;
                #[cfg(unix)]
                f.set_permissions(fs::Permissions::from_mode(0o500))?;
            }
            #[cfg(unix)]
            fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o500))?;
            Ok(Self {
                path,
                immutable_exec_path: Some(exec_file),
                _immutable_guard: Some(guard),
            })
        }
    }

    /// Construct a `tokio::process::Command` that executes this exact verified immutable binary.
    pub fn command(&self) -> Command {
        #[cfg(target_os = "linux")]
        if let Some(ref fd) = self.sealed_fd {
            let raw = fd.as_raw_fd();
            let mut cmd = Command::new(format!("/proc/self/fd/{raw}"));
            unsafe {
                cmd.pre_exec(move || {
                    let flags = libc::fcntl(raw, libc::F_GETFD);
                    if flags < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::fcntl(raw, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            return cmd;
        }
        #[cfg(not(target_os = "linux"))]
        if let Some(ref p) = self.immutable_exec_path {
            return Command::new(p);
        }
        Command::new(&self.path)
    }
}

impl HcInstaller {
    /// Ensure a digest-verified `herdr-core` (`hc`) binary is installed under `<alex_dir>/runtime/tools/`.
    /// Reuses an existing installed binary ONLY if BOTH `herdr-core` and `hc` match the independently
    /// pinned executable SHA-256 (never trusting a writable cache marker alone) BEFORE execution.
    pub async fn ensure_installed(&self, layout: &AlexVolumeLayout) -> Result<VerifiedHcBinary> {
        ensure_dir_nofollow(&layout.root, None)?;
        ensure_confined_dir(&layout.root, &["runtime"], None)?;
        #[cfg(unix)]
        let tools_fd = ensure_confined_dir_fd(&layout.root, &["runtime", "tools"], None)?;
        #[cfg(not(unix))]
        ensure_confined_dir(&layout.root, &["runtime", "tools"], None)?;

        let target = host_hc_target().context("unsupported host OS/arch for herdr-core")?;
        let artifact = pinned_artifact_for_target(target)
            .with_context(|| format!("no pinned herdr-core artifact for `{target}`"))?;
        let expected_sha = self
            .override_sha256
            .as_deref()
            .unwrap_or(artifact.sha256);
        let expected_bin_sha = self
            .override_binary_sha256
            .as_deref()
            .unwrap_or(artifact.binary_sha256);

        let core_path = layout.tools_dir.join("herdr-core");
        #[cfg(unix)]
        if let Some(verified_bytes) =
            read_verified_installed_hc_at_fd(tools_fd.as_raw_fd(), Some(expected_sha), expected_bin_sha)
            && let Ok(handle) = VerifiedHcBinary::from_verified_bytes(core_path.clone(), &verified_bytes)
            && smoke_check_hc_version_handle(&handle).await
        {
            return Ok(handle);
        }
        #[cfg(not(unix))]
        if let Some(verified_bytes) =
            read_verified_installed_hc_in_dir(&layout.tools_dir, Some(expected_sha), expected_bin_sha)
            && let Ok(handle) = VerifiedHcBinary::from_verified_bytes(core_path.clone(), &verified_bytes)
            && smoke_check_hc_version_handle(&handle).await
        {
            return Ok(handle);
        }

        let url = build_verified_release_url(&self.releases_base_url, artifact.rel_path)?;
        #[cfg(unix)]
        return self
            .download_verify_and_install_at_fd(
                &url,
                expected_sha,
                Some(expected_bin_sha),
                &layout.tools_dir,
                tools_fd.as_raw_fd(),
            )
            .await;
        #[cfg(not(unix))]
        return self
            .download_verify_and_install_with_bin_sha(&url, expected_sha, Some(expected_bin_sha), &layout.tools_dir)
            .await;
    }

    pub async fn download_verify_and_install(
        &self,
        url: &str,
        expected_sha256: &str,
        tools_dir: &Path,
    ) -> Result<PathBuf> {
        let verified = self
            .download_verify_and_install_with_bin_sha(
                url,
                expected_sha256,
                self.override_binary_sha256.as_deref(),
                tools_dir,
            )
            .await?;
        Ok(verified.path)
    }

    pub async fn download_verify_and_install_with_bin_sha(
        &self,
        url: &str,
        expected_sha256: &str,
        expected_bin_sha256: Option<&str>,
        tools_dir: &Path,
    ) -> Result<VerifiedHcBinary> {
        ensure_dir_nofollow(tools_dir, None)?;
        #[cfg(unix)]
        {
            let dir_fd = open_dir_nofollow_fd(tools_dir)?;
            self.download_verify_and_install_at_fd(
                url,
                expected_sha256,
                expected_bin_sha256,
                tools_dir,
                dir_fd.as_raw_fd(),
            )
            .await
        }
        #[cfg(not(unix))]
        {
            let tarball = download_and_verify_tarball(url, expected_sha256).await?;
            let (path, bin_bytes) = install_verified_tarball_bytes_portable(
                &tarball,
                expected_sha256,
                expected_bin_sha256,
                tools_dir,
            )
            .await?;
            VerifiedHcBinary::from_verified_bytes(path, &bin_bytes)
        }
    }

    #[cfg(unix)]
    async fn download_verify_and_install_at_fd(
        &self,
        url: &str,
        expected_sha256: &str,
        expected_bin_sha256: Option<&str>,
        tools_dir: &Path,
        tools_fd: RawFd,
    ) -> Result<VerifiedHcBinary> {
        let tarball = download_and_verify_tarball(url, expected_sha256).await?;
        install_verified_tarball_bytes_unix(
            &tarball,
            &expected_sha256.to_ascii_lowercase(),
            expected_bin_sha256,
            tools_dir,
            tools_fd,
        )
        .await
    }
}

async fn download_and_verify_tarball(url: &str, expected_sha256: &str) -> Result<Vec<u8>> {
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
    Ok(tarball)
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

fn minimal_hc_env(socket: Option<&Path>, state_dir: Option<&Path>, config_dir: Option<&Path>) -> HashMap<String, String> {
    let mut env = HashMap::new();
    env.insert(
        "PATH".into(),
        std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into()),
    );
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        env.insert("HOME".into(), home);
    }
    if let Ok(user) = std::env::var("USER")
        && !user.is_empty()
    {
        env.insert("USER".into(), user);
    }
    if let Ok(logname) = std::env::var("LOGNAME")
        && !logname.is_empty()
    {
        env.insert("LOGNAME".into(), logname);
    }
    env.insert("LANG".into(), "C.UTF-8".into());
    env.insert("TERM".into(), "xterm-256color".into());
    if let Some(s) = socket {
        env.insert("HC_SOCKET".into(), s.display().to_string());
    }
    if let Some(st) = state_dir {
        env.insert("XDG_STATE_HOME".into(), st.display().to_string());
    }
    if let Some(cfg) = config_dir {
        env.insert("XDG_CONFIG_HOME".into(), cfg.display().to_string());
    }
    env
}

async fn smoke_check_hc_version_cmd(mut cmd: Command) -> bool {
    let Ok(child) = cmd
        .arg("--version")
        .env_clear()
        .envs(minimal_hc_env(None, None, None))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
    else {
        return false;
    };
    let out = tokio::time::timeout(Duration::from_secs(5), child.wait_with_output()).await;
    matches!(out, Ok(Ok(o)) if o.status.success() && version_output_matches_pinned(&String::from_utf8_lossy(&o.stdout)))
}

async fn smoke_check_hc_version_handle(bin: &VerifiedHcBinary) -> bool {
    smoke_check_hc_version_cmd(bin.command()).await
}

async fn smoke_check_hc_version(path: &Path) -> bool {
    smoke_check_hc_version_cmd(Command::new(path)).await
}

async fn verify_external_hc_binary(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    smoke_check_hc_version(path).await
}

fn path_is_within_dir(candidate: &Path, dir: &Path) -> bool {
    if candidate.starts_with(dir) {
        return true;
    }
    if let (Ok(c_cand), Ok(c_dir)) = (fs::canonicalize(candidate), fs::canonicalize(dir)) {
        return c_cand.starts_with(&c_dir);
    }
    false
}

fn parse_digest_marker(raw: &str) -> Option<(String, String)> {
    let line = raw.trim();
    let (archive_sha, bin_sha) = line.split_once(':')?;
    if archive_sha.len() != 64
        || bin_sha.len() != 64
        || !archive_sha.bytes().all(|b| b.is_ascii_hexdigit())
        || !bin_sha.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    Some((archive_sha.to_ascii_lowercase(), bin_sha.to_ascii_lowercase()))
}

#[cfg(unix)]
fn open_dir_nofollow_fd(path: &Path) -> Result<OwnedFd> {
    let c = std::ffi::CString::new(path.as_os_str().as_bytes())
        .context("directory path contains NUL")?;
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        bail!(
            "opening directory {} failed: {}",
            path.display(),
            std::io::Error::last_os_error()
        );
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(unix)]
fn open_regular_file_and_read_at_fd(dir_fd: RawFd, name: &str, max_bytes: usize) -> Result<(OwnedFd, Vec<u8>)> {
    let c = std::ffi::CString::new(name).context("filename contains NUL")?;
    let fd = unsafe {
        libc::openat(
            dir_fd,
            c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        bail!("openat({name}) failed: {}", std::io::Error::last_os_error());
    }
    let mut file = unsafe { fs::File::from_raw_fd(fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } != 0 {
        bail!("fstat({name}) failed: {}", std::io::Error::last_os_error());
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        bail!("{name} is not a regular file");
    }
    if st.st_size < 0 || (st.st_size as usize) > max_bytes {
        bail!("{name} exceeds {max_bytes} byte limit");
    }
    let mut buf = Vec::with_capacity(st.st_size as usize);
    let mut limited = (&mut file).take((max_bytes as u64).saturating_add(1));
    limited.read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        bail!("{name} grew beyond {max_bytes} byte limit");
    }
    Ok((OwnedFd::from(file), buf))
}

#[cfg(unix)]
fn read_regular_file_at_fd(dir_fd: RawFd, name: &str, max_bytes: usize) -> Result<Vec<u8>> {
    open_regular_file_and_read_at_fd(dir_fd, name, max_bytes).map(|(_, buf)| buf)
}

#[cfg(unix)]
fn write_new_file_at_fd(dir_fd: RawFd, name: &str, bytes: &[u8], mode: libc::mode_t) -> Result<()> {
    let c = std::ffi::CString::new(name).context("filename contains NUL")?;
    let fd = unsafe {
        libc::openat(
            dir_fd,
            c.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode as libc::c_uint,
        )
    };
    if fd < 0 {
        bail!("openat({name}) create failed: {}", std::io::Error::last_os_error());
    }
    let mut file = unsafe { fs::File::from_raw_fd(fd) };
    if unsafe { libc::fchmod(file.as_raw_fd(), mode) } != 0 {
        bail!("fchmod({name}) failed: {}", std::io::Error::last_os_error());
    }
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(unix)]
fn reject_if_symlink_at_fd(dir_fd: RawFd, name: &str) -> Result<()> {
    let c = std::ffi::CString::new(name).context("filename contains NUL")?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstatat(dir_fd, c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if rc == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
        bail!("refusing to overwrite symlink `{name}`");
    }
    Ok(())
}

#[cfg(unix)]
fn rename_at_fd(from_fd: RawFd, from_name: &str, to_fd: RawFd, to_name: &str) -> Result<()> {
    let c_from = std::ffi::CString::new(from_name).context("from name contains NUL")?;
    let c_to = std::ffi::CString::new(to_name).context("to name contains NUL")?;
    if unsafe { libc::renameat(from_fd, c_from.as_ptr(), to_fd, c_to.as_ptr()) } != 0 {
        bail!(
            "renameat({from_name} -> {to_name}) failed: {}",
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

/// Verify cached `herdr-core` + `hc` inside `tools_dir_fd` strictly against the independently
/// pinned executable SHA-256 (`expected_bin_sha`) BEFORE any process execution occurs, returning
/// the exact verified bytes so callers materialize an immutable sealed handle.
#[cfg(unix)]
pub(crate) fn read_verified_installed_hc_at_fd(
    tools_fd: RawFd,
    expected_archive_sha: Option<&str>,
    expected_bin_sha: &str,
) -> Option<Vec<u8>> {
    let marker_bytes = read_regular_file_at_fd(tools_fd, HC_DIGEST_MARKER, 512).ok()?;
    let marker_str = std::str::from_utf8(&marker_bytes).ok()?;
    let (archive_sha, marker_bin_sha) = parse_digest_marker(marker_str)?;
    let pinned_bin = expected_bin_sha.to_ascii_lowercase();
    if !constant_time_eq_str(&marker_bin_sha, &pinned_bin) {
        return None;
    }
    if let Some(exp) = expected_archive_sha
        && !constant_time_eq_str(&archive_sha, &exp.to_ascii_lowercase())
    {
        return None;
    }
    let (_core_fd, core_bytes) =
        open_regular_file_and_read_at_fd(tools_fd, "herdr-core", MAX_HC_DOWNLOAD_BYTES).ok()?;
    if !constant_time_eq_str(&sha256_hex(&core_bytes), &pinned_bin) {
        return None;
    }
    let hc_bytes = read_regular_file_at_fd(tools_fd, "hc", MAX_HC_DOWNLOAD_BYTES).ok()?;
    if !constant_time_eq_str(&sha256_hex(&hc_bytes), &pinned_bin) {
        return None;
    }
    Some(core_bytes)
}

#[cfg(not(unix))]
fn read_verified_installed_hc_in_dir(
    tools_dir: &Path,
    expected_archive_sha: Option<&str>,
    expected_bin_sha: &str,
) -> Option<Vec<u8>> {
    let marker = fs::read_to_string(tools_dir.join(HC_DIGEST_MARKER)).ok()?;
    let (archive_sha, marker_bin_sha) = parse_digest_marker(&marker)?;
    let pinned_bin = expected_bin_sha.to_ascii_lowercase();
    if !constant_time_eq_str(&marker_bin_sha, &pinned_bin) {
        return None;
    }
    if let Some(exp) = expected_archive_sha
        && !constant_time_eq_str(&archive_sha, &exp.to_ascii_lowercase())
    {
        return None;
    }
    let core_bytes = fs::read(tools_dir.join("herdr-core")).ok()?;
    if !constant_time_eq_str(&sha256_hex(&core_bytes), &pinned_bin) {
        return None;
    }
    let hc_bytes = fs::read(tools_dir.join("hc")).ok()?;
    if !constant_time_eq_str(&sha256_hex(&hc_bytes), &pinned_bin) {
        return None;
    }
    Some(core_bytes)
}

/// Stream verified `.tar.gz` bytes directly into trusted system `tar` (`/usr/bin/tar` or
/// `/bin/tar`, with `PATH=/usr/bin:/bin` so neither `tar` nor its `gzip` decompressor can ever
/// resolve from writable `/alex/runtime/tools`).
async fn extract_binary_from_verified_tarball(tarball: &[u8]) -> Result<Vec<u8>> {
    let tar_bin = resolve_trusted_tar_bin()?;
    let mut child = Command::new(tar_bin)
        .args(["-xzOf", "-", "herdr-core"])
        .env_clear()
        .env("PATH", TRUSTED_SYSTEM_PATH)
        .env("LANG", "C.UTF-8")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context("spawning trusted system tar to extract verified herdr-core stream")?;

    let mut stdin = child.stdin.take().context("missing tar stdin")?;
    let stdout = child.stdout.take().context("missing tar stdout")?;
    let mut stderr = child.stderr.take().context("missing tar stderr")?;

    let tarball_owned = tarball.to_vec();
    let write_task = tokio::spawn(async move {
        let _ = stdin.write_all(&tarball_owned).await;
        let _ = stdin.shutdown().await;
    });

    let mut limited_out = stdout.take((MAX_HC_DOWNLOAD_BYTES as u64).saturating_add(1));
    let mut bin_bytes = Vec::new();
    let read_res = tokio::time::timeout(
        Duration::from_secs(60),
        limited_out.read_to_end(&mut bin_bytes),
    )
    .await
    .context("tar extraction of herdr-core timed out")?;
    read_res.context("reading extracted herdr-core stream")?;
    if bin_bytes.len() > MAX_HC_DOWNLOAD_BYTES {
        let _ = child.start_kill();
        bail!("extracted herdr-core exceeds {MAX_HC_DOWNLOAD_BYTES} byte limit");
    }

    let mut err_buf = Vec::new();
    let _ = (&mut stderr).take(4096).read_to_end(&mut err_buf).await;
    let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .context("waiting for tar exit timed out")??;
    let _ = write_task.await;
    if !status.success() {
        bail!(
            "tar extraction of herdr-core failed: {}",
            String::from_utf8_lossy(&err_buf).trim()
        );
    }
    if bin_bytes.is_empty() {
        bail!("extracted herdr-core binary is empty");
    }
    Ok(bin_bytes)
}

#[derive(Debug)]
struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
async fn install_verified_tarball_bytes_unix(
    tarball: &[u8],
    archive_sha: &str,
    expected_bin_sha: Option<&str>,
    tools_dir: &Path,
    tools_fd: RawFd,
) -> Result<VerifiedHcBinary> {
    let bin_bytes = extract_binary_from_verified_tarball(tarball).await?;
    let bin_sha = sha256_hex(&bin_bytes);
    if let Some(exp_bin) = expected_bin_sha
        && !constant_time_eq_str(&bin_sha, &exp_bin.to_ascii_lowercase())
    {
        bail!(
            "extracted herdr-core executable SHA-256 mismatch (expected {exp_bin}, got {bin_sha}); refusing install"
        );
    }

    let stage_name = format!(".hc-stage-{}", uuid::Uuid::new_v4());
    let c_stage = std::ffi::CString::new(stage_name.as_str()).context("stage name NUL")?;
    if unsafe { libc::mkdirat(tools_fd, c_stage.as_ptr(), 0o700) } != 0 {
        bail!(
            "mkdirat({stage_name}) failed: {}",
            std::io::Error::last_os_error()
        );
    }
    let stage_path = tools_dir.join(&stage_name);
    let _guard = TempDirGuard(stage_path.clone());

    let stage_fd = unsafe {
        let fd = libc::openat(
            tools_fd,
            c_stage.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        );
        if fd < 0 {
            bail!("openat({stage_name}) failed: {}", std::io::Error::last_os_error());
        }
        OwnedFd::from_raw_fd(fd)
    };
    if unsafe { libc::fchmod(stage_fd.as_raw_fd(), 0o700) } != 0 {
        bail!("fchmod staging dir failed: {}", std::io::Error::last_os_error());
    }

    // Smoke-check an immutable verified handle directly from `bin_bytes` BEFORE publishing to `tools_dir`.
    let verified_handle = VerifiedHcBinary::from_verified_bytes(tools_dir.join("herdr-core"), &bin_bytes)?;
    if !smoke_check_hc_version_handle(&verified_handle).await {
        bail!("extracted herdr-core failed pinned version check (`hc {HC_PINNED_VERSION}`)");
    }

    write_new_file_at_fd(stage_fd.as_raw_fd(), "herdr-core.bin", &bin_bytes, 0o555)?;
    write_new_file_at_fd(stage_fd.as_raw_fd(), "hc.bin", &bin_bytes, 0o555)?;
    let marker_content = format!("{archive_sha}:{bin_sha}\n");
    write_new_file_at_fd(stage_fd.as_raw_fd(), HC_DIGEST_MARKER, marker_content.as_bytes(), 0o600)?;

    reject_if_symlink_at_fd(tools_fd, "herdr-core")?;
    reject_if_symlink_at_fd(tools_fd, "hc")?;
    reject_if_symlink_at_fd(tools_fd, HC_DIGEST_MARKER)?;

    // Install both binaries first and the digest marker LAST so a partial install never passes
    // digest verification on retry.
    rename_at_fd(stage_fd.as_raw_fd(), "herdr-core.bin", tools_fd, "herdr-core")?;
    rename_at_fd(stage_fd.as_raw_fd(), "hc.bin", tools_fd, "hc")?;
    rename_at_fd(stage_fd.as_raw_fd(), HC_DIGEST_MARKER, tools_fd, HC_DIGEST_MARKER)?;
    unsafe {
        let _ = libc::fsync(tools_fd);
    }

    Ok(verified_handle)
}

#[cfg(not(unix))]
async fn install_verified_tarball_bytes_portable(
    tarball: &[u8],
    archive_sha: &str,
    expected_bin_sha: Option<&str>,
    tools_dir: &Path,
) -> Result<(PathBuf, Vec<u8>)> {
    let bin_bytes = extract_binary_from_verified_tarball(tarball).await?;
    let bin_sha = sha256_hex(&bin_bytes);
    if let Some(exp_bin) = expected_bin_sha
        && !constant_time_eq_str(&bin_sha, &exp_bin.to_ascii_lowercase())
    {
        bail!("extracted herdr-core executable SHA-256 mismatch");
    }
    let stage_dir = tools_dir.join(format!(".hc-stage-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&stage_dir)?;
    let _guard = TempDirGuard(stage_dir.clone());
    let extracted = stage_dir.join("herdr-core.bin");
    fs::write(&extracted, &bin_bytes)?;
    if !smoke_check_hc_version(&extracted).await {
        bail!("extracted herdr-core failed pinned version check");
    }
    let hc_tmp = stage_dir.join("hc.bin");
    fs::write(&hc_tmp, &bin_bytes)?;
    let marker_tmp = stage_dir.join(HC_DIGEST_MARKER);
    fs::write(&marker_tmp, format!("{archive_sha}:{bin_sha}\n"))?;
    let final_core = tools_dir.join("herdr-core");
    fs::rename(&extracted, &final_core)?;
    fs::rename(&hc_tmp, tools_dir.join("hc"))?;
    fs::rename(&marker_tmp, tools_dir.join(HC_DIGEST_MARKER))?;
    Ok((final_core, bin_bytes))
}

/// Terminal exit status returned by `HcFramedClient::terminal_status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalExitStatus {
    Running,
    Finished { exit_code: Option<i32> },
    Missing,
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

    /// Resolve a usable `herdr-core` binary: prefers digest-verified `<alex_dir>/runtime/tools/herdr-core`
    /// (verified against the independently pinned executable SHA-256), falling back to `HERDR_HC` or
    /// system `PATH` ONLY outside `<alex_dir>/runtime/tools` so a rejected/tampered cache binary is
    /// never executed via PATH fallback.
    pub async fn resolve_bin_no_download(&self) -> Option<VerifiedHcBinary> {
        let artifact = host_hc_target().and_then(pinned_artifact_for_target);
        let expected_sha = self
            .installer
            .override_sha256
            .as_deref()
            .or_else(|| artifact.map(|a| a.sha256));
        let expected_bin_sha = self
            .installer
            .override_binary_sha256
            .as_deref()
            .or_else(|| artifact.map(|a| a.binary_sha256));

        if let Some(exp_bin) = expected_bin_sha {
            let core_path = self.layout.tools_dir.join("herdr-core");
            #[cfg(unix)]
            if let Ok(tools_fd) = ensure_confined_dir_fd(&self.layout.root, &["runtime", "tools"], None)
                && let Some(verified_bytes) =
                    read_verified_installed_hc_at_fd(tools_fd.as_raw_fd(), expected_sha, exp_bin)
                && let Ok(handle) = VerifiedHcBinary::from_verified_bytes(core_path.clone(), &verified_bytes)
                && smoke_check_hc_version_handle(&handle).await
            {
                return Some(handle);
            }
            #[cfg(not(unix))]
            if let Some(verified_bytes) =
                read_verified_installed_hc_in_dir(&self.layout.tools_dir, expected_sha, exp_bin)
                && let Ok(handle) = VerifiedHcBinary::from_verified_bytes(core_path.clone(), &verified_bytes)
                && smoke_check_hc_version_handle(&handle).await
            {
                return Some(handle);
            }
        }

        if let Ok(env_bin) = std::env::var("HERDR_HC") {
            let p = PathBuf::from(env_bin.trim());
            if !path_is_within_dir(&p, &self.layout.tools_dir) && verify_external_hc_binary(&p).await {
                return Some(VerifiedHcBinary::from_external_path(p));
            }
        }
        if let Some(path_var) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let candidate = dir.join("hc");
                if path_is_within_dir(&candidate, &self.layout.tools_dir) {
                    continue;
                }
                if verify_external_hc_binary(&candidate).await {
                    return Some(VerifiedHcBinary::from_external_path(candidate));
                }
            }
        }
        None
    }

    pub async fn ensure_binary(&self) -> Result<VerifiedHcBinary> {
        if let Some(bin) = self.resolve_bin_no_download().await {
            return Ok(bin);
        }
        self.installer.ensure_installed(&self.layout).await
    }

    fn apply_isolated_env(&self, cmd: &mut Command) {
        let env = minimal_hc_env(
            Some(&self.socket_path()),
            Some(&self.state_dir()),
            Some(&self.config_dir()),
        );
        cmd.env_clear().envs(env);
    }

    /// Ensure this volume's isolated `herdr-core` server is running on `<alex_dir>/runtime/daemon/hc.sock`.
    pub async fn ensure_server_running(&self) -> Result<VerifiedHcBinary> {
        let _guard = self.server_lock.lock().await;
        let bin = self.ensure_binary().await?;
        ensure_confined_dir(&self.layout.root, &["runtime", "daemon"], Some(0o700))?;
        ensure_confined_dir(&self.layout.root, &["runtime", "daemon", "hc-state"], Some(0o700))?;
        ensure_confined_dir(&self.layout.root, &["runtime", "daemon", "hc-config"], Some(0o700))?;

        let mut status_cmd = bin.command();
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

        let mut start_cmd = bin.command();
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
        let mut stop_cmd = bin.command();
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

    /// Connect to an already-running isolated `herdr-core` server without starting or downloading one.
    pub async fn connect_if_running(&self) -> Result<Option<HcFramedClient>> {
        if !self.socket_path().exists() {
            return Ok(None);
        }
        let Some(bin) = self.resolve_bin_no_download().await else {
            return Ok(None);
        };
        match HcFramedClient::connect(&bin, &self.socket_path(), &self.state_dir(), &self.config_dir()).await {
            Ok(c) => Ok(Some(c)),
            Err(_) => Ok(None),
        }
    }

    /// List terminals on the isolated server if running (used for boot reconciliation).
    pub async fn list_terminals_if_running(&self) -> Result<Vec<Value>> {
        let Some(mut client) = self.connect_if_running().await? else {
            return Ok(Vec::new());
        };
        let res = client.call("terminal.list", json!({ "all": true })).await;
        client.close().await;
        let val = res?;
        Ok(val
            .as_array()
            .cloned()
            .or_else(|| val.get("terminals").and_then(Value::as_array).cloned())
            .unwrap_or_default())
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
        let result = client.call("terminal.run", params).await;
        client.close().await;
        let result = result?;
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

    pub async fn remove_terminal(&self, terminal_id: &str) -> Result<()> {
        let mut client = self.connect_framed().await?;
        let res = client.call("terminal.rm", json!({ "terminal": terminal_id })).await;
        client.close().await;
        res.map(|_| ())
    }
}

type FrameMsg = std::result::Result<(u32, u8, Vec<u8>), String>;

/// Live cancel-safe framed `hc connect` client speaking generation 1 binary framing over stdin/stdout.
///
/// A dedicated reader task owns `ChildStdout` and delivers complete decoded frames over a bounded
/// `mpsc::Receiver`, making `read_frame()` 100% cancel-safe inside `tokio::select!`.
pub struct HcFramedClient {
    child: Child,
    stdin: ChildStdin,
    frame_rx: mpsc::Receiver<FrameMsg>,
    reader_task: JoinHandle<()>,
    next_id: u64,
    early_frames: HashMap<u32, Vec<(u8, Vec<u8>)>>,
    early_closed: HashMap<u32, String>,
    early_bytes: usize,
}

impl HcFramedClient {
    pub async fn connect(
        bin: &VerifiedHcBinary,
        socket_path: &Path,
        state_dir: &Path,
        config_dir: &Path,
    ) -> Result<Self> {
        let mut child = bin
            .command()
            .arg("connect")
            .env_clear()
            .envs(minimal_hc_env(Some(socket_path), Some(state_dir), Some(config_dir)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("spawning `{} connect`", bin.path.display()))?;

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

        // Dedicated cancel-safe reader task: owns `stdout` and sends complete frames over `tx`.
        let (frame_tx, frame_rx) = mpsc::channel::<FrameMsg>(128);
        let reader_task = tokio::spawn(async move {
            loop {
                let mut hdr = [0u8; 9];
                if let Err(e) = stdout.read_exact(&mut hdr).await {
                    let _ = frame_tx.send(Err(format!("reading hc frame header: {e}"))).await;
                    break;
                }
                let (ch, kind, len) = match decode_hc_header(&hdr) {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = frame_tx.send(Err(format!("{e:#}"))).await;
                        break;
                    }
                };
                let mut payload = vec![0u8; len];
                if len > 0
                    && let Err(e) = stdout.read_exact(&mut payload).await
                {
                    let _ = frame_tx.send(Err(format!("reading hc frame payload: {e}"))).await;
                    break;
                }
                if frame_tx.send(Ok((ch, kind, payload))).await.is_err() {
                    break;
                }
            }
        });

        Ok(Self {
            child,
            stdin,
            frame_rx,
            reader_task,
            next_id: 1,
            early_frames: HashMap::new(),
            early_closed: HashMap::new(),
            early_bytes: 0,
        })
    }

    pub async fn write_frame(&mut self, channel: u32, kind: u8, payload: &[u8]) -> Result<()> {
        let encoded = encode_hc_frame(channel, kind, payload)?;
        self.stdin.write_all(&encoded).await?;
        self.stdin.flush().await?;
        Ok(())
    }

    /// Cancel-safe frame read: awaits the next complete frame from the dedicated reader task.
    pub async fn read_frame(&mut self) -> Result<(u32, u8, Vec<u8>)> {
        match self.frame_rx.recv().await {
            Some(Ok(frame)) => Ok(frame),
            Some(Err(e)) => bail!("{e}"),
            None => bail!("herdr-core frame stream closed"),
        }
    }

    /// Issue a JSON-RPC call over channel 0 and buffer any early attach frames that arrive
    /// concurrently before the channel 0 reply (byte-bounded; never drops CLOSE frames).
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
                        let err_kind = err
                            .pointer("/data/kind")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        if err_kind.is_empty() {
                            bail!("herdr-core `{method}` error: {m}");
                        }
                        bail!("herdr-core `{method}` error ({err_kind}): {m}");
                    }
                    return Ok(msg.get("result").cloned().unwrap_or(Value::Null));
                }
            } else if ch > 0 {
                if kind == FRAME_KIND_CLOSE {
                    // Store closure strictly as bounded state (max 256-byte reason) so a large
                    // CLOSE payload can never bypass MAX_EARLY_FRAME_BYTES.
                    let reason = serde_json::from_slice::<Value>(&payload)
                        .ok()
                        .and_then(|v| v.get("reason").and_then(Value::as_str).map(String::from))
                        .unwrap_or_else(|| "closed".into());
                    let bounded_reason = truncate_utf8_bytes(&reason, 256);
                    if self.early_closed.len() < 256 || self.early_closed.contains_key(&ch) {
                        self.early_closed.insert(ch, bounded_reason);
                    }
                } else {
                    let next_bytes = self.early_bytes.saturating_add(payload.len());
                    let entry = self.early_frames.entry(ch).or_default();
                    if entry.len() >= MAX_EARLY_FRAMES_PER_CHANNEL || next_bytes > MAX_EARLY_FRAME_BYTES {
                        bail!("herdr-core early frame buffer exceeded limit while awaiting `{method}`");
                    }
                    self.early_bytes = next_bytes;
                    entry.push((kind, payload));
                }
            }
        }
    }

    pub async fn terminal_status(&mut self, terminal_id: &str) -> Result<TerminalExitStatus> {
        match self.call("terminal.get", json!({ "terminal": terminal_id })).await {
            Ok(info) => {
                let finished = info.get("finished_ms").is_some_and(|v| !v.is_null())
                    || info
                        .get("state")
                        .and_then(Value::as_str)
                        .is_some_and(|s| s != "live");
                if finished {
                    let exit_code = info
                        .get("exit_code")
                        .and_then(Value::as_i64)
                        .and_then(|v| i32::try_from(v).ok());
                    Ok(TerminalExitStatus::Finished { exit_code })
                } else {
                    Ok(TerminalExitStatus::Running)
                }
            }
            Err(e) => {
                let msg = format!("{e:#}");
                if msg.contains("not_found") {
                    Ok(TerminalExitStatus::Missing)
                } else {
                    Err(e)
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
        let mut early = self.early_frames.remove(&ch).unwrap_or_default();
        let drained_bytes: usize = early.iter().map(|(_, p)| p.len()).sum();
        self.early_bytes = self.early_bytes.saturating_sub(drained_bytes);
        if let Some(reason) = self.early_closed.remove(&ch) {
            early.push((
                FRAME_KIND_CLOSE,
                json!({ "reason": reason }).to_string().into_bytes(),
            ));
        }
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

    /// Attach observe-only to a terminal and capture up to `max_bytes` of its bounded
    /// history/PTY output stream (used as a fallback when read-only CLI workers print
    /// structured JSON to stdout instead of writing a report file).
    pub async fn read_terminal_output_bounded(
        &mut self,
        terminal_id: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>> {
        let (ch, early) = self.attach(terminal_id, 200, 50, 2000, true).await?;
        let mut out = Vec::new();
        let mut closed = false;
        for (kind, payload) in early {
            if kind == FRAME_KIND_DATA {
                let take = payload.len().min(max_bytes.saturating_sub(out.len()));
                out.extend_from_slice(&payload[..take]);
                if out.len() >= max_bytes {
                    break;
                }
            } else if kind == FRAME_KIND_CLOSE {
                closed = true;
                break;
            }
        }
        let deadline = tokio::time::Instant::now() + Duration::from_millis(600);
        while !closed && out.len() < max_bytes {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            let wait = remaining.min(Duration::from_millis(120));
            match tokio::time::timeout(wait, self.read_frame()).await {
                Ok(Ok((frame_ch, kind, payload))) => {
                    if frame_ch != ch {
                        continue;
                    }
                    if kind == FRAME_KIND_DATA {
                        let take = payload.len().min(max_bytes.saturating_sub(out.len()));
                        out.extend_from_slice(&payload[..take]);
                        let _ = self.send_credit(ch, payload.len()).await;
                    } else if kind == FRAME_KIND_CLOSE {
                        closed = true;
                    }
                }
                Ok(Err(_)) | Err(_) => break,
            }
        }
        if !closed {
            let _ = self.detach(ch).await;
        }
        Ok(out)
    }

    pub async fn close(mut self) {
        let _ = self.stdin.shutdown().await;
        self.reader_task.abort();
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
    observe_only: bool,
    cols: u16,
    rows: u16,
    auth_mode: bool,
}

/// Serve `WSS /_alex/jobs/terminal/:id` bridging `xterm.js` <-> `hc connect -> terminal.attach`.
///
/// Defaults strictly to `observe: true` (read-only watch). Input and resize frames are refused
/// until the owner explicitly sends `{"type":"take_over"}` — UNLESS `observe_only == true`
/// (e.g. RFC 0008 diagnostic terminals), in which case `take_over` and all stdin/resize writes
/// are unconditionally rejected server-side. Closing the WebSocket detaches cleanly without
/// terminating the underlying `herdr-core` terminal.
pub async fn serve_job_terminal_websocket<S>(
    runtime: Arc<HcRuntime>,
    mut stream: S,
    ws_key: &str,
    terminal_id: String,
    auth_mode: bool,
    observe_only: bool,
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
    let mut ws_cfg = WebSocketConfig::default();
    ws_cfg.max_message_size = Some(MAX_WS_TERMINAL_MESSAGE_BYTES);
    ws_cfg.max_frame_size = Some(MAX_WS_TERMINAL_MESSAGE_BYTES);
    let mut ws = WebSocketStream::from_raw_socket(stream, Role::Server, Some(ws_cfg)).await;

    let client = match runtime.connect_framed().await {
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
    serve_job_terminal_ws_loop(client, ws, terminal_id, auth_mode, observe_only).await;
}

#[cfg(test)]
async fn serve_job_terminal_websocket_with_client<S>(
    client: HcFramedClient,
    mut stream: S,
    ws_key: &str,
    terminal_id: String,
    auth_mode: bool,
    observe_only: bool,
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
    let mut ws_cfg = WebSocketConfig::default();
    ws_cfg.max_message_size = Some(MAX_WS_TERMINAL_MESSAGE_BYTES);
    ws_cfg.max_frame_size = Some(MAX_WS_TERMINAL_MESSAGE_BYTES);
    let ws = WebSocketStream::from_raw_socket(stream, Role::Server, Some(ws_cfg)).await;
    serve_job_terminal_ws_loop(client, ws, terminal_id, auth_mode, observe_only).await;
}

async fn serve_job_terminal_ws_loop<S>(
    mut client: HcFramedClient,
    mut ws: WebSocketStream<S>,
    terminal_id: String,
    auth_mode: bool,
    observe_only: bool,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{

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
        observe_only,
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

    let mut attached = true;
    'ws_loop: loop {
        tokio::select! {
            hc_res = client.read_frame() => {
                match hc_res {
                    Ok((ch, kind, payload)) => {
                        if ch != channel {
                            continue;
                        }
                        if !forward_hc_frame_to_ws(&mut ws, &mut client, channel, kind, payload).await {
                            break 'ws_loop;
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
                        break 'ws_loop;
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
                                if observe_only {
                                    let _ = ws
                                        .send(Message::Text(
                                            json!({
                                                "type": "error",
                                                "code": "observe_only",
                                                "message": "terminal is server-enforced observe_only; take_over is prohibited"
                                            })
                                            .to_string()
                                            .into(),
                                        ))
                                        .await;
                                    continue;
                                }
                                if let Some(v) = c {
                                    cols = v.clamp(10, 500);
                                }
                                if let Some(v) = r {
                                    rows = v.clamp(4, 200);
                                }
                                if observe {
                                    let _ = client.detach(channel).await;
                                    attached = false;
                                    match client.attach(&terminal_id, cols, rows, 0, false).await {
                                        Ok((new_ch, new_early)) => {
                                            channel = new_ch;
                                            attached = true;
                                            observe = false;
                                            let msg = serde_json::to_string(&WsAttachedEvent {
                                                kind: "attached",
                                                terminal_id: &terminal_id,
                                                observe,
                                                observe_only,
                                                cols,
                                                rows,
                                                auth_mode,
                                            })
                                            .unwrap_or_default();
                                            if ws.send(Message::Text(msg.into())).await.is_err() {
                                                break 'ws_loop;
                                            }
                                            for (k, p) in new_early {
                                                if !forward_hc_frame_to_ws(&mut ws, &mut client, channel, k, p).await {
                                                    break 'ws_loop;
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
                                            break 'ws_loop;
                                        }
                                    }
                                }
                            }
                            WsClientControl::Release => {
                                if !observe {
                                    let _ = client.detach(channel).await;
                                    attached = false;
                                    match client.attach(&terminal_id, cols, rows, 0, true).await {
                                        Ok((new_ch, new_early)) => {
                                            channel = new_ch;
                                            attached = true;
                                            observe = true;
                                            let msg = serde_json::to_string(&WsAttachedEvent {
                                                kind: "attached",
                                                terminal_id: &terminal_id,
                                                observe,
                                                observe_only,
                                                cols,
                                                rows,
                                                auth_mode,
                                            })
                                            .unwrap_or_default();
                                            if ws.send(Message::Text(msg.into())).await.is_err() {
                                                break 'ws_loop;
                                            }
                                            for (k, p) in new_early {
                                                if !forward_hc_frame_to_ws(&mut ws, &mut client, channel, k, p).await {
                                                    break 'ws_loop;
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
                                            break 'ws_loop;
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
                                    break 'ws_loop;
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
                                        break 'ws_loop;
                                    }
                                }
                            }
                            WsClientControl::Detach => {
                                break 'ws_loop;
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
                            break 'ws_loop;
                        }
                    }
                    Some(Ok(Message::Ping(p))) => {
                        if ws.send(Message::Pong(p)).await.is_err() {
                            break 'ws_loop;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break 'ws_loop,
                    Some(Ok(Message::Frame(_))) => {}
                }
            }
        }
    }

    if attached {
        let _ = client.detach(channel).await;
    }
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

        let mut bad_ch = [0u8; 9];
        bad_ch[0..4].copy_from_slice(&(-1i32).to_le_bytes());
        assert!(decode_hc_header(&bad_ch).is_err());

        let mut bad_len = [0u8; 9];
        bad_len[5..9].copy_from_slice(&((MAX_HC_FRAME_BYTES as i32) + 1).to_le_bytes());
        assert!(decode_hc_header(&bad_len).is_err());

        assert!(version_output_matches_pinned("hc 0.1.23"));
        assert!(version_output_matches_pinned("hc 0.1.23-test"));
        assert!(!version_output_matches_pinned("hc 0.1.22"));
        assert!(!version_output_matches_pinned("hc 0.1.230"));

        // UTF-8 byte boundary truncation never exceeds 256 bytes even with 4-byte emoji.
        let wide = "🦉".repeat(120);
        let trunc = truncate_utf8_bytes(&wide, 256);
        assert!(trunc.len() <= 256);
        assert_eq!(trunc.len(), 256);
    }

    #[tokio::test]
    async fn hc_installer_verifies_sha256_before_unpacking_and_rejects_tampered_cache() {
        let tmp = std::env::temp_dir().join(format!("alex-hc-inst-{}", uuid::Uuid::new_v4()));
        let src_dir = tmp.join("src");
        let tools_dir = tmp.join("tools");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&tools_dir).unwrap();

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
        let fake_bytes = fs::read(&fake_bin).unwrap();
        let good_bin_sha = sha256_hex(&fake_bytes);
        let tgz_bytes = fs::read(&tgz_path).unwrap();
        let good_sha = sha256_hex(&tgz_bytes);
        let bad_sha = "0".repeat(64);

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
            override_binary_sha256: Some(good_bin_sha.clone()),
        };
        let url = format!("http://{addr}/hc.tar.gz");

        // Mismatched SHA-256 MUST fail closed before unpacking anything.
        assert!(
            installer
                .download_verify_and_install(&url, &bad_sha, &tools_dir)
                .await
                .is_err()
        );
        assert!(!tools_dir.join("herdr-core").exists());

        // Exact SHA-256 succeeds and installs herdr-core + hc + digest marker atomically.
        let installed = installer
            .download_verify_and_install(&url, &good_sha, &tools_dir)
            .await
            .expect("verified install");
        assert!(installed.is_file());
        assert!(tools_dir.join("hc").is_file());
        assert!(tools_dir.join(HC_DIGEST_MARKER).is_file());

        #[cfg(unix)]
        {
            let fd = open_dir_nofollow_fd(&tools_dir).unwrap();
            assert!(read_verified_installed_hc_at_fd(fd.as_raw_fd(), Some(&good_sha), &good_bin_sha).is_some());

            // Tampering with BOTH cached binary AND marker MUST STILL FAIL because executable SHA-256 is pinned independently!
            let canary = tmp.join("pwned");
            let evil_script = format!("#!/bin/sh\ntouch {}\necho 'hc 0.1.23'\n", canary.display());
            let evil_sha = sha256_hex(evil_script.as_bytes());
            fs::set_permissions(&installed, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(tools_dir.join("hc"), fs::Permissions::from_mode(0o755)).unwrap();
            fs::write(&installed, &evil_script).unwrap();
            fs::write(tools_dir.join("hc"), &evil_script).unwrap();
            fs::write(tools_dir.join(HC_DIGEST_MARKER), format!("{good_sha}:{evil_sha}\n")).unwrap();
            assert!(
                read_verified_installed_hc_at_fd(fd.as_raw_fd(), Some(&good_sha), &good_bin_sha).is_none(),
                "self-signed tampered marker must be rejected against pinned executable sha256"
            );
            assert!(!canary.exists(), "tampered cached binary must NEVER be executed");
            assert!(path_is_within_dir(&tools_dir.join("hc"), &tools_dir));

            // Partial install (missing `hc`) MUST fail verification.
            fs::remove_file(tools_dir.join("hc")).unwrap();
            assert!(read_verified_installed_hc_at_fd(fd.as_raw_fd(), Some(&good_sha), &good_bin_sha).is_none());
        }

        let _ = srv.await;
        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn hc_runtime_isolated_pty_observe_takeover_and_detach_proof() {
        let tmp = std::env::temp_dir().join(format!("alex-hc-live-{}", uuid::Uuid::new_v4()));
        let layout = AlexVolumeLayout::new(tmp.clone());
        layout.ensure_dirs().unwrap();
        let rt = HcRuntime::new(layout);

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

        // Reattach with observe=false (Take Over), send input, verify echo, detach, verify live!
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

        assert_eq!(
            client.terminal_status(&tid).await.expect("status"),
            TerminalExitStatus::Running
        );
        client.close().await;

        let _ = rt.kill_terminal(&tid).await;
        let _ = rt.stop_server().await;
        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn observe_only_terminal_ws_refuses_takeover_and_stdin_writes() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = std::env::temp_dir().join(format!("alex-hc-ro-ws-{}", uuid::Uuid::new_v4()));
        let layout = AlexVolumeLayout::new(tmp.clone());
        layout.ensure_dirs().unwrap();

        // Self-contained fake framed `herdr-core` binary that speaks generation-1 framed protocol
        // so this test runs deterministically on every Linux/macOS CI runner without network/hc.
        let mock_hc = tmp.join("mock-hc.py");
        let script = r#"#!/usr/bin/env python3
import json, struct, sys

if len(sys.argv) >= 2 and sys.argv[1] == "--version":
    print("hc 0.1.23")
    sys.exit(0)
if len(sys.argv) >= 3 and sys.argv[1] == "server" and sys.argv[2] == "status":
    sys.exit(0)
if len(sys.argv) >= 2 and sys.argv[1] == "connect":
    hello_line = sys.stdin.buffer.readline()
    req = json.loads(hello_line.decode("utf-8"))
    reply = json.dumps({"jsonrpc":"2.0","id":req["id"],"result":{"framed":True,"generation":1}}) + "\n"
    sys.stdout.buffer.write(reply.encode("utf-8"))
    sys.stdout.buffer.flush()
    while True:
        hdr = sys.stdin.buffer.read(9)
        if len(hdr) < 9:
            break
        ch, kind, length = struct.unpack("<iBi", hdr)
        payload = sys.stdin.buffer.read(length) if length > 0 else b""
        if ch == 0 and kind == 0:
            msg = json.loads(payload.decode("utf-8"))
            if msg.get("method") == "terminal.attach":
                if not msg.get("params", {}).get("observe", True):
                    resp = json.dumps({"jsonrpc":"2.0","id":msg["id"],"error":{"message":"takeover_should_never_reach_hc"}}).encode("utf-8")
                else:
                    resp = json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"channel":1}}).encode("utf-8")
                sys.stdout.buffer.write(struct.pack("<iBi", 0, 0, len(resp)) + resp)
                banner = b"DIAG_SANDBOX_OUTPUT\r\n"
                sys.stdout.buffer.write(struct.pack("<iBi", 1, 0, len(banner)) + banner)
                sys.stdout.buffer.flush()
        elif ch == 1 and kind == 2:
            break
"#;
        fs::write(&mock_hc, script).unwrap();
        fs::set_permissions(&mock_hc, fs::Permissions::from_mode(0o755)).unwrap();

        let state_dir = tmp.join("state");
        let cfg_dir = tmp.join("cfg");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&cfg_dir).unwrap();

        let client_hc = HcFramedClient::connect(
            &VerifiedHcBinary::from_external_path(mock_hc),
            &tmp.join("hc.sock"),
            &state_dir,
            &cfg_dir,
        )
        .await
        .expect("connect mock framed hc");

        let (server_io, mut client_io) = tokio::io::duplex(64 * 1024);
        let ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
        let server_task = tokio::spawn(async move {
            serve_job_terminal_websocket_with_client(
                client_hc,
                server_io,
                ws_key,
                "term-diag-1".into(),
                false,
                true, // server-enforced observe_only!
            )
            .await;
        });

        // Read HTTP 101 handshake from server
        let mut hdr_buf = Vec::new();
        let mut byte = [0u8; 1];
        while !hdr_buf.ends_with(b"\r\n\r\n") {
            client_io.read_exact(&mut byte).await.unwrap();
            hdr_buf.push(byte[0]);
        }
        assert!(String::from_utf8_lossy(&hdr_buf).starts_with("HTTP/1.1 101 "));

        let mut ws = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;

        // 1. Expect attached event with observe=true AND observe_only=true
        let first = ws.next().await.unwrap().unwrap();
        let first_json: Value = serde_json::from_str(first.to_text().unwrap()).unwrap();
        assert_eq!(first_json["type"], "attached");
        assert_eq!(first_json["observe"], true);
        assert_eq!(first_json["observe_only"], true);

        // Drain initial PTY output frame
        let out_frame = ws.next().await.unwrap().unwrap();
        assert!(matches!(out_frame, Message::Binary(b) if String::from_utf8_lossy(&b).contains("DIAG_SANDBOX_OUTPUT")));

        // 2. Attempt `take_over` -> MUST be refused with code="observe_only"!
        ws.send(Message::Text(json!({ "type": "take_over" }).to_string().into()))
            .await
            .unwrap();
        let err1 = ws.next().await.unwrap().unwrap();
        let err1_json: Value = serde_json::from_str(err1.to_text().unwrap()).unwrap();
        assert_eq!(err1_json["type"], "error");
        assert_eq!(err1_json["code"], "observe_only");

        // 3. Attempt text input & binary input -> BOTH MUST be refused!
        ws.send(Message::Text(json!({ "type": "input", "data": "rm -rf /\n" }).to_string().into()))
            .await
            .unwrap();
        let err2 = ws.next().await.unwrap().unwrap();
        let err2_json: Value = serde_json::from_str(err2.to_text().unwrap()).unwrap();
        assert_eq!(err2_json["type"], "error");

        ws.send(Message::Binary(b"ls\n".to_vec().into())).await.unwrap();
        let err3 = ws.next().await.unwrap().unwrap();
        let err3_json: Value = serde_json::from_str(err3.to_text().unwrap()).unwrap();
        assert_eq!(err3_json["type"], "error");

        ws.send(Message::Text(json!({ "type": "detach" }).to_string().into()))
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(3), server_task).await;
        let _ = fs::remove_dir_all(&tmp);
    }
}
