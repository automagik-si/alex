//! RFC 0007 `/alex` persistent volume layout & Git-versioned Alex Identity Repo (`alex.identity.v1`).
//!
//! Strictly separates:
//! - `/alex/repo/`    — portable, user-owned Git identity boundary (`identity.json`, `SOUL.md`,
//!                      `pet/`, `voice/voice.json`, `workflows/`, `memory/`)
//! - `/alex/runtime/` — strictly non-Git private runtime state (`tools/`, `auth/`, `jobs/`,
//!                      `traces/`, `voice-raw/`, `pet-drafts/`, `daemon/`) that survives OCI upgrades.
//!
//! Zero bloat added to `crates/alex-harness` or `crates/alex-agentd`.

use std::collections::HashMap;
use std::fmt;
use std::fs::{self, File};
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

pub const IDENTITY_SCHEMA_V1: &str = "alex.identity.v1";
pub const DEFAULT_VOXCPM2_BASE_SHA: &str = "7936080b41163874f38610f46f438e2c0757f9fd";
pub const MAX_SOUL_BYTES: usize = 64 * 1024;
pub const MAX_NAME_CHARS: usize = 64;
pub const MAX_TAGLINE_CHARS: usize = 160;
pub const MAX_HANDLE_CHARS: usize = 64;
pub const WCAG_AA_TEXT_RATIO: f64 = 4.5;
pub const WCAG_AA_CONTROL_RATIO: f64 = 3.0;

const MANAGED_IDENTITY_PATHS: &[&str] = &[".gitignore", "identity.json", "SOUL.md", "voice/voice.json"];
const MANAGED_COMMIT_TRAILER: &str = "Alex-Managed-Identity: v1";

/// Typed error for `/_alex/identity*` operations so HTTP handlers return exact status codes.
#[derive(Debug, Clone)]
pub enum IdentityError {
    InvalidInput(String),
    Conflict(String),
    Internal(String),
}

impl IdentityError {
    pub fn http_status(&self) -> u16 {
        match self {
            Self::InvalidInput(_) => 400,
            Self::Conflict(_) => 409,
            Self::Internal(_) => 500,
        }
    }
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(m) | Self::Conflict(m) | Self::Internal(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for IdentityError {}

/// Canonical `.gitignore` enforced inside `/alex/repo/` so private runtime state,
/// credentials, raw voice audio, model weights, and traces never enter Git.
pub const REPO_GITIGNORE: &str = "\
# RFC 0007: strictly block private runtime state, credentials, raw audio, weights & logs
.env
.env.*
*.key
*.pem
*.p12
*.pfx
*secret*
*token*
*credential*
*.wav
*.flac
*.mp3
*.ogg
*.m4a
*.webm
*.safetensors
*.pt
*.pth
*.ckpt
*.bin
*.gguf
*.onnx
*.log
*.jsonl
*.sqlite
*.sqlite3
*.db
runtime/
voice-raw/
pet-drafts/
traces/
jobs/
auth/
chats/
.DS_Store
";

pub const DEFAULT_SOUL_MD: &str = "\
# Alex

You are Alex — calm, perceptive, direct, and genuinely useful.

## Principles
- Speak plainly and concisely; lead with the answer or action.
- Preserve truth, evidence, and user agency at every step.
- Keep private runtime state, credentials, and raw media strictly out of portable identity commits.
";

/// Directory layout of the persistent `/alex` volume (RFC 0007 §3.1).
#[derive(Debug, Clone)]
pub struct AlexVolumeLayout {
    pub root: PathBuf,
    pub repo_dir: PathBuf,
    pub pet_dir: PathBuf,
    pub voice_dir: PathBuf,
    pub workflows_dir: PathBuf,
    pub memory_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub tools_dir: PathBuf,
    pub auth_dir: PathBuf,
    pub jobs_dir: PathBuf,
    pub traces_dir: PathBuf,
    pub voice_raw_dir: PathBuf,
    pub pet_drafts_dir: PathBuf,
    pub daemon_dir: PathBuf,
    pub incidents_dir: PathBuf,
}

impl AlexVolumeLayout {
    pub fn new(root: PathBuf) -> Self {
        let repo_dir = root.join("repo");
        let runtime_dir = root.join("runtime");
        Self {
            pet_dir: repo_dir.join("pet"),
            voice_dir: repo_dir.join("voice"),
            workflows_dir: repo_dir.join("workflows"),
            memory_dir: repo_dir.join("memory"),
            tools_dir: runtime_dir.join("tools"),
            auth_dir: runtime_dir.join("auth"),
            jobs_dir: runtime_dir.join("jobs"),
            traces_dir: runtime_dir.join("traces"),
            voice_raw_dir: runtime_dir.join("voice-raw"),
            pet_drafts_dir: runtime_dir.join("pet-drafts"),
            daemon_dir: runtime_dir.join("daemon"),
            incidents_dir: runtime_dir.join("incidents"),
            repo_dir,
            runtime_dir,
            root,
        }
    }

    pub fn identity_json_path(&self) -> PathBuf {
        self.repo_dir.join("identity.json")
    }

    pub fn soul_md_path(&self) -> PathBuf {
        self.repo_dir.join("SOUL.md")
    }

    pub fn voice_json_path(&self) -> PathBuf {
        self.voice_dir.join("voice.json")
    }

    pub fn gitignore_path(&self) -> PathBuf {
        self.repo_dir.join(".gitignore")
    }

    pub fn jobs_jsonl_path(&self) -> PathBuf {
        self.jobs_dir.join("jobs.jsonl")
    }

    pub fn volume_lock_path(&self) -> PathBuf {
        self.daemon_dir.join("volume.lock")
    }

    pub fn oidc_owner_json_path(&self) -> PathBuf {
        self.auth_dir.join("oidc_owner.json")
    }

    pub fn diagnose_policy_path(&self) -> PathBuf {
        self.runtime_dir.join("diagnose_policy.json")
    }

    pub fn incidents_ledger_path(&self) -> PathBuf {
        self.incidents_dir.join("ledger.json")
    }

    pub fn cards_dir(&self) -> PathBuf {
        self.repo_dir.join(".alex").join("cards")
    }

    pub fn settings_dir(&self) -> PathBuf {
        self.repo_dir.join(".alex").join("settings")
    }

    /// Ensure the complete `/alex/{repo,runtime}/*` directory hierarchy exists with strict permissions
    /// and symlink confinement.
    pub fn ensure_dirs(&self) -> Result<()> {
        ensure_dir_nofollow(&self.root, None)?;
        ensure_confined_dir(&self.root, &["repo"], None)?;
        ensure_confined_dir(&self.root, &["repo", "pet"], None)?;
        ensure_confined_dir(&self.root, &["repo", "voice"], None)?;
        ensure_confined_dir(&self.root, &["repo", "workflows"], None)?;
        ensure_confined_dir(&self.root, &["repo", "memory"], None)?;
        ensure_confined_dir(&self.root, &["runtime"], None)?;
        ensure_confined_dir(&self.root, &["runtime", "tools"], None)?;
        for private in ["auth", "jobs", "traces", "voice-raw", "pet-drafts", "daemon", "incidents"] {
            ensure_confined_dir(&self.root, &["runtime", private], Some(0o700))?;
        }
        Ok(())
    }
}

/// Exclusive process lock bound to `<alex_dir>/runtime/daemon/volume.lock`.
/// Held for the full daemon lifetime so two daemons cannot claim or reconcile the same `/alex` volume.
pub struct VolumeLock {
    _file: File,
}

impl VolumeLock {
    pub fn acquire(layout: &AlexVolumeLayout) -> Result<Self> {
        ensure_dir_nofollow(&layout.root, None)?;
        ensure_confined_dir(&layout.root, &["runtime"], None)?;
        ensure_confined_dir(&layout.root, &["runtime", "daemon"], Some(0o700))?;
        let file = open_regular_file_confined(&layout.daemon_dir, "volume.lock", true, false, true, Some(0o600))
            .with_context(|| format!("opening volume lock {}", layout.volume_lock_path().display()))?;
        #[cfg(unix)]
        {
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::WouldBlock {
                    bail!(
                        "alex volume `{}` is already locked by another running daemon",
                        layout.root.display()
                    );
                }
                return Err(err).with_context(|| {
                    format!("locking volume lock {}", layout.volume_lock_path().display())
                });
            }
        }
        Ok(Self { _file: file })
    }
}

impl Drop for VolumeLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        unsafe {
            let _ = libc::flock(self._file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityCreator {
    pub handle: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaletteSeed {
    pub bg: String,
    pub fg: String,
    pub accent: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityManifest {
    pub schema: String,
    pub name: String,
    pub tagline: String,
    pub creator: IdentityCreator,
    pub night: PaletteSeed,
    pub day: PaletteSeed,
    pub orb: [String; 2],
    pub tui: String,
}

impl Default for IdentityManifest {
    fn default() -> Self {
        Self {
            schema: IDENTITY_SCHEMA_V1.to_string(),
            name: "Alex".to_string(),
            tagline: "Open intelligence, shaped by you".to_string(),
            creator: IdentityCreator {
                handle: "owner".to_string(),
            },
            night: PaletteSeed {
                bg: "#0f0d0c".to_string(),
                fg: "#ebe6da".to_string(),
                accent: "#d9b45a".to_string(),
            },
            day: PaletteSeed {
                bg: "#faf7f0".to_string(),
                fg: "#302820".to_string(),
                accent: "#805814".to_string(),
            },
            orb: ["#e6c088".to_string(), "#cf9478".to_string()],
            tui: "#d9b45a".to_string(),
        }
    }
}

impl IdentityManifest {
    /// Validate schema version, field bounds, hex color syntax, and WCAG 2.2 AA contrast ratios.
    pub fn validate(&self) -> Result<()> {
        if self.schema != IDENTITY_SCHEMA_V1 {
            bail!(
                "unsupported identity schema `{}` (expected `{IDENTITY_SCHEMA_V1}`)",
                self.schema
            );
        }
        validate_clean_text("name", &self.name, 1, MAX_NAME_CHARS)?;
        validate_clean_text("tagline", &self.tagline, 1, MAX_TAGLINE_CHARS)?;
        validate_clean_text("creator.handle", &self.creator.handle, 1, MAX_HANDLE_CHARS)?;

        validate_palette("night", &self.night)?;
        validate_palette("day", &self.day)?;
        let _ = parse_hex_rgb(&self.orb[0]).context("invalid orb[0] color")?;
        let _ = parse_hex_rgb(&self.orb[1]).context("invalid orb[1] color")?;
        let _ = parse_hex_rgb(&self.tui).context("invalid tui accent color")?;
        Ok(())
    }
}

/// Portable voice metadata stored in `/alex/repo/voice/voice.json`.
/// Never contains raw audio, PII, or credentials — only opaque digests and consent refs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceConfig {
    pub provider: String,
    pub base_model_sha: String,
    pub adapter_sha256: Option<String>,
    pub consent_ref: Option<String>,
    pub sample_rate_hz: u32,
}

impl Default for VoiceConfig {
    fn default() -> Self {
        Self {
            provider: "openbmb/VoxCPM2".to_string(),
            base_model_sha: DEFAULT_VOXCPM2_BASE_SHA.to_string(),
            adapter_sha256: None,
            consent_ref: None,
            sample_rate_hz: 48_000,
        }
    }
}

impl VoiceConfig {
    pub fn validate(&self) -> Result<()> {
        validate_clean_text("voice.provider", &self.provider, 1, 96)?;
        if !is_hex_len(&self.base_model_sha, 40) && !is_hex_len(&self.base_model_sha, 64) {
            bail!("voice.base_model_sha must be a 40-hex commit SHA or 64-hex SHA-256 digest");
        }
        if let Some(ref sha) = self.adapter_sha256 {
            let clean = sha.strip_prefix("sha256:").unwrap_or(sha.as_str());
            if !is_hex_len(clean, 64) {
                bail!("voice.adapter_sha256 must be a 64-hex SHA-256 digest");
            }
            if self.consent_ref.as_deref().map(str::trim).unwrap_or("").is_empty() {
                bail!("voice.consent_ref is required whenever voice.adapter_sha256 is set");
            }
        }
        if let Some(ref consent) = self.consent_ref {
            validate_clean_text("voice.consent_ref", consent, 1, 128)?;
            if consent.contains('/') || consent.contains('\\') || consent.contains("..") {
                bail!("voice.consent_ref must be an opaque identifier, not a filesystem path");
            }
        }
        if !(8_000..=96_000).contains(&self.sample_rate_hz) {
            bail!("voice.sample_rate_hz must be between 8000 and 96000");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityUpdateRequest {
    pub identity: IdentityManifest,
    #[serde(default)]
    pub soul: Option<String>,
    #[serde(default)]
    pub voice: Option<VoiceConfig>,
    #[serde(default)]
    pub commit_message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentitySnapshot {
    pub identity: IdentityManifest,
    pub soul: String,
    pub voice: VoiceConfig,
    pub head_sha: Option<String>,
    pub commit_count: u64,
    pub has_custom_pet: bool,
}

/// Application-managed Git identity repository manager with serialized commit locking.
pub struct IdentityRepo {
    layout: AlexVolumeLayout,
    git_lock: Mutex<()>,
}

impl IdentityRepo {
    /// Initialize `/alex/{repo,runtime}` layout idempotently and ensure an initial Git commit exists.
    pub fn open_or_init(layout: AlexVolumeLayout) -> Result<Self> {
        layout.ensure_dirs()?;
        let repo = Self {
            layout,
            git_lock: Mutex::new(()),
        };
        repo.ensure_git_bootstrap()?;
        // Validate the committed HEAD snapshot fail-closed at startup.
        repo.read_snapshot_sync().map_err(|e| anyhow!("{e}"))?;
        Ok(repo)
    }

    pub fn layout(&self) -> &AlexVolumeLayout {
        &self.layout
    }

    pub(crate) async fn lock_repo(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.git_lock.lock().await
    }

    pub(crate) fn head_info_locked(&self, _guard: &tokio::sync::MutexGuard<'_, ()>) -> (Option<String>, u64) {
        (self.head_sha_sync(), self.commit_count_sync())
    }

    pub(crate) fn commit_scoped_changes_locked(
        &self,
        _guard: &tokio::sync::MutexGuard<'_, ()>,
        changes: &[(&str, Option<Vec<u8>>)],
        message: &str,
        trailer: &str,
    ) -> Result<bool, IdentityError> {
        let old_head = self
            .head_sha_checked_sync()
            .map_err(|e| IdentityError::Internal(format!("{e:#}")))?;
        self.commit_managed_transaction_with_trailer(old_head.as_deref(), changes, message, trailer)
    }

    fn ensure_git_bootstrap(&self) -> Result<()> {
        let git_dir = self.layout.repo_dir.join(".git");
        if !git_dir.exists() {
            let out = run_git(&self.layout.repo_dir, &["init", "-b", "main"])
                .or_else(|_| run_git(&self.layout.repo_dir, &["init"]))?;
            if !out.status.success() {
                bail!(
                    "git init failed in {}: {}",
                    self.layout.repo_dir.display(),
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
        }

        let head = self.head_sha_checked_sync()?;
        let existing_tree = match head.as_deref() {
            Some(sha) => self.read_tree_entries_sync(sha)?,
            None => HashMap::new(),
        };

        let mut changes: Vec<(&str, Option<Vec<u8>>)> = Vec::new();
        if !existing_tree.contains_key(".gitignore") {
            let content = read_existing_regular_or_default(
                &self.layout.repo_dir,
                ".gitignore",
                REPO_GITIGNORE.as_bytes(),
            )?;
            changes.push((".gitignore", Some(content)));
        }
        if !existing_tree.contains_key("identity.json") {
            let default_id = IdentityManifest::default();
            default_id.validate()?;
            let mut default_bytes = serde_json::to_string_pretty(&default_id)?;
            default_bytes.push('\n');
            let content = read_existing_regular_or_default(
                &self.layout.repo_dir,
                "identity.json",
                default_bytes.as_bytes(),
            )?;
            let parsed: IdentityManifest =
                serde_json::from_slice(&content).context("parsing existing identity.json")?;
            parsed.validate()?;
            changes.push(("identity.json", Some(content)));
        }
        if !existing_tree.contains_key("SOUL.md") {
            let content = read_existing_regular_or_default(
                &self.layout.repo_dir,
                "SOUL.md",
                DEFAULT_SOUL_MD.as_bytes(),
            )?;
            validate_soul_bytes(&content)?;
            changes.push(("SOUL.md", Some(content)));
        }
        if !existing_tree.contains_key("voice/voice.json") {
            let default_voice = VoiceConfig::default();
            default_voice.validate()?;
            let mut default_bytes = serde_json::to_string_pretty(&default_voice)?;
            default_bytes.push('\n');
            let content = read_existing_regular_or_default(
                &self.layout.repo_dir,
                "voice/voice.json",
                default_bytes.as_bytes(),
            )?;
            let parsed: VoiceConfig =
                serde_json::from_slice(&content).context("parsing existing voice/voice.json")?;
            parsed.validate()?;
            changes.push(("voice/voice.json", Some(content)));
        }

        if head.is_none() || !changes.is_empty() {
            let _ = self
                .commit_managed_transaction(
                    head.as_deref(),
                    &changes,
                    "chore(identity): initialize alex.identity.v1",
                )
                .map_err(|e| anyhow!("{e}"))?;
        }
        Ok(())
    }

    pub async fn snapshot(&self) -> Result<IdentitySnapshot, IdentityError> {
        let _guard = self.git_lock.lock().await;
        self.read_snapshot_sync()
    }

    pub async fn update(&self, req: IdentityUpdateRequest) -> Result<IdentitySnapshot, IdentityError> {
        req.identity
            .validate()
            .map_err(|e| IdentityError::InvalidInput(format!("{e:#}")))?;
        if let Some(ref soul) = req.soul {
            validate_soul_bytes(soul.as_bytes())
                .map_err(|e| IdentityError::InvalidInput(format!("{e:#}")))?;
        }
        if let Some(ref voice) = req.voice {
            voice
                .validate()
                .map_err(|e| IdentityError::InvalidInput(format!("{e:#}")))?;
        }
        let commit_msg = sanitize_commit_message(
            req.commit_message
                .as_deref()
                .unwrap_or("chore(identity): update alex.identity.v1"),
        );

        let mut id_body = serde_json::to_string_pretty(&req.identity)
            .map_err(|e| IdentityError::Internal(format!("serializing identity.json: {e}")))?;
        id_body.push('\n');

        let mut changes: Vec<(&str, Option<Vec<u8>>)> = vec![("identity.json", Some(id_body.into_bytes()))];
        if let Some(soul) = req.soul {
            changes.push(("SOUL.md", Some(soul.into_bytes())));
        }
        if let Some(ref voice) = req.voice {
            let mut v_body = serde_json::to_string_pretty(voice)
                .map_err(|e| IdentityError::Internal(format!("serializing voice/voice.json: {e}")))?;
            v_body.push('\n');
            changes.push(("voice/voice.json", Some(v_body.into_bytes())));
        }

        let _guard = self.git_lock.lock().await;
        let old_head = self
            .head_sha_checked_sync()
            .map_err(|e| IdentityError::Internal(format!("{e:#}")))?;
        self.commit_managed_transaction(old_head.as_deref(), &changes, &commit_msg)?;
        self.read_snapshot_sync()
    }

    pub async fn revert_last(&self) -> Result<IdentitySnapshot, IdentityError> {
        let _guard = self.git_lock.lock().await;
        let head = self
            .head_sha_sync()
            .ok_or_else(|| IdentityError::Conflict("identity repository has no commits".into()))?;
        let parents = self
            .commit_parents_sync(&head)
            .map_err(|e| IdentityError::Internal(format!("{e:#}")))?;
        if parents.is_empty() {
            return Err(IdentityError::Conflict(
                "cannot revert the initial identity commit".into(),
            ));
        }
        if parents.len() > 1 {
            return Err(IdentityError::Conflict(
                "cannot automatically revert a merge commit".into(),
            ));
        }
        let parent_sha = &parents[0];

        // Verify HEAD is an application-managed identity commit (canonical Git trailer at end of
        // message + application author/committer + managed paths only) so an owner commit editing
        // SOUL.md or mentioning the trailer string in body prose is never undone automatically.
        if !self
            .is_application_managed_commit_sync(&head)
            .map_err(|e| IdentityError::Internal(format!("{e:#}")))?
        {
            return Err(IdentityError::Conflict(
                "HEAD is not an application-managed identity commit; refusing automatic revert".into(),
            ));
        }
        let touched = self
            .commit_touched_paths_sync(&head)
            .map_err(|e| IdentityError::Internal(format!("{e:#}")))?;
        if touched.is_empty() {
            return Err(IdentityError::Conflict(
                "HEAD commit modified no files; nothing to revert".into(),
            ));
        }
        for p in &touched {
            if !MANAGED_IDENTITY_PATHS.contains(&p.as_str()) {
                return Err(IdentityError::Conflict(format!(
                    "HEAD commit modified non-identity path `{p}`; refusing automatic revert"
                )));
            }
        }

        let parent_tree = self
            .read_tree_entries_sync(parent_sha)
            .map_err(|e| IdentityError::Internal(format!("{e:#}")))?;

        let mut owned_changes: Vec<(String, Option<Vec<u8>>)> = Vec::new();
        for p in &touched {
            match parent_tree.get(p) {
                Some(entry) => {
                    if !entry.is_regular_file() {
                        return Err(IdentityError::Internal(format!(
                            "parent revision has non-regular file mode `{}` for `{p}`",
                            entry.mode
                        )));
                    }
                    let bytes = self
                        .read_blob_sync(&entry.oid)
                        .map_err(|e| IdentityError::Internal(format!("{e:#}")))?;
                    if p == "identity.json" {
                        let parsed: IdentityManifest = serde_json::from_slice(&bytes)
                            .map_err(|e| IdentityError::Internal(format!("invalid parent identity.json: {e}")))?;
                        parsed
                            .validate()
                            .map_err(|e| IdentityError::Internal(format!("invalid parent identity.json: {e:#}")))?;
                    } else if p == "SOUL.md" {
                        validate_soul_bytes(&bytes)
                            .map_err(|e| IdentityError::Internal(format!("invalid parent SOUL.md: {e:#}")))?;
                    } else if p == "voice/voice.json" {
                        let parsed: VoiceConfig = serde_json::from_slice(&bytes)
                            .map_err(|e| IdentityError::Internal(format!("invalid parent voice/voice.json: {e}")))?;
                        parsed
                            .validate()
                            .map_err(|e| IdentityError::Internal(format!("invalid parent voice/voice.json: {e:#}")))?;
                    }
                    owned_changes.push((p.clone(), Some(bytes)));
                }
                None => {
                    if p == "identity.json" {
                        return Err(IdentityError::Conflict(
                            "cannot revert to a revision without identity.json".into(),
                        ));
                    }
                    owned_changes.push((p.clone(), None));
                }
            }
        }

        let refs: Vec<(&str, Option<Vec<u8>>)> = owned_changes
            .into_iter()
            .map(|(p, data)| {
                let static_path = MANAGED_IDENTITY_PATHS
                    .iter()
                    .copied()
                    .find(|m| *m == p.as_str())
                    .expect("verified managed path");
                (static_path, data)
            })
            .collect();
        let short_head = &head[..head.len().min(8)];
        let msg = format!("revert(identity): revert {short_head}");
        self.commit_managed_transaction(Some(&head), &refs, &msg)?;
        self.read_snapshot_sync()
    }

    /// Read snapshot directly from the committed `HEAD` Git revision (never following working-tree
    /// symlinks and never serving half-written/uncommitted PUTs).
    fn read_snapshot_sync(&self) -> Result<IdentitySnapshot, IdentityError> {
        let head = self
            .head_sha_sync()
            .ok_or_else(|| IdentityError::Internal("identity repository has no HEAD commit".into()))?;
        let entries = self
            .read_tree_entries_sync(&head)
            .map_err(|e| IdentityError::Internal(format!("{e:#}")))?;

        let id_entry = entries
            .get("identity.json")
            .ok_or_else(|| IdentityError::Internal("HEAD commit is missing identity.json".into()))?;
        if !id_entry.is_regular_file() {
            return Err(IdentityError::Internal(format!(
                "refusing non-regular file mode `{}` for identity.json",
                id_entry.mode
            )));
        }
        let id_bytes = self
            .read_blob_sync(&id_entry.oid)
            .map_err(|e| IdentityError::Internal(format!("{e:#}")))?;
        let identity: IdentityManifest = serde_json::from_slice(&id_bytes)
            .map_err(|e| IdentityError::Internal(format!("parsing identity.json: {e}")))?;
        identity
            .validate()
            .map_err(|e| IdentityError::Internal(format!("validating identity.json: {e:#}")))?;

        let soul = match entries.get("SOUL.md") {
            Some(entry) => {
                if !entry.is_regular_file() {
                    return Err(IdentityError::Internal(format!(
                        "refusing non-regular file mode `{}` for SOUL.md",
                        entry.mode
                    )));
                }
                let bytes = self
                    .read_blob_sync(&entry.oid)
                    .map_err(|e| IdentityError::Internal(format!("{e:#}")))?;
                validate_soul_bytes(&bytes)
                    .map_err(|e| IdentityError::Internal(format!("validating SOUL.md: {e:#}")))?;
                String::from_utf8(bytes)
                    .map_err(|e| IdentityError::Internal(format!("SOUL.md is not valid UTF-8: {e}")))?
            }
            None => DEFAULT_SOUL_MD.to_string(),
        };

        let voice = match entries.get("voice/voice.json") {
            Some(entry) => {
                if !entry.is_regular_file() {
                    return Err(IdentityError::Internal(format!(
                        "refusing non-regular file mode `{}` for voice/voice.json",
                        entry.mode
                    )));
                }
                let bytes = self
                    .read_blob_sync(&entry.oid)
                    .map_err(|e| IdentityError::Internal(format!("{e:#}")))?;
                let parsed: VoiceConfig = serde_json::from_slice(&bytes)
                    .map_err(|e| IdentityError::Internal(format!("parsing voice/voice.json: {e}")))?;
                parsed
                    .validate()
                    .map_err(|e| IdentityError::Internal(format!("validating voice/voice.json: {e:#}")))?;
                parsed
            }
            None => VoiceConfig::default(),
        };

        let has_custom_pet = match entries.get("pet/pet.json") {
            Some(entry) if entry.is_regular_file() => true,
            Some(entry) => {
                return Err(IdentityError::Internal(format!(
                    "refusing non-regular file mode `{}` for pet/pet.json",
                    entry.mode
                )));
            }
            None => false,
        };

        Ok(IdentitySnapshot {
            identity,
            soul,
            voice,
            head_sha: Some(head),
            commit_count: self.commit_count_sync(),
            has_custom_pet,
        })
    }

    /// Atomically commit ONLY the requested managed identity paths using an isolated temporary Git
    /// index so unrelated user-staged files in `.git/index` are never touched or committed.
    ///
    /// Order of operations guarantees zero partial leaks on failure:
    /// 1. Stage all worktree replacements into FD-anchored `O_NOFOLLOW` temp files (fails before
    ///    mutating Git if any worktree path/parent was replaced with a symlink).
    /// 2. Write blobs (`git hash-object -w`), update isolated `GIT_INDEX_FILE` initialized from
    ///    `HEAD`, `git write-tree`, skip if tree unchanged, `git commit-tree`, CAS `git update-ref`.
    /// 3. Update ONLY the managed paths in the default `.git/index` and atomically `renameat`
    ///    (or `unlinkat`) the worktree files.
    fn commit_managed_transaction(
        &self,
        expected_old_head: Option<&str>,
        changes: &[(&str, Option<Vec<u8>>)],
        message: &str,
    ) -> Result<bool, IdentityError> {
        self.commit_managed_transaction_with_trailer(
            expected_old_head,
            changes,
            message,
            MANAGED_COMMIT_TRAILER,
        )
    }

    fn commit_managed_transaction_with_trailer(
        &self,
        expected_old_head: Option<&str>,
        changes: &[(&str, Option<Vec<u8>>)],
        message: &str,
        trailer: &str,
    ) -> Result<bool, IdentityError> {
        // Snapshot exact prior default-index entries (all stages) and worktree contents for ONLY
        // the target managed paths. Refuse upfront if any target path has an unresolved merge conflict.
        let mut prior_index_entries: HashMap<&str, Vec<(String, String, String)>> = HashMap::new();
        let mut prior_worktree_bytes: HashMap<&str, Option<Vec<u8>>> = HashMap::new();
        for (rel_path, _) in changes {
            let entries = self
                .read_default_index_entries_sync(rel_path)
                .map_err(|e| IdentityError::Internal(format!("{e:#}")))?;
            if entries.iter().any(|(_, _, stage)| stage != "0") {
                return Err(IdentityError::Conflict(format!(
                    "managed path `{rel_path}` has unresolved Git merge conflicts in the index"
                )));
            }
            prior_index_entries.insert(*rel_path, entries);
            prior_worktree_bytes.insert(
                *rel_path,
                read_existing_regular_optional(&self.layout.repo_dir, rel_path)
                    .map_err(|e| IdentityError::Internal(format!("{e:#}")))?,
            );
        }

        // 1. Prepare FD-anchored worktree temp files BEFORE touching Git.
        let mut staged_writes: Vec<(&str, StagedWrite)> = Vec::new();
        let mut removals: Vec<&str> = Vec::new();
        for (rel_path, opt_bytes) in changes {
            match opt_bytes {
                Some(bytes) => {
                    let sw = StagedWrite::prepare(&self.layout.repo_dir, rel_path, bytes, 0o644)
                        .map_err(|e| IdentityError::Internal(format!("{e:#}")))?;
                    staged_writes.push((*rel_path, sw));
                }
                None => {
                    removals.push(rel_path);
                }
            }
        }

        // 2. Build the new tree in an isolated temporary Git index outside /alex/repo/.
        ensure_confined_dir(&self.layout.root, &["runtime", "daemon"], Some(0o700))
            .map_err(|e| IdentityError::Internal(format!("{e:#}")))?;
        let tmp_index_path = self
            .layout
            .daemon_dir
            .join(format!("git-index.{}.tmp", uuid::Uuid::new_v4()));
        let _tmp_index_guard = TempFileGuard(tmp_index_path.clone());

        if let Some(head_sha) = expected_old_head {
            let out = run_git_with_index(&self.layout.repo_dir, &tmp_index_path, &["read-tree", head_sha])
                .map_err(|e| IdentityError::Internal(format!("{e:#}")))?;
            if !out.status.success() {
                return Err(IdentityError::Internal(format!(
                    "git read-tree failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                )));
            }
        }

        let mut blob_updates: Vec<(&str, Option<String>)> = Vec::with_capacity(changes.len());
        for (rel_path, opt_bytes) in changes {
            match opt_bytes {
                Some(bytes) => {
                    let oid = self
                        .hash_object_write_sync(bytes)
                        .map_err(|e| IdentityError::Internal(format!("{e:#}")))?;
                    let cacheinfo = format!("100644,{oid},{rel_path}");
                    let out = run_git_with_index(
                        &self.layout.repo_dir,
                        &tmp_index_path,
                        &["update-index", "--add", "--cacheinfo", &cacheinfo],
                    )
                    .map_err(|e| IdentityError::Internal(format!("{e:#}")))?;
                    if !out.status.success() {
                        return Err(IdentityError::Internal(format!(
                            "git update-index failed for {rel_path}: {}",
                            String::from_utf8_lossy(&out.stderr).trim()
                        )));
                    }
                    blob_updates.push((*rel_path, Some(oid)));
                }
                None => {
                    let out = run_git_with_index(
                        &self.layout.repo_dir,
                        &tmp_index_path,
                        &["update-index", "--force-remove", "--", rel_path],
                    )
                    .map_err(|e| IdentityError::Internal(format!("{e:#}")))?;
                    if !out.status.success() {
                        return Err(IdentityError::Internal(format!(
                            "git update-index --force-remove failed for {rel_path}: {}",
                            String::from_utf8_lossy(&out.stderr).trim()
                        )));
                    }
                    blob_updates.push((*rel_path, None));
                }
            }
        }

        let wt_out = run_git_with_index(&self.layout.repo_dir, &tmp_index_path, &["write-tree"])
            .map_err(|e| IdentityError::Internal(format!("{e:#}")))?;
        if !wt_out.status.success() {
            return Err(IdentityError::Internal(format!(
                "git write-tree failed: {}",
                String::from_utf8_lossy(&wt_out.stderr).trim()
            )));
        }
        let new_tree = String::from_utf8_lossy(&wt_out.stdout).trim().to_string();

        // Check if the new tree differs from expected HEAD^{tree}.
        if let Some(head_sha) = expected_old_head {
            let head_tree_out = run_git(&self.layout.repo_dir, &["rev-parse", &format!("{head_sha}^{{tree}}")])
                .map_err(|e| IdentityError::Internal(format!("{e:#}")))?;
            if head_tree_out.status.success()
                && String::from_utf8_lossy(&head_tree_out.stdout).trim() == new_tree
            {
                for (_, sw) in staged_writes {
                    sw.commit().map_err(|e| IdentityError::Internal(format!("{e:#}")))?;
                }
                for rel_path in removals {
                    let _ = unlink_confined_if_exists(&self.layout.repo_dir, rel_path);
                }
                return Ok(false);
            }
        }

        // Create the commit object with our application-managed trailer and atomically advance HEAD
        // using explicit CAS old-OID (all-zero OID when HEAD is expected to be unborn).
        let full_message = format!("{message}\n\n{trailer}");
        let mut ct_args = vec!["commit-tree", new_tree.as_str()];
        if let Some(head_sha) = expected_old_head {
            ct_args.push("-p");
            ct_args.push(head_sha);
        }
        ct_args.push("-m");
        ct_args.push(&full_message);
        let ct_out = run_git(&self.layout.repo_dir, &ct_args)
            .map_err(|e| IdentityError::Internal(format!("{e:#}")))?;
        if !ct_out.status.success() {
            return Err(IdentityError::Internal(format!(
                "git commit-tree failed: {}",
                String::from_utf8_lossy(&ct_out.stderr).trim()
            )));
        }
        let new_commit = String::from_utf8_lossy(&ct_out.stdout).trim().to_string();
        let zero_oid = "0".repeat(new_commit.len());
        let cas_old = expected_old_head.unwrap_or(zero_oid.as_str());

        let ur_out = run_git(
            &self.layout.repo_dir,
            &["update-ref", "-m", message, "HEAD", new_commit.as_str(), cas_old],
        )
        .map_err(|e| IdentityError::Internal(format!("{e:#}")))?;
        if !ur_out.status.success() {
            let stderr = String::from_utf8_lossy(&ur_out.stderr).trim().to_string();
            // Locale-independent CAS detection: return 409 ONLY if HEAD was read reliably and
            // differs from expected_old_head; unreadable HEAD / I/O errors return 500.
            if let Ok(observed_head) = self.head_sha_checked_sync()
                && observed_head.as_deref() != expected_old_head
            {
                return Err(IdentityError::Conflict(format!(
                    "git update-ref CAS conflict (concurrent repository modification): {stderr}"
                )));
            }
            return Err(IdentityError::Internal(format!(
                "git update-ref failed: {stderr}"
            )));
        }

        // 3. Sync ONLY the committed managed paths into the default index and worktree.
        // If either step fails, roll back HEAD, default index, and already-renamed worktree files
        // so a 500 error never leaves the new identity visible to GET.
        let mut updated_index_paths: Vec<&str> = Vec::new();
        let mut committed_worktree_paths: Vec<&str> = Vec::new();
        let publish_res: Result<()> = (|| {
            for (rel_path, opt_oid) in &blob_updates {
                let out = match opt_oid {
                    Some(oid) => {
                        let cacheinfo = format!("100644,{oid},{rel_path}");
                        run_git(
                            &self.layout.repo_dir,
                            &["update-index", "--add", "--cacheinfo", &cacheinfo],
                        )?
                    }
                    None => run_git(
                        &self.layout.repo_dir,
                        &["update-index", "--force-remove", "--", rel_path],
                    )?,
                };
                if !out.status.success() {
                    bail!(
                        "default git index update failed for `{rel_path}`: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    );
                }
                updated_index_paths.push(*rel_path);
            }
            for (rel_path, sw) in staged_writes {
                sw.commit()?;
                committed_worktree_paths.push(rel_path);
            }
            for rel_path in removals {
                unlink_confined_if_exists(&self.layout.repo_dir, rel_path)?;
                committed_worktree_paths.push(rel_path);
            }
            Ok(())
        })();

        if let Err(err) = publish_res {
            self.rollback_post_ref_update(
                expected_old_head,
                &new_commit,
                &prior_index_entries,
                &prior_worktree_bytes,
                &updated_index_paths,
                &committed_worktree_paths,
            );
            return Err(IdentityError::Internal(format!("{err:#}")));
        }

        Ok(true)
    }

    fn rollback_post_ref_update(
        &self,
        expected_old_head: Option<&str>,
        new_commit: &str,
        prior_index_entries: &HashMap<&str, Vec<(String, String, String)>>,
        prior_worktree_bytes: &HashMap<&str, Option<Vec<u8>>>,
        updated_index_paths: &[&str],
        committed_worktree_paths: &[&str],
    ) {
        match expected_old_head {
            Some(old_sha) => {
                let _ = run_git(
                    &self.layout.repo_dir,
                    &["update-ref", "-m", "rollback failed identity update", "HEAD", old_sha, new_commit],
                );
            }
            None => {
                let _ = run_git(
                    &self.layout.repo_dir,
                    &["update-ref", "-d", "HEAD", new_commit],
                );
            }
        }
        for rel_path in updated_index_paths {
            let entries = prior_index_entries.get(rel_path).map(Vec::as_slice).unwrap_or(&[]);
            if entries.is_empty() {
                let _ = run_git(
                    &self.layout.repo_dir,
                    &["update-index", "--force-remove", "--", rel_path],
                );
            } else {
                let mut info = String::new();
                for (mode, oid, stage) in entries {
                    info.push_str(&format!("{mode} {oid} {stage}\t{rel_path}\n"));
                }
                let _ = self.apply_index_info_sync(&info);
            }
        }
        for rel_path in committed_worktree_paths {
            match prior_worktree_bytes.get(rel_path).and_then(|v| v.as_ref()) {
                Some(bytes) => {
                    if let Ok(sw) = StagedWrite::prepare(&self.layout.repo_dir, rel_path, bytes, 0o644) {
                        let _ = sw.commit();
                    }
                }
                None => {
                    let _ = unlink_confined_if_exists(&self.layout.repo_dir, rel_path);
                }
            }
        }
    }

    fn apply_index_info_sync(&self, index_info: &str) -> Result<()> {
        let mut child = Command::new("git")
            .arg("-C")
            .arg(&self.layout.repo_dir)
            .args(["update-index", "--index-info"])
            .env("LC_ALL", "C")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_TERMINAL_PROMPT", "0")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .context("spawning git update-index --index-info")?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(index_info.as_bytes())?;
        }
        let out = child.wait_with_output()?;
        if !out.status.success() {
            bail!(
                "git update-index --index-info failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(())
    }

    fn read_default_index_entries_sync(&self, rel_path: &str) -> Result<Vec<(String, String, String)>> {
        let out = run_git(&self.layout.repo_dir, &["ls-files", "-s", "--", rel_path])?;
        if !out.status.success() {
            bail!(
                "git ls-files -s failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let mut entries = Vec::new();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let meta = line.split('\t').next().unwrap_or("");
            let mut parts = meta.split_whitespace();
            let mode = parts.next().unwrap_or("").to_string();
            let oid = parts.next().unwrap_or("").to_string();
            let stage = parts.next().unwrap_or("").to_string();
            if !mode.is_empty() && !oid.is_empty() && !stage.is_empty() {
                entries.push((mode, oid, stage));
            }
        }
        Ok(entries)
    }

    fn head_sha_checked_sync(&self) -> Result<Option<String>> {
        let out = run_git(&self.layout.repo_dir, &["rev-parse", "--verify", "HEAD"])?;
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return Ok(Some(s));
            }
        }
        // Distinguish a valid unborn branch from a broken/unreadable Git repository.
        let sym = run_git(&self.layout.repo_dir, &["symbolic-ref", "-q", "HEAD"])?;
        if sym.status.success() {
            let ref_name = String::from_utf8_lossy(&sym.stdout).trim().to_string();
            if !ref_name.is_empty() {
                let show = run_git(&self.layout.repo_dir, &["show-ref", "--verify", "--quiet", &ref_name])?;
                if show.status.code() == Some(1) {
                    return Ok(None);
                }
            }
        }
        bail!(
            "unable to determine HEAD state: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )
    }

    fn is_application_managed_commit_sync(&self, rev: &str) -> Result<bool> {
        let out = run_git(
            &self.layout.repo_dir,
            &[
                "show",
                "-s",
                "--format=%an\x1f%ae\x1f%cn\x1f%ce\x1f%(trailers:key=Alex-Managed-Identity,valueonly,separator=%x1e)",
                rev,
            ],
        )?;
        if !out.status.success() {
            bail!(
                "git show commit metadata failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let raw = String::from_utf8_lossy(&out.stdout);
        let fields: Vec<&str> = raw.trim_end_matches('\n').split('\x1f').collect();
        if fields.len() != 5 {
            return Ok(false);
        }
        let author_ok = fields[0] == "Alex" && fields[1] == "alex@local";
        let committer_ok = fields[2] == "Alex" && fields[3] == "alex@local";
        let trailer_vals: Vec<&str> = fields[4]
            .split('\x1e')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        Ok(author_ok && committer_ok && trailer_vals.as_slice() == ["v1"])
    }

    fn hash_object_write_sync(&self, bytes: &[u8]) -> Result<String> {
        let mut child = Command::new("git")
            .arg("-C")
            .arg(&self.layout.repo_dir)
            .args(["hash-object", "-w", "--stdin"])
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_TERMINAL_PROMPT", "0")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("spawning git hash-object")?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(bytes).context("writing blob to git hash-object")?;
        }
        let out = child.wait_with_output().context("waiting for git hash-object")?;
        if !out.status.success() {
            bail!(
                "git hash-object failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let oid = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if oid.is_empty() {
            bail!("git hash-object returned empty oid");
        }
        Ok(oid)
    }

    fn read_tree_entries_sync(&self, rev: &str) -> Result<HashMap<String, GitTreeEntry>> {
        let out = run_git(
            &self.layout.repo_dir,
            &[
                "ls-tree",
                "-r",
                "-z",
                rev,
                "--",
                ".gitignore",
                "identity.json",
                "SOUL.md",
                "voice/voice.json",
                "pet/pet.json",
            ],
        )?;
        if !out.status.success() {
            bail!(
                "git ls-tree failed for `{rev}`: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let mut map = HashMap::new();
        for record in out.stdout.split(|&b| b == 0).filter(|s| !s.is_empty()) {
            let Some(tab_pos) = record.iter().position(|&b| b == b'\t') else {
                continue;
            };
            let meta = std::str::from_utf8(&record[..tab_pos]).context("utf8 ls-tree meta")?;
            let path = std::str::from_utf8(&record[tab_pos + 1..]).context("utf8 ls-tree path")?;
            let mut parts = meta.split_whitespace();
            let mode = parts.next().unwrap_or("").to_string();
            let _kind = parts.next().unwrap_or("");
            let oid = parts.next().unwrap_or("").to_string();
            map.insert(path.to_string(), GitTreeEntry { mode, oid });
        }
        Ok(map)
    }

    fn read_blob_sync(&self, oid: &str) -> Result<Vec<u8>> {
        let out = run_git(&self.layout.repo_dir, &["cat-file", "blob", oid])?;
        if !out.status.success() {
            bail!(
                "git cat-file blob `{oid}` failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(out.stdout)
    }

    fn commit_parents_sync(&self, rev: &str) -> Result<Vec<String>> {
        let out = run_git(&self.layout.repo_dir, &["rev-list", "--parents", "-n", "1", rev])?;
        if !out.status.success() {
            bail!(
                "git rev-list --parents failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let line = String::from_utf8_lossy(&out.stdout);
        Ok(line.split_whitespace().skip(1).map(|s| s.to_string()).collect())
    }

    fn commit_touched_paths_sync(&self, rev: &str) -> Result<Vec<String>> {
        let out = run_git(
            &self.layout.repo_dir,
            &["diff-tree", "--no-commit-id", "--name-only", "-r", "-z", "--root", rev],
        )?;
        if !out.status.success() {
            bail!(
                "git diff-tree failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let mut paths = Vec::new();
        for rec in out.stdout.split(|&b| b == 0).filter(|s| !s.is_empty()) {
            paths.push(std::str::from_utf8(rec).context("utf8 diff-tree path")?.to_string());
        }
        Ok(paths)
    }

    fn head_sha_sync(&self) -> Option<String> {
        let out = run_git(&self.layout.repo_dir, &["rev-parse", "--verify", "HEAD"]).ok()?;
        if !out.status.success() {
            return None;
        }
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        (!s.is_empty()).then_some(s)
    }

    fn commit_count_sync(&self) -> u64 {
        run_git(&self.layout.repo_dir, &["rev-list", "--count", "HEAD"])
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u64>().ok())
            .unwrap_or(0)
    }
}

struct GitTreeEntry {
    mode: String,
    oid: String,
}

impl GitTreeEntry {
    fn is_regular_file(&self) -> bool {
        self.mode == "100644" || self.mode == "100755"
    }
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn validate_soul_bytes(bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_SOUL_BYTES {
        bail!("SOUL.md exceeds {MAX_SOUL_BYTES} byte limit");
    }
    if bytes.contains(&0) {
        bail!("SOUL.md must not contain NUL bytes");
    }
    std::str::from_utf8(bytes).context("SOUL.md must be valid UTF-8")?;
    Ok(())
}

fn run_git(repo_dir: &Path, args: &[&str]) -> Result<std::process::Output> {
    Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(["-c", "user.name=Alex", "-c", "user.email=alex@local", "-c", "commit.gpgsign=false"])
        .args(args)
        .env("LC_ALL", "C")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("running git {:?} in {}", args, repo_dir.display()))
}

fn run_git_with_index(repo_dir: &Path, index_file: &Path, args: &[&str]) -> Result<std::process::Output> {
    Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(["-c", "user.name=Alex", "-c", "user.email=alex@local", "-c", "commit.gpgsign=false"])
        .args(args)
        .env("LC_ALL", "C")
        .env("GIT_INDEX_FILE", index_file)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("running git {:?} with isolated index in {}", args, repo_dir.display()))
}

/// Ensure a root directory exists (without following a symlink at `path`), enforce `mode` via
/// `fchmod`, and return the verified open directory descriptor on Unix so callers never reopen by path.
#[cfg(unix)]
pub(crate) fn ensure_dir_nofollow_fd(path: &Path, mode: Option<u32>) -> Result<OwnedFd> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            bail!("refusing symlink directory at {}", path.display());
        }
    } else {
        fs::create_dir_all(path).with_context(|| format!("creating directory {}", path.display()))?;
    }
    let fd = open_dir_fd_nofollow(path)?;
    if let Some(m) = mode {
        enforce_fd_mode(fd.as_raw_fd(), m)
            .with_context(|| format!("enforcing mode {m:04o} on {}", path.display()))?;
    }
    Ok(fd)
}

/// Ensure a root directory exists (without following a symlink at `path`) and enforce `mode` via `fchmod`.
pub(crate) fn ensure_dir_nofollow(path: &Path, mode: Option<u32>) -> Result<()> {
    #[cfg(unix)]
    {
        let _ = ensure_dir_nofollow_fd(path, mode)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                bail!("refusing symlink directory at {}", path.display());
            }
        } else {
            fs::create_dir_all(path).with_context(|| format!("creating directory {}", path.display()))?;
        }
        Ok(())
    }
}

/// Walk and create relative subdirectories anchored to `root` via `openat(..., O_DIRECTORY | O_NOFOLLOW)`,
/// enforcing `mode` on the final directory via `fchmod`, and return the verified final directory FD on Unix.
#[cfg(unix)]
pub(crate) fn ensure_confined_dir_fd(root: &Path, rel_parts: &[&str], final_mode: Option<u32>) -> Result<OwnedFd> {
    let mut dir_fd = open_dir_fd_nofollow(root)?;
    for (idx, part) in rel_parts.iter().enumerate() {
        validate_path_component(part)?;
        let is_last = idx + 1 == rel_parts.len();
        let create_mode = if is_last {
            final_mode.unwrap_or(0o755)
        } else {
            0o755
        };
        let c_part = cstring_from_str(part)?;
        let mk_rc = unsafe { libc::mkdirat(dir_fd.as_raw_fd(), c_part.as_ptr(), create_mode as libc::mode_t) };
        if mk_rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(err).with_context(|| format!("mkdirat `{part}` under {}", root.display()));
            }
        }
        let next_raw = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c_part.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_raw < 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("openat directory `{part}` under {}", root.display()));
        }
        let next_fd = unsafe { OwnedFd::from_raw_fd(next_raw) };
        if is_last && let Some(m) = final_mode {
            enforce_fd_mode(next_fd.as_raw_fd(), m)
                .with_context(|| format!("fchmod {m:04o} on `{part}` under {}", root.display()))?;
        }
        dir_fd = next_fd;
    }
    Ok(dir_fd)
}

/// Walk and create relative subdirectories anchored to `root` via `openat(..., O_DIRECTORY | O_NOFOLLOW)`,
/// enforcing `mode` on the final directory via `fchmod`.
pub(crate) fn ensure_confined_dir(root: &Path, rel_parts: &[&str], final_mode: Option<u32>) -> Result<()> {
    #[cfg(unix)]
    {
        let _ = ensure_confined_dir_fd(root, rel_parts, final_mode)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = final_mode;
        let mut cur = root.to_path_buf();
        for part in rel_parts {
            validate_path_component(part)?;
            cur.push(part);
        }
        fs::create_dir_all(&cur).with_context(|| format!("creating {}", cur.display()))?;
        Ok(())
    }
}

/// Open a regular file strictly inside an already-verified directory descriptor without
/// following symlinks or blocking on FIFOs, verifying `S_IFREG` and enforcing exact Unix mode.
#[cfg(unix)]
pub(crate) fn open_regular_file_at_fd(
    dir_fd: RawFd,
    dir_label: &Path,
    file_name: &str,
    read_write: bool,
    append: bool,
    create: bool,
    enforce_mode: Option<u32>,
) -> Result<File> {
    validate_path_component(file_name)?;
    let c_name = cstring_from_str(file_name)?;
    let mut flags = if read_write {
        libc::O_RDWR
    } else if append {
        libc::O_WRONLY
    } else {
        libc::O_RDONLY
    };
    if append {
        flags |= libc::O_APPEND;
    }
    if create {
        flags |= libc::O_CREAT;
    }
    flags |= libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let create_mode = enforce_mode.unwrap_or(0o600) as libc::c_uint;
    let raw_fd = unsafe { libc::openat(dir_fd, c_name.as_ptr(), flags, create_mode) };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("openat `{file_name}` in {}", dir_label.display()));
    }
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let st = fstat_fd(owned.as_raw_fd())?;
    if (st.st_mode as u32 & libc::S_IFMT as u32) != libc::S_IFREG as u32 {
        bail!(
            "refusing non-regular file `{file_name}` in {}",
            dir_label.display()
        );
    }
    // Clear O_NONBLOCK now that we proved the target is a regular file.
    let cur_fl = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_GETFL) };
    if cur_fl >= 0 && (cur_fl & libc::O_NONBLOCK) != 0 {
        let _ = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_SETFL, cur_fl & !libc::O_NONBLOCK) };
    }
    if let Some(m) = enforce_mode {
        enforce_fd_mode(owned.as_raw_fd(), m)
            .with_context(|| format!("enforcing mode {m:04o} on `{file_name}` in {}", dir_label.display()))?;
    }
    Ok(File::from(owned))
}

/// Open a regular file strictly inside `dir` without following symlinks or blocking on FIFOs,
/// verifying `S_IFREG` and optionally enforcing exact Unix permissions via `fchmod`.
pub(crate) fn open_regular_file_confined(
    dir: &Path,
    file_name: &str,
    read_write: bool,
    append: bool,
    create: bool,
    enforce_mode: Option<u32>,
) -> Result<File> {
    validate_path_component(file_name)?;
    #[cfg(unix)]
    {
        let dir_fd = open_dir_fd_nofollow(dir)?;
        open_regular_file_at_fd(dir_fd.as_raw_fd(), dir, file_name, read_write, append, create, enforce_mode)
    }
    #[cfg(not(unix))]
    {
        let _ = enforce_mode;
        let path = dir.join(file_name);
        let mut opts = fs::OpenOptions::new();
        opts.read(!append || read_write)
            .write(read_write || append)
            .append(append)
            .create(create);
        let file = opts.open(&path).with_context(|| format!("opening {}", path.display()))?;
        if !file.metadata()?.is_file() {
            bail!("refusing non-regular file {}", path.display());
        }
        Ok(file)
    }
}

fn read_existing_regular_optional(repo_root: &Path, rel_path: &str) -> Result<Option<Vec<u8>>> {
    let (parent_parts, leaf) = split_rel_path(rel_path)?;
    #[cfg(unix)]
    {
        let dir_fd = match open_confined_subdir(repo_root, &parent_parts) {
            Ok(fd) => fd,
            Err(e) => {
                if e.downcast_ref::<std::io::Error>()
                    .is_some_and(|ioe| ioe.kind() == std::io::ErrorKind::NotFound)
                {
                    return Ok(None);
                }
                return Err(e);
            }
        };
        let c_leaf = cstring_from_str(leaf)?;
        let raw_fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c_leaf.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if raw_fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(err).with_context(|| format!("opening existing `{rel_path}`"));
        }
        let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let st = fstat_fd(owned.as_raw_fd())?;
        if (st.st_mode as u32 & libc::S_IFMT as u32) != libc::S_IFREG as u32 {
            bail!("refusing non-regular file `{rel_path}` in identity repo");
        }
        let mut file = File::from(owned);
        let mut buf = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut buf)?;
        Ok(Some(buf))
    }
    #[cfg(not(unix))]
    {
        let mut p = repo_root.to_path_buf();
        for part in parent_parts {
            p.push(part);
        }
        p.push(leaf);
        match fs::read(&p) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
}

pub(crate) fn read_confined_regular_optional(root: &Path, rel_path: &str) -> Result<Option<Vec<u8>>> {
    read_existing_regular_optional(root, rel_path)
}

pub(crate) fn write_confined_atomic(root: &Path, rel_path: &str, data: &[u8], file_mode: u32) -> Result<()> {
    StagedWrite::prepare(root, rel_path, data, file_mode)?.commit()
}

fn read_existing_regular_or_default(repo_root: &Path, rel_path: &str, default_bytes: &[u8]) -> Result<Vec<u8>> {
    Ok(read_existing_regular_optional(repo_root, rel_path)?.unwrap_or_else(|| default_bytes.to_vec()))
}

struct StagedWrite {
    #[cfg(unix)]
    dir_fd: OwnedFd,
    #[cfg(not(unix))]
    dir_path: PathBuf,
    tmp_name: String,
    target_name: String,
    committed: bool,
}

impl StagedWrite {
    fn prepare(repo_root: &Path, rel_path: &str, data: &[u8], file_mode: u32) -> Result<Self> {
        let (parent_parts, leaf) = split_rel_path(rel_path)?;
        let tmp_name = format!(".{leaf}.tmp.{}", uuid::Uuid::new_v4());
        #[cfg(unix)]
        {
            if !parent_parts.is_empty() {
                ensure_confined_dir(repo_root, &parent_parts, None)?;
            }
            let dir_fd = open_confined_subdir(repo_root, &parent_parts)?;
            // Reject an existing symlink or directory at target before even creating the commit.
            let c_leaf = cstring_from_str(leaf)?;
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            let st_rc = unsafe {
                libc::fstatat(
                    dir_fd.as_raw_fd(),
                    c_leaf.as_ptr(),
                    &mut st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if st_rc == 0 {
                let kind = st.st_mode as u32 & libc::S_IFMT as u32;
                if kind != libc::S_IFREG as u32 {
                    bail!("refusing to overwrite non-regular file `{rel_path}`");
                }
            } else {
                let err = std::io::Error::last_os_error();
                if err.kind() != std::io::ErrorKind::NotFound {
                    return Err(err).with_context(|| format!("fstatat `{rel_path}`"));
                }
            }

            let c_tmp = cstring_from_str(&tmp_name)?;
            let raw_fd = unsafe {
                libc::openat(
                    dir_fd.as_raw_fd(),
                    c_tmp.as_ptr(),
                    libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    file_mode as libc::c_uint,
                )
            };
            if raw_fd < 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("creating temp file `{tmp_name}` for `{rel_path}`"));
            }
            let mut f = unsafe { File::from_raw_fd(raw_fd) };
            let staged = Self {
                dir_fd,
                tmp_name,
                target_name: leaf.to_string(),
                committed: false,
            };
            f.write_all(data)?;
            f.sync_all()?;
            enforce_fd_mode(f.as_raw_fd(), file_mode)?;
            drop(f);
            Ok(staged)
        }
        #[cfg(not(unix))]
        {
            let _ = file_mode;
            let mut dir_path = repo_root.to_path_buf();
            for part in parent_parts {
                dir_path.push(part);
            }
            fs::create_dir_all(&dir_path)?;
            let tmp_path = dir_path.join(&tmp_name);
            let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&tmp_path)?;
            let staged = Self {
                dir_path,
                tmp_name,
                target_name: leaf.to_string(),
                committed: false,
            };
            f.write_all(data)?;
            f.sync_all()?;
            Ok(staged)
        }
    }

    fn commit(mut self) -> Result<()> {
        #[cfg(unix)]
        {
            let c_tmp = cstring_from_str(&self.tmp_name)?;
            let c_target = cstring_from_str(&self.target_name)?;
            let rc = unsafe {
                libc::renameat(
                    self.dir_fd.as_raw_fd(),
                    c_tmp.as_ptr(),
                    self.dir_fd.as_raw_fd(),
                    c_target.as_ptr(),
                )
            };
            if rc != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("renameat `{}` -> `{}`", self.tmp_name, self.target_name));
            }
            let _ = unsafe { libc::fsync(self.dir_fd.as_raw_fd()) };
            self.committed = true;
            Ok(())
        }
        #[cfg(not(unix))]
        {
            fs::rename(self.dir_path.join(&self.tmp_name), self.dir_path.join(&self.target_name))?;
            self.committed = true;
            Ok(())
        }
    }
}

impl Drop for StagedWrite {
    fn drop(&mut self) {
        if !self.committed {
            #[cfg(unix)]
            if let Ok(c_tmp) = cstring_from_str(&self.tmp_name) {
                unsafe {
                    libc::unlinkat(self.dir_fd.as_raw_fd(), c_tmp.as_ptr(), 0);
                }
            }
            #[cfg(not(unix))]
            {
                let _ = fs::remove_file(self.dir_path.join(&self.tmp_name));
            }
        }
    }
}

fn unlink_confined_if_exists(repo_root: &Path, rel_path: &str) -> Result<()> {
    let (parent_parts, leaf) = split_rel_path(rel_path)?;
    #[cfg(unix)]
    {
        let dir_fd = open_confined_subdir(repo_root, &parent_parts)?;
        let c_leaf = cstring_from_str(leaf)?;
        let rc = unsafe { libc::unlinkat(dir_fd.as_raw_fd(), c_leaf.as_ptr(), 0) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::NotFound {
                return Err(err).with_context(|| format!("unlinkat `{rel_path}`"));
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let mut p = repo_root.to_path_buf();
        for part in parent_parts {
            p.push(part);
        }
        p.push(leaf);
        match fs::remove_file(&p) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

fn split_rel_path(rel_path: &str) -> Result<(Vec<&str>, &str)> {
    let parts: Vec<&str> = rel_path.split('/').collect();
    if parts.is_empty() {
        bail!("empty relative path");
    }
    for p in &parts {
        validate_path_component(p)?;
    }
    let (&leaf, parents) = parts.split_last().context("missing file name")?;
    Ok((parents.to_vec(), leaf))
}

fn validate_path_component(part: &str) -> Result<()> {
    if part.is_empty() || part == "." || part == ".." || part.contains('/') || part.contains('\0') {
        bail!("invalid path component `{part}`");
    }
    Ok(())
}

#[cfg(unix)]
fn cstring_from_str(s: &str) -> Result<std::ffi::CString> {
    std::ffi::CString::new(s.as_bytes()).context("path contains interior NUL")
}

#[cfg(unix)]
pub(crate) fn open_dir_fd_nofollow(path: &Path) -> Result<OwnedFd> {
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .context("directory path contains interior NUL")?;
    let raw = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("opening directory {} with O_NOFOLLOW", path.display()));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

#[cfg(unix)]
pub(crate) fn open_confined_subdir(root: &Path, parts: &[&str]) -> Result<OwnedFd> {
    let mut dir_fd = open_dir_fd_nofollow(root)?;
    for part in parts {
        validate_path_component(part)?;
        let c_part = cstring_from_str(part)?;
        let next = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c_part.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next < 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("openat directory `{part}` under {}", root.display()));
        }
        dir_fd = unsafe { OwnedFd::from_raw_fd(next) };
    }
    Ok(dir_fd)
}

#[cfg(unix)]
pub(crate) fn fstat_fd(fd: RawFd) -> Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(std::io::Error::last_os_error()).context("fstat failed");
    }
    Ok(st)
}

#[cfg(unix)]
fn enforce_fd_mode(fd: RawFd, target_mode: u32) -> Result<()> {
    let st = fstat_fd(fd)?;
    if (st.st_mode as u32 & 0o7777) != target_mode {
        if unsafe { libc::fchmod(fd, target_mode as libc::mode_t) } != 0 {
            return Err(std::io::Error::last_os_error()).context("fchmod failed");
        }
    }
    Ok(())
}

fn sanitize_commit_message(raw: &str) -> String {
    let line = raw
        .lines()
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect::<String>();
    let trimmed = line.trim();
    if trimmed.is_empty() {
        "chore(identity): update alex.identity.v1".to_string()
    } else {
        trimmed.to_string()
    }
}

fn validate_clean_text(field: &str, raw: &str, min: usize, max: usize) -> Result<()> {
    let trimmed = raw.trim();
    let count = trimmed.chars().count();
    if count < min || count > max {
        bail!("{field} must be between {min} and {max} characters");
    }
    if trimmed.chars().any(|c| c.is_control()) {
        bail!("{field} must not contain control characters");
    }
    Ok(())
}

fn is_hex_len(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn parse_hex_rgb(hex: &str) -> Result<(u8, u8, u8)> {
    let s = hex.trim().strip_prefix('#').context("hex color must start with `#`")?;
    if s.len() != 6 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("hex color `{hex}` must be `#rrggbb`");
    }
    let r = u8::from_str_radix(&s[0..2], 16)?;
    let g = u8::from_str_radix(&s[2..4], 16)?;
    let b = u8::from_str_radix(&s[4..6], 16)?;
    Ok((r, g, b))
}

fn srgb_channel_luminance(c: u8) -> f64 {
    let v = f64::from(c) / 255.0;
    if v <= 0.04045 {
        v / 12.92
    } else {
        ((v + 0.055) / 1.055).powf(2.4)
    }
}

/// WCAG 2.2 relative luminance in `[0.0, 1.0]`.
pub fn relative_luminance(rgb: (u8, u8, u8)) -> f64 {
    0.2126 * srgb_channel_luminance(rgb.0)
        + 0.7152 * srgb_channel_luminance(rgb.1)
        + 0.0722 * srgb_channel_luminance(rgb.2)
}

/// WCAG 2.2 contrast ratio in `[1.0, 21.0]`.
pub fn contrast_ratio(a: (u8, u8, u8), b: (u8, u8, u8)) -> f64 {
    let la = relative_luminance(a);
    let lb = relative_luminance(b);
    let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

fn validate_palette(name: &str, p: &PaletteSeed) -> Result<()> {
    let bg = parse_hex_rgb(&p.bg).with_context(|| format!("invalid {name}.bg"))?;
    let fg = parse_hex_rgb(&p.fg).with_context(|| format!("invalid {name}.fg"))?;
    let accent = parse_hex_rgb(&p.accent).with_context(|| format!("invalid {name}.accent"))?;

    let text_ratio = contrast_ratio(fg, bg);
    if text_ratio < WCAG_AA_TEXT_RATIO {
        bail!(
            "{name} palette fails WCAG 2.2 AA text contrast ({text_ratio:.2}:1 < {WCAG_AA_TEXT_RATIO:.1}:1 for {} on {})",
            p.fg,
            p.bg
        );
    }
    let accent_ratio = contrast_ratio(accent, bg);
    if accent_ratio < WCAG_AA_CONTROL_RATIO {
        bail!(
            "{name} palette fails WCAG 2.2 AA control contrast ({accent_ratio:.2}:1 < {WCAG_AA_CONTROL_RATIO:.1}:1 for {} on {})",
            p.accent,
            p.bg
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn identity_repo_bootstrap_update_wcag_and_revert() {
        let root = std::env::temp_dir().join(format!("alex-id-repo-{}", uuid::Uuid::new_v4()));
        let layout = AlexVolumeLayout::new(root.clone());

        // Exclusive volume lock prevents a second daemon from claiming the same /alex volume.
        let lock1 = VolumeLock::acquire(&layout).expect("first volume lock");
        assert!(VolumeLock::acquire(&layout).is_err(), "second concurrent lock must fail");

        let repo = IdentityRepo::open_or_init(layout.clone()).expect("bootstrap repo");

        // Verify all runtime directories exist strictly outside repo/.
        assert!(layout.repo_dir.join(".git").is_dir());
        assert!(layout.tools_dir.is_dir());
        assert!(layout.auth_dir.is_dir());
        assert!(layout.jobs_dir.is_dir());
        assert!(layout.traces_dir.is_dir());
        assert!(layout.voice_raw_dir.is_dir());
        assert!(layout.pet_drafts_dir.is_dir());
        assert!(layout.daemon_dir.is_dir());

        // Verify .gitignore blocks secrets & raw audio inside repo/.
        let ignored = run_git(&layout.repo_dir, &["check-ignore", "secret.key", "sample.wav", "model.safetensors"])
            .expect("git check-ignore");
        assert!(ignored.status.success());
        let ignored_str = String::from_utf8_lossy(&ignored.stdout);
        assert!(ignored_str.contains("secret.key"));
        assert!(ignored_str.contains("sample.wav"));
        assert!(ignored_str.contains("model.safetensors"));

        let snap0 = repo.snapshot().await.expect("initial snapshot");
        assert_eq!(snap0.identity.schema, IDENTITY_SCHEMA_V1);
        assert_eq!(snap0.identity.name, "Alex");
        assert_eq!(snap0.commit_count, 1);
        assert!(snap0.head_sha.is_some());

        // Cannot revert initial commit.
        assert!(matches!(repo.revert_last().await, Err(IdentityError::Conflict(_))));

        // Low-contrast palette MUST be rejected fail-closed (WCAG 2.2 AA).
        let mut bad = snap0.identity.clone();
        bad.night.fg = "#1a1816".into();
        assert!(matches!(
            repo.update(IdentityUpdateRequest {
                identity: bad,
                soul: None,
                voice: None,
                commit_message: None,
            })
            .await,
            Err(IdentityError::InvalidInput(_))
        ));

        // Custom voice adapter WITHOUT consent_ref MUST be rejected fail-closed.
        assert!(matches!(
            repo.update(IdentityUpdateRequest {
                identity: snap0.identity.clone(),
                soul: None,
                voice: Some(VoiceConfig {
                    provider: "openbmb/VoxCPM2".into(),
                    base_model_sha: DEFAULT_VOXCPM2_BASE_SHA.into(),
                    adapter_sha256: Some("a".repeat(64)),
                    consent_ref: None,
                    sample_rate_hz: 48_000,
                }),
                commit_message: None,
            })
            .await,
            Err(IdentityError::InvalidInput(_))
        ));

        // Stage an unrelated user file in memory/ — identity PUT MUST NOT commit it!
        fs::write(layout.memory_dir.join("notes.md"), "staged user note\n").unwrap();
        let add_user = run_git(&layout.repo_dir, &["add", "memory/notes.md"]).unwrap();
        assert!(add_user.status.success());

        // Valid metamorphosis commits atomically to Git without pulling in memory/notes.md.
        let mut next = snap0.identity.clone();
        next.name = "Nova".into();
        next.tagline = "Calm clarity".into();
        let snap1 = repo
            .update(IdentityUpdateRequest {
                identity: next,
                soul: Some("# Nova\nDirect and warm.\n".into()),
                voice: Some(VoiceConfig {
                    provider: "openbmb/VoxCPM2".into(),
                    base_model_sha: DEFAULT_VOXCPM2_BASE_SHA.into(),
                    adapter_sha256: Some("a".repeat(64)),
                    consent_ref: Some("consent-2026-01".into()),
                    sample_rate_hz: 48_000,
                }),
                commit_message: Some("feat(identity): metamorphose to Nova".into()),
            })
            .await
            .expect("update commit");
        assert_eq!(snap1.identity.name, "Nova");
        assert_eq!(snap1.commit_count, 2);
        assert_ne!(snap1.head_sha, snap0.head_sha);

        // Verify memory/notes.md was NOT committed and remains staged in the owner's index!
        let touched = repo.commit_touched_paths_sync(snap1.head_sha.as_deref().unwrap()).unwrap();
        assert!(!touched.iter().any(|p| p == "memory/notes.md"), "unrelated staged file committed: {touched:?}");
        let staged = run_git(&layout.repo_dir, &["diff", "--cached", "--name-only"]).unwrap();
        assert!(
            String::from_utf8_lossy(&staged.stdout).contains("memory/notes.md"),
            "owner staged file must remain staged"
        );

        // Revert restores Alex cleanly with a 3rd revert commit while keeping memory/notes.md staged.
        let snap2 = repo.revert_last().await.expect("revert");
        assert_eq!(snap2.identity.name, "Alex");
        assert_eq!(snap2.commit_count, 3);

        // If owner commits memory/notes.md, revert_last refuses fail-closed instead of undoing owner work!
        let commit_user = run_git(&layout.repo_dir, &["commit", "-m", "owner note"]).unwrap();
        assert!(commit_user.status.success());
        assert!(matches!(repo.revert_last().await, Err(IdentityError::Conflict(_))));

        // Even if an owner commit mentions the trailer string inside body prose, revert_last MUST refuse!
        fs::write(layout.soul_md_path(), "# Owner manual edit\n").unwrap();
        assert!(run_git(&layout.repo_dir, &["add", "SOUL.md"]).unwrap().status.success());
        let owner_msg = "owner soul edit\n\nAlex-Managed-Identity: v1\n\nnot a real trailer";
        let owner_commit = Command::new("git")
            .arg("-C")
            .arg(&layout.repo_dir)
            .args(["-c", "user.name=Owner", "-c", "user.email=owner@local", "-c", "commit.gpgsign=false"])
            .args(["commit", "-m", owner_msg])
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .unwrap();
        assert!(owner_commit.status.success());
        assert!(matches!(repo.revert_last().await, Err(IdentityError::Conflict(_))));

        // If default .git/index.lock blocks index update, PUT MUST roll back HEAD & return 500
        // without making the new identity visible to GET!
        let before_lock = repo.snapshot().await.expect("snapshot before index lock");
        let index_lock = layout.repo_dir.join(".git/index.lock");
        fs::write(&index_lock, b"locked").unwrap();
        let mut blocked = before_lock.identity.clone();
        blocked.name = "MustRollBack".into();
        let err = repo
            .update(IdentityUpdateRequest {
                identity: blocked,
                soul: None,
                voice: None,
                commit_message: None,
            })
            .await
            .expect_err("PUT must fail when index.lock exists");
        assert_eq!(err.http_status(), 500);
        fs::remove_file(&index_lock).unwrap();
        let after_lock = repo.snapshot().await.expect("snapshot rolled back");
        assert_eq!(after_lock.head_sha, before_lock.head_sha);
        assert_eq!(after_lock.identity.name, before_lock.identity.name);

        // Symlinked SOUL.md in worktree causes PUT to fail BEFORE advancing HEAD, and GET still serves committed Alex!
        #[cfg(unix)]
        {
            fs::remove_file(layout.soul_md_path()).unwrap();
            std::os::unix::fs::symlink("/etc/hosts", layout.soul_md_path()).unwrap();
            let mut attempt = snap2.identity.clone();
            attempt.name = "ShouldNotLeak".into();
            assert!(
                repo.update(IdentityUpdateRequest {
                    identity: attempt,
                    soul: Some("# Hijack\n".into()),
                    voice: None,
                    commit_message: None,
                })
                .await
                .is_err()
            );
            let after_fail = repo.snapshot().await.expect("committed snapshot intact");
            assert_eq!(after_fail.identity.name, "Alex");
            assert!(after_fail.soul.contains("# Owner manual edit"));
        }

        drop(lock1);
        let _lock2 = VolumeLock::acquire(&layout).expect("re-acquire after release");

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn identity_repo_fails_closed_on_corrupt_committed_voice_json() {
        let root = std::env::temp_dir().join(format!("alex-id-corrupt-{}", uuid::Uuid::new_v4()));
        let layout = AlexVolumeLayout::new(root.clone());
        let repo = IdentityRepo::open_or_init(layout.clone()).expect("bootstrap");

        // Commit malformed voice/voice.json directly into Git.
        fs::write(layout.voice_json_path(), b"{not valid json").unwrap();
        assert!(run_git(&layout.repo_dir, &["add", "voice/voice.json"]).unwrap().status.success());
        assert!(run_git(&layout.repo_dir, &["commit", "-m", "corrupt voice"]).unwrap().status.success());

        // Must fail closed instead of silently substituting VoiceConfig::default().
        assert!(repo.snapshot().await.is_err());
        assert!(IdentityRepo::open_or_init(layout).is_err());

        let _ = fs::remove_dir_all(&root);
    }
}
