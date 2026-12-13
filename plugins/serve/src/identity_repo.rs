//! RFC 0007 `/alex` persistent volume layout & Git-versioned Alex Identity Repo (`alex.identity.v1`).
//!
//! Strictly separates:
//! - `/alex/repo/`    — portable, user-owned Git identity boundary (`identity.json`, `SOUL.md`,
//!                      `pet/`, `voice/voice.json`, `workflows/`, `memory/`)
//! - `/alex/runtime/` — strictly non-Git private runtime state (`tools/`, `auth/`, `jobs/`,
//!                      `traces/`, `voice-raw/`, `pet-drafts/`, `daemon/`) that survives OCI upgrades.
//!
//! Zero bloat added to `crates/alex-harness` or `crates/alex-agentd`.

use std::fs::{self, OpenOptions};
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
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

    /// Ensure the complete `/alex/{repo,runtime}/*` directory hierarchy exists with strict permissions.
    pub fn ensure_dirs(&self) -> Result<()> {
        for dir in [
            &self.root,
            &self.repo_dir,
            &self.pet_dir,
            &self.voice_dir,
            &self.workflows_dir,
            &self.memory_dir,
            &self.runtime_dir,
            &self.tools_dir,
        ] {
            fs::create_dir_all(dir)
                .with_context(|| format!("creating directory {}", dir.display()))?;
        }
        for private_dir in [
            &self.auth_dir,
            &self.jobs_dir,
            &self.traces_dir,
            &self.voice_raw_dir,
            &self.pet_drafts_dir,
            &self.daemon_dir,
        ] {
            fs::create_dir_all(private_dir)
                .with_context(|| format!("creating private runtime directory {}", private_dir.display()))?;
            #[cfg(unix)]
            {
                let _ = fs::set_permissions(private_dir, fs::Permissions::from_mode(0o700));
            }
        }
        Ok(())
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
        Ok(repo)
    }

    pub fn layout(&self) -> &AlexVolumeLayout {
        &self.layout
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

        let mut wrote_any = false;
        if !self.layout.gitignore_path().exists() {
            write_atomic_checked(&self.layout.repo_dir, &self.layout.gitignore_path(), REPO_GITIGNORE.as_bytes())?;
            wrote_any = true;
        }
        if !self.layout.identity_json_path().exists() {
            let default_id = IdentityManifest::default();
            default_id.validate()?;
            let mut body = serde_json::to_string_pretty(&default_id)?;
            body.push('\n');
            write_atomic_checked(&self.layout.repo_dir, &self.layout.identity_json_path(), body.as_bytes())?;
            wrote_any = true;
        }
        if !self.layout.soul_md_path().exists() {
            write_atomic_checked(&self.layout.repo_dir, &self.layout.soul_md_path(), DEFAULT_SOUL_MD.as_bytes())?;
            wrote_any = true;
        }
        if !self.layout.voice_json_path().exists() {
            let default_voice = VoiceConfig::default();
            default_voice.validate()?;
            let mut body = serde_json::to_string_pretty(&default_voice)?;
            body.push('\n');
            write_atomic_checked(&self.layout.repo_dir, &self.layout.voice_json_path(), body.as_bytes())?;
            wrote_any = true;
        }

        let has_head = self.head_sha_sync().is_some();
        if wrote_any || !has_head {
            let _ = self.stage_and_commit_sync("chore(identity): initialize alex.identity.v1")?;
        }
        Ok(())
    }

    pub async fn snapshot(&self) -> Result<IdentitySnapshot> {
        let _guard = self.git_lock.lock().await;
        self.read_snapshot_sync()
    }

    pub async fn update(&self, req: IdentityUpdateRequest) -> Result<IdentitySnapshot> {
        req.identity.validate()?;
        if let Some(ref soul) = req.soul {
            if soul.len() > MAX_SOUL_BYTES {
                bail!("SOUL.md exceeds {MAX_SOUL_BYTES} byte limit");
            }
            if soul.contains('\0') {
                bail!("SOUL.md must not contain NUL bytes");
            }
        }
        if let Some(ref voice) = req.voice {
            voice.validate()?;
        }
        let commit_msg = sanitize_commit_message(
            req.commit_message
                .as_deref()
                .unwrap_or("chore(identity): update alex.identity.v1"),
        );

        let _guard = self.git_lock.lock().await;
        let mut id_body = serde_json::to_string_pretty(&req.identity)?;
        id_body.push('\n');
        write_atomic_checked(&self.layout.repo_dir, &self.layout.identity_json_path(), id_body.as_bytes())?;

        if let Some(ref soul) = req.soul {
            write_atomic_checked(&self.layout.repo_dir, &self.layout.soul_md_path(), soul.as_bytes())?;
        }
        if let Some(ref voice) = req.voice {
            let mut v_body = serde_json::to_string_pretty(voice)?;
            v_body.push('\n');
            write_atomic_checked(&self.layout.repo_dir, &self.layout.voice_json_path(), v_body.as_bytes())?;
        }

        self.stage_and_commit_sync(&commit_msg)?;
        self.read_snapshot_sync()
    }

    pub async fn revert_last(&self) -> Result<IdentitySnapshot> {
        let _guard = self.git_lock.lock().await;
        let count = self.commit_count_sync();
        if count <= 1 {
            bail!("cannot revert the initial identity commit");
        }
        let out = run_git(&self.layout.repo_dir, &["revert", "--no-edit", "HEAD"])?;
        if !out.status.success() {
            let _ = run_git(&self.layout.repo_dir, &["revert", "--abort"]);
            bail!(
                "git revert failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        self.read_snapshot_sync()
    }

    fn read_snapshot_sync(&self) -> Result<IdentitySnapshot> {
        let identity: IdentityManifest = serde_json::from_str(
            &fs::read_to_string(self.layout.identity_json_path())
                .context("reading identity.json")?,
        )
        .context("parsing identity.json")?;
        identity.validate()?;

        let soul = fs::read_to_string(self.layout.soul_md_path()).unwrap_or_else(|_| DEFAULT_SOUL_MD.to_string());
        let voice: VoiceConfig = fs::read_to_string(self.layout.voice_json_path())
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        let has_custom_pet = self.layout.pet_dir.join("pet.json").is_file();

        Ok(IdentitySnapshot {
            identity,
            soul,
            voice,
            head_sha: self.head_sha_sync(),
            commit_count: self.commit_count_sync(),
            has_custom_pet,
        })
    }

    fn stage_and_commit_sync(&self, message: &str) -> Result<bool> {
        let add = run_git(
            &self.layout.repo_dir,
            &["add", ".gitignore", "identity.json", "SOUL.md", "voice/voice.json"],
        )?;
        if !add.status.success() {
            bail!(
                "git add failed: {}",
                String::from_utf8_lossy(&add.stderr).trim()
            );
        }
        let status = run_git(&self.layout.repo_dir, &["status", "--porcelain"])?;
        if status.status.success() && status.stdout.is_empty() && self.head_sha_sync().is_some() {
            return Ok(false);
        }
        let commit = run_git(&self.layout.repo_dir, &["commit", "-m", message])?;
        if !commit.status.success() {
            let stderr = String::from_utf8_lossy(&commit.stderr);
            let stdout = String::from_utf8_lossy(&commit.stdout);
            if stdout.contains("nothing to commit") || stderr.contains("nothing to commit") {
                return Ok(false);
            }
            bail!("git commit failed: {}", stderr.trim());
        }
        Ok(true)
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

fn run_git(repo_dir: &Path, args: &[&str]) -> Result<std::process::Output> {
    Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(["-c", "user.name=Alex", "-c", "user.email=alex@local", "-c", "commit.gpgsign=false"])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("running git {:?} in {}", args, repo_dir.display()))
}

fn write_atomic_checked(repo_root: &Path, target: &Path, data: &[u8]) -> Result<()> {
    let parent = target.parent().context("missing parent dir")?;
    fs::create_dir_all(parent)?;
    let canon_root = repo_root.canonicalize().context("canonicalizing repo root")?;
    let canon_parent = parent.canonicalize().context("canonicalizing target parent")?;
    if !canon_parent.starts_with(&canon_root) {
        bail!("refusing write outside identity repo root");
    }
    if target.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink()) {
        bail!("refusing write through symlink at {}", target.display());
    }
    let tmp = parent.join(format!(
        ".{}.tmp.{}",
        target.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
        uuid::Uuid::new_v4()
    ));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o644).custom_flags(libc::O_NOFOLLOW);
    let mut f = opts.open(&tmp).with_context(|| format!("creating temp file {}", tmp.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, target).with_context(|| format!("renaming {} -> {}", tmp.display(), target.display()))?;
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
        assert!(repo.revert_last().await.is_err());

        // Low-contrast palette MUST be rejected fail-closed (WCAG 2.2 AA).
        let mut bad = snap0.identity.clone();
        bad.night.fg = "#1a1816".into(); // too close to #0f0d0c
        assert!(
            repo.update(IdentityUpdateRequest {
                identity: bad,
                soul: None,
                voice: None,
                commit_message: None,
            })
            .await
            .is_err()
        );

        // Valid metamorphosis commits atomically to Git.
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

        // Revert restores Alex cleanly with a 3rd revert commit.
        let snap2 = repo.revert_last().await.expect("revert");
        assert_eq!(snap2.identity.name, "Alex");
        assert_eq!(snap2.commit_count, 3);

        let _ = fs::remove_dir_all(&root);
    }
}
