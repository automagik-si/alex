//! RFC 0009: Human Supervision, Fractal Atendimento Cockpit, Manifest Icon Registry &
//! Immutable Curation Ledger (`plugins/serve` only — `0 B` Core bloat).
//!
//! Hard invariants:
//! - Strictly confined to `<runtime_dir>/supervision/` and `<runtime_dir>/curation/` (`0700` dirs,
//!   `0600` atomic writes). NEVER mutates `/alex/repo/` or `SOUL.md`.
//! - `Curator` (everyday contact-center worker) can supervise, acquire atomic takeover leases,
//!   send leased replies, run `+ Practice`, and submit immutable `CurationExampleV1` feedback,
//!   while receiving `403` fail-closed on `Training X-Ray`, `FlightRecorder`, `DoctorBundle`,
//!   `self_diagnose`, and raw terminals.
//! - Custom `icon.svg` files are opened strictly via FD-bound `O_NOFOLLOW` confinement (`<= 4 KiB`),
//!   validated against XSS/script/entity payloads, and served with `CSP: default-src 'none'; sandbox`.

use std::collections::{BTreeMap, HashMap};
use std::fs;
#[cfg(unix)]
use std::io::Read as _;
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use alex_protocol::utc_ms;
use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{Mutex, broadcast};

pub const CURATION_EXAMPLE_SCHEMA_V1: &str = "alex.curation_example.v1";
pub const MAX_ICON_SVG_BYTES: usize = 4 * 1024;
pub const MAX_MANIFEST_JSON_BYTES: usize = 64 * 1024;
pub const MAX_MESSAGE_BYTES: usize = 8 * 1024;
pub const MAX_CONVERSATIONS: usize = 256;
pub const MAX_MESSAGES_PER_CONVERSATION: usize = 500;
pub const DEFAULT_LEASE_TTL_MS: u64 = 15 * 60 * 1000;
pub const MAX_LEASE_TTL_MS: u64 = 60 * 60 * 1000;
pub const MIN_LEASE_TTL_MS: u64 = 10 * 1000;

/// Authoritative server-verified capability flags returned by `GET /_alex/auth/me`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallerCapabilities {
    pub supervise: bool,
    pub practice: bool,
    pub training_xray: bool,
    pub diagnose: bool,
    pub approve_issues: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthMeResponse {
    pub role: String,
    pub display_name: String,
    pub principal_id: String,
    pub capabilities: CallerCapabilities,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelManifestEntry {
    pub id: String,
    pub label: String,
    pub icon: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowUiEntry {
    pub kind: String,
    pub icon: String,
    pub label: String,
    pub inspect: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelsAndWorkflowsResponse {
    pub channels: Vec<ChannelManifestEntry>,
    pub workflows: Vec<WorkflowUiEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConversationBucket {
    Mother,
    NeedsHelp,
    Active,
    Practice,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakeoverLease {
    pub holder_principal_id: String,
    pub holder_display_name: String,
    pub acquired_at_ms: u64,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InlineActivityPill {
    pub job_id: String,
    pub kind: String,
    pub icon: String,
    pub status: String,
    pub elapsed_s: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConversationMessage {
    pub id: String,
    pub conversation_id: String,
    pub ts_ms: u64,
    pub sender_role: String,
    pub sender_name: String,
    pub text: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub activity_pills: Vec<InlineActivityPill>,
    /// Technical telemetry overlay — stripped unconditionally when caller lacks `training_xray`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xray: Option<Value>,
}

impl ConversationMessage {
    pub fn redacted_for_capability(&self, training_xray: bool) -> Self {
        let mut out = self.clone();
        if !training_xray {
            out.xray = None;
        }
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConversationSummary {
    pub id: String,
    pub bucket: ConversationBucket,
    pub channel_id: String,
    pub customer_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub needs_help_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting_since_ms: Option<u64>,
    pub updated_at_ms: u64,
    pub ai_paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease: Option<TakeoverLease>,
    pub unread_count: u32,
    pub last_preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConversationsListResponse {
    pub boot_utc_ms: u64,
    pub seq: u64,
    pub mother: ConversationSummary,
    pub needs_help: Vec<ConversationSummary>,
    pub active: Vec<ConversationSummary>,
    pub practice: Vec<ConversationSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CurationExampleV1 {
    pub schema: String,
    pub example_id: String,
    pub conversation_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    pub channel_id: String,
    pub verdict: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_reply: Option<String>,
    pub submitted_by_principal: String,
    pub submitted_by_name: String,
    pub created_at_ms: u64,
    pub pii_scrubbed: bool,
    #[serde(default)]
    pub promoted: bool,
    #[serde(default)]
    pub helped_conversations_7d: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CurationImpactResponse {
    pub submitted_count: u64,
    pub promoted_count: u64,
    pub helped_conversations_7d: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SupervisionEvent {
    pub boot_utc_ms: u64,
    pub seq: u64,
    pub ts_ms: u64,
    pub event: String,
    pub payload: Value,
}

#[derive(Debug, Clone)]
pub enum SupervisionError {
    NotFound(String),
    BadRequest(String),
    Forbidden(String),
    Conflict {
        message: String,
        holder_display_name: Option<String>,
        expires_at_ms: Option<u64>,
    },
    Internal(String),
}

impl SupervisionError {
    pub fn status_code(&self) -> u16 {
        match self {
            Self::NotFound(_) => 404,
            Self::BadRequest(_) => 400,
            Self::Forbidden(_) => 403,
            Self::Conflict { .. } => 409,
            Self::Internal(_) => 500,
        }
    }

    pub fn to_json(&self) -> Value {
        match self {
            Self::NotFound(m) | Self::BadRequest(m) | Self::Forbidden(m) | Self::Internal(m) => {
                json!({ "error": m })
            }
            Self::Conflict {
                message,
                holder_display_name,
                expires_at_ms,
            } => json!({
                "error": message,
                "holder_display_name": holder_display_name,
                "expires_at_ms": expires_at_ms,
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredConversation {
    summary: ConversationSummary,
    #[serde(default)]
    messages: Vec<ConversationMessage>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedSupervisionState {
    #[serde(default)]
    conversations: BTreeMap<String, StoredConversation>,
}

/// Validates a manifest/icon kind identifier (`[a-z0-9._-]{1,64}`, no `..` or separators).
pub fn is_valid_icon_kind(kind: &str) -> bool {
    if kind.is_empty() || kind.len() > 64 || kind.contains("..") || kind.starts_with('.') {
        return false;
    }
    kind.bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validates a conversation ID (`[a-zA-Z0-9._:-]{1,96}`, no traversal).
pub fn is_valid_conversation_id(id: &str) -> bool {
    if id.is_empty() || id.len() > 96 || id.contains("..") {
        return false;
    }
    id.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
}

/// Strict fail-closed SVG safety validator for manifest-declared custom icons (`<= 4 KiB`).
/// Rejects XML DOCTYPE/ENTITY, `<script`, `<foreignObject`, `<iframe`, `<object`, `<embed`,
/// `<use`, `javascript:`/`data:` URLs, `href=`/`xlink:href`, and inline `on*=` event handlers.
pub fn validate_safe_svg(bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() {
        bail!("icon.svg is empty");
    }
    if bytes.len() > MAX_ICON_SVG_BYTES {
        bail!("icon.svg exceeds {} byte limit", MAX_ICON_SVG_BYTES);
    }
    let text = std::str::from_utf8(bytes).context("icon.svg must be valid UTF-8")?;
    let trimmed = text.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("<svg") || !lower.ends_with("</svg>") {
        bail!("icon.svg must have a root <svg>...</svg> element");
    }
    for forbidden in [
        "<script",
        "</script",
        "<foreignobject",
        "<iframe",
        "<object",
        "<embed",
        "<use",
        "<style",
        "<!doctype",
        "<!entity",
        "<?xml",
        "javascript:",
        "vbscript:",
        "data:",
        "xlink:href",
        "href=",
    ] {
        if lower.contains(forbidden) {
            bail!("icon.svg contains forbidden token `{forbidden}`");
        }
    }
    // Reject any `on<event>=` attribute (e.g. `onload=`, `onclick=`, `onmouseover =`).
    let bytes_l = lower.as_bytes();
    for i in 0..bytes_l.len().saturating_sub(3) {
        let prev = if i == 0 { b' ' } else { bytes_l[i - 1] };
        let is_sep = prev.is_ascii_whitespace() || matches!(prev, b'/' | b'"' | b'\'' | b'>');
        if is_sep && bytes_l[i] == b'o' && bytes_l[i + 1] == b'n' && bytes_l[i + 2].is_ascii_alphabetic() {
            let mut j = i + 2;
            while j < bytes_l.len() && bytes_l[j].is_ascii_alphabetic() {
                j += 1;
            }
            while j < bytes_l.len() && bytes_l[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes_l.len() && bytes_l[j] == b'=' {
                bail!("icon.svg contains forbidden inline event handler attribute");
            }
        }
    }
    Ok(())
}

/// FD-bound `O_NOFOLLOW` regular-file reader confined strictly within `root` (refuses symlinks,
/// `..` traversal, non-regular files, and files exceeding `max_bytes`).
#[cfg(unix)]
pub fn read_confined_regular_file(root: &Path, rel: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    use std::ffi::CString;

    let mut components: Vec<&std::ffi::OsStr> = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => components.push(seg),
            Component::CurDir => {}
            _ => bail!("path traversal rejected: {}", rel.display()),
        }
    }
    if components.is_empty() {
        bail!("empty relative path");
    }

    let root_c = CString::new(root.as_os_str().as_bytes())
        .map_err(|_| anyhow!("invalid NUL byte in root path"))?;
    let root_raw = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if root_raw < 0 {
        return Err(std::io::Error::last_os_error()).context("opening confined root directory");
    }
    let mut cur_dir = unsafe { OwnedFd::from_raw_fd(root_raw) };

    for seg in &components[..components.len() - 1] {
        let seg_c = CString::new(seg.as_bytes()).map_err(|_| anyhow!("invalid NUL in segment"))?;
        let next_raw = unsafe {
            libc::openat(
                cur_dir.as_raw_fd(),
                seg_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_raw < 0 {
            return Err(std::io::Error::last_os_error())
                .context("traversing confined directory segment");
        }
        cur_dir = unsafe { OwnedFd::from_raw_fd(next_raw) };
    }

    let leaf = components.last().unwrap();
    let leaf_c = CString::new(leaf.as_bytes()).map_err(|_| anyhow!("invalid NUL in leaf"))?;
    let file_raw = unsafe {
        libc::openat(
            cur_dir.as_raw_fd(),
            leaf_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if file_raw < 0 {
        return Err(std::io::Error::last_os_error()).context("opening confined file");
    }
    let file_fd = unsafe { OwnedFd::from_raw_fd(file_raw) };
    let file = fs::File::from(file_fd);
    let meta = file.metadata().context("stat confined file")?;
    if !meta.file_type().is_file() {
        bail!("confined target is not a regular file");
    }
    if meta.len() > max_bytes as u64 {
        bail!("confined file exceeds {} byte cap", max_bytes);
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    let mut limited = file.take((max_bytes as u64).saturating_add(1));
    limited.read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        bail!("confined file exceeded {} byte cap during read", max_bytes);
    }
    Ok(buf)
}

#[cfg(not(unix))]
pub fn read_confined_regular_file(root: &Path, rel: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    for comp in rel.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            _ => bail!("path traversal rejected: {}", rel.display()),
        }
    }
    let canonical_root = fs::canonicalize(root)?;
    let full = root.join(rel);
    let lmeta = fs::symlink_metadata(&full)?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        bail!("confined target must be a non-symlink regular file");
    }
    let canonical_full = fs::canonicalize(&full)?;
    if !canonical_full.starts_with(&canonical_root) {
        bail!("confined path escapes root");
    }
    if lmeta.len() > max_bytes as u64 {
        bail!("confined file exceeds {} byte cap", max_bytes);
    }
    let data = fs::read(&canonical_full)?;
    if data.len() > max_bytes {
        bail!("confined file exceeded {} byte cap", max_bytes);
    }
    Ok(data)
}

#[derive(Debug, Clone)]
struct CustomIconRef {
    root: PathBuf,
    rel_path: PathBuf,
}

#[derive(Debug, Deserialize)]
struct ChannelsFileRaw {
    #[serde(default)]
    channels: Vec<ChannelRawEntry>,
}

#[derive(Debug, Deserialize)]
struct ChannelRawEntry {
    id: String,
    label: String,
    #[serde(default)]
    icon: Option<String>,
    #[serde(default)]
    icon_file: Option<String>,
    #[serde(default)]
    kind: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WorkflowManifestRaw {
    kind: String,
    #[serde(default)]
    ui: Option<WorkflowUiRaw>,
}

#[derive(Debug, Deserialize)]
struct WorkflowUiRaw {
    #[serde(default)]
    icon: Option<String>,
    #[serde(default)]
    icon_file: Option<String>,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    inspect: Option<String>,
}

/// Manifest-driven channel + workflow icon registry (built-in fallback + FD-confined custom SVGs).
#[derive(Debug, Clone)]
pub struct IconManifestRegistry {
    roots: Vec<PathBuf>,
}

impl IconManifestRegistry {
    pub fn new(roots: Vec<PathBuf>) -> Self {
        Self { roots }
    }

    fn load_catalog(&self) -> (ChannelsAndWorkflowsResponse, HashMap<String, CustomIconRef>) {
        let mut channels_map: BTreeMap<String, ChannelManifestEntry> = BTreeMap::new();
        for (id, label, icon, kind) in [
            ("phone", "Phone", "phone", "voice"),
            ("whatsapp", "WhatsApp", "message-circle", "chat"),
            ("web", "Website", "globe", "chat"),
            ("partner", "Partner Desk", "users", "chat"),
        ] {
            channels_map.insert(
                id.to_string(),
                ChannelManifestEntry {
                    id: id.to_string(),
                    label: label.to_string(),
                    icon: icon.to_string(),
                    kind: kind.to_string(),
                    icon_url: None,
                },
            );
        }

        let mut workflows_map: BTreeMap<String, WorkflowUiEntry> = BTreeMap::new();
        for (kind, icon, label, inspect) in [
            ("code.delegate", "briefcase", "Workspace task", "job"),
            ("diagnose.incident", "activity", "Self-diagnose", "diagnostics"),
            ("voice.train", "mic", "Voice training", "job"),
            ("pet.studio", "feather", "Presence studio", "job"),
            ("simworld.eval", "compass", "Practice simulation", "job"),
            ("agent.install", "terminal", "Agent setup", "job"),
        ] {
            workflows_map.insert(
                kind.to_string(),
                WorkflowUiEntry {
                    kind: kind.to_string(),
                    icon: icon.to_string(),
                    label: label.to_string(),
                    inspect: inspect.to_string(),
                    icon_url: None,
                },
            );
        }

        let mut custom_icons: HashMap<String, CustomIconRef> = HashMap::new();

        for root in &self.roots {
            if !root.is_dir() {
                continue;
            }
            // 1. Optional `channels.json` inside confined root.
            if let Ok(bytes) =
                read_confined_regular_file(root, Path::new("channels.json"), MAX_MANIFEST_JSON_BYTES)
                && let Ok(parsed) = serde_json::from_slice::<ChannelsFileRaw>(&bytes)
            {
                for ch in parsed.channels {
                    let id = ch.id.trim().to_ascii_lowercase();
                    if !is_valid_icon_kind(&id) || ch.label.trim().is_empty() {
                        continue;
                    }
                    let mut icon_url = None;
                    if let Some(ref rel) = ch.icon_file {
                        let rel_p = PathBuf::from(rel.trim());
                        if !rel.trim().is_empty() {
                            custom_icons.insert(
                                id.clone(),
                                CustomIconRef {
                                    root: root.clone(),
                                    rel_path: rel_p,
                                },
                            );
                            icon_url = Some(format!("/_alex/assets/icons/{id}"));
                        }
                    }
                    channels_map.insert(
                        id.clone(),
                        ChannelManifestEntry {
                            id,
                            label: ch.label.trim().chars().take(64).collect(),
                            icon: ch
                                .icon
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .unwrap_or("message-circle")
                                .to_string(),
                            kind: ch
                                .kind
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .unwrap_or("chat")
                                .to_string(),
                            icon_url,
                        },
                    );
                }
            }

            // 2. Optional `workflows/<dir>/workflow.json` inside confined root.
            let wf_dir = root.join("workflows");
            if let Ok(entries) = fs::read_dir(&wf_dir) {
                let mut names: Vec<String> = entries
                    .flatten()
                    .filter_map(|e| {
                        let ft = e.file_type().ok()?;
                        if ft.is_dir() && !ft.is_symlink() {
                            e.file_name().to_str().map(str::to_string)
                        } else {
                            None
                        }
                    })
                    .collect();
                names.sort();
                for folder in names.into_iter().take(64) {
                    if !is_valid_icon_kind(&folder) {
                        continue;
                    }
                    let rel_mf = PathBuf::from("workflows").join(&folder).join("workflow.json");
                    let Ok(bytes) =
                        read_confined_regular_file(root, &rel_mf, MAX_MANIFEST_JSON_BYTES)
                    else {
                        continue;
                    };
                    let Ok(parsed) = serde_json::from_slice::<WorkflowManifestRaw>(&bytes) else {
                        continue;
                    };
                    let kind = parsed.kind.trim().to_ascii_lowercase();
                    if !is_valid_icon_kind(&kind) {
                        continue;
                    }
                    let ui = parsed.ui.unwrap_or(WorkflowUiRaw {
                        icon: None,
                        icon_file: None,
                        label: None,
                        inspect: None,
                    });
                    let mut icon_url = None;
                    if let Some(ref rel_icon) = ui.icon_file {
                        let trimmed = rel_icon.trim();
                        if !trimmed.is_empty() {
                            let rel_p = PathBuf::from("workflows").join(&folder).join(trimmed);
                            custom_icons.insert(
                                kind.clone(),
                                CustomIconRef {
                                    root: root.clone(),
                                    rel_path: rel_p,
                                },
                            );
                            icon_url = Some(format!("/_alex/assets/icons/{kind}"));
                        }
                    }
                    workflows_map.insert(
                        kind.clone(),
                        WorkflowUiEntry {
                            kind,
                            icon: ui
                                .icon
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .unwrap_or("briefcase")
                                .to_string(),
                            label: ui
                                .label
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .unwrap_or("Workflow")
                                .chars()
                                .take(64)
                                .collect(),
                            inspect: ui
                                .inspect
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .unwrap_or("job")
                                .to_string(),
                            icon_url,
                        },
                    );
                }
            }
        }

        (
            ChannelsAndWorkflowsResponse {
                channels: channels_map.into_values().collect(),
                workflows: workflows_map.into_values().collect(),
            },
            custom_icons,
        )
    }

    /// Resolve, FD-open (`O_NOFOLLOW`), and validate a custom `icon.svg` for `:kind`.
    pub fn load_validated_svg(&self, kind: &str) -> std::result::Result<Vec<u8>, SupervisionError> {
        if !is_valid_icon_kind(kind) {
            return Err(SupervisionError::BadRequest("invalid icon kind".into()));
        }
        let (_, map) = self.load_catalog();
        let Some(icon_ref) = map.get(kind) else {
            return Err(SupervisionError::NotFound(format!(
                "no custom icon registered for `{kind}`"
            )));
        };
        let bytes = read_confined_regular_file(&icon_ref.root, &icon_ref.rel_path, MAX_ICON_SVG_BYTES)
            .map_err(|e| SupervisionError::NotFound(format!("icon unavailable: {e}")))?;
        validate_safe_svg(&bytes)
            .map_err(|e| SupervisionError::BadRequest(format!("unsafe icon.svg rejected: {e}")))?;
        Ok(bytes)
    }
}

/// Deterministic lightweight PII scrubber applied before persisting `CurationExampleV1`.
/// Redacts email addresses and 9+ digit sequences (phones/national IDs/card numbers).
pub fn scrub_curation_pii(input: &str) -> (String, bool) {
    let mut scrubbed = false;
    let mut tokens: Vec<String> = Vec::new();
    for tok in input.split_whitespace() {
        if tok.contains('@') && tok.contains('.') && tok.len() >= 5 {
            tokens.push("[REDACTED_EMAIL]".into());
            scrubbed = true;
            continue;
        }
        let digit_count = tok.bytes().filter(|b| b.is_ascii_digit()).count();
        if digit_count >= 9 {
            tokens.push("[REDACTED_ID]".into());
            scrubbed = true;
            continue;
        }
        tokens.push(tok.to_string());
    }
    (tokens.join(" "), scrubbed)
}

fn ensure_private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path).with_context(|| format!("creating {}", path.display()))?;
    #[cfg(unix)]
    {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("chmod 0700 {}", path.display()))?;
    }
    Ok(())
}

fn write_json_atomic<T: Serialize>(path: &Path, val: &T) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("target has no parent directory"))?;
    ensure_private_dir(parent)?;
    let bytes = serde_json::to_vec_pretty(val)?;
    let tmp_name = format!(
        ".{}.tmp-{}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("state"),
        uuid::Uuid::new_v4().simple()
    );
    let tmp_path = parent.join(tmp_name);
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts
            .open(&tmp_path)
            .with_context(|| format!("creating temp {}", tmp_path.display()))?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, path)
        .with_context(|| format!("renaming {} -> {}", tmp_path.display(), path.display()))?;
    #[cfg(unix)]
    if let Ok(dir_f) = fs::File::open(parent) {
        let _ = dir_f.sync_all();
    }
    Ok(())
}

/// Durable human supervision + atomic takeover + immutable curation ledger runtime.
pub struct SupervisionStore {
    supervision_dir: PathBuf,
    curation_dir: PathBuf,
    icons: IconManifestRegistry,
    boot_utc_ms: u64,
    seq: AtomicU64,
    state: Mutex<PersistedSupervisionState>,
    curation_examples: Mutex<Vec<CurationExampleV1>>,
    events: broadcast::Sender<SupervisionEvent>,
}

impl SupervisionStore {
    pub fn open(runtime_dir: PathBuf, icon_roots: Vec<PathBuf>) -> Result<Self> {
        let supervision_dir = runtime_dir.join("supervision");
        let curation_dir = runtime_dir.join("curation");
        ensure_private_dir(&supervision_dir)?;
        ensure_private_dir(&curation_dir)?;

        let state_path = supervision_dir.join("conversations.json");
        let mut persisted: PersistedSupervisionState = if state_path.exists() {
            let raw = fs::read(&state_path)?;
            serde_json::from_slice(&raw).unwrap_or_default()
        } else {
            PersistedSupervisionState::default()
        };

        let now = utc_ms();
        persisted
            .conversations
            .entry("mother".into())
            .or_insert_with(|| StoredConversation {
                summary: ConversationSummary {
                    id: "mother".into(),
                    bucket: ConversationBucket::Mother,
                    channel_id: "web".into(),
                    customer_label: "Ask Alex".into(),
                    needs_help_reason: None,
                    waiting_since_ms: None,
                    updated_at_ms: now,
                    ai_paused: false,
                    lease: None,
                    unread_count: 0,
                    last_preview: "Main supervisor conversation".into(),
                },
                messages: Vec::new(),
            });

        let mut loaded_curation = Vec::new();
        if let Ok(entries) = fs::read_dir(&curation_dir) {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.extension().and_then(|e| e.to_str()) == Some("json")
                    && let Ok(raw) = fs::read(&p)
                    && let Ok(ex) = serde_json::from_slice::<CurationExampleV1>(&raw)
                {
                    loaded_curation.push(ex);
                }
            }
        }

        let (events, _) = broadcast::channel(256);
        Ok(Self {
            supervision_dir,
            curation_dir,
            icons: IconManifestRegistry::new(icon_roots),
            boot_utc_ms: now,
            seq: AtomicU64::new(0),
            state: Mutex::new(persisted),
            curation_examples: Mutex::new(loaded_curation),
            events,
        })
    }

    pub fn boot_utc_ms(&self) -> u64 {
        self.boot_utc_ms
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<SupervisionEvent> {
        self.events.subscribe()
    }

    pub fn channels_and_workflows(&self) -> ChannelsAndWorkflowsResponse {
        self.icons.load_catalog().0
    }

    pub fn load_custom_icon_svg(&self, kind: &str) -> std::result::Result<Vec<u8>, SupervisionError> {
        self.icons.load_validated_svg(kind)
    }

    fn emit(&self, event: &str, payload: Value) -> SupervisionEvent {
        let seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let ev = SupervisionEvent {
            boot_utc_ms: self.boot_utc_ms,
            seq,
            ts_ms: utc_ms(),
            event: event.to_string(),
            payload,
        };
        let _ = self.events.send(ev.clone());
        ev
    }

    fn persist_state_locked(&self, st: &PersistedSupervisionState) -> std::result::Result<(), SupervisionError> {
        let state_path = self.supervision_dir.join("conversations.json");
        write_json_atomic(&state_path, st)
            .map_err(|e| SupervisionError::Internal(format!("persisting supervision state: {e}")))
    }

    fn clear_expired_lease(summary: &mut ConversationSummary, now: u64) -> bool {
        if let Some(ref lease) = summary.lease
            && lease.expires_at_ms <= now
        {
            summary.lease = None;
            summary.ai_paused = false;
            return true;
        }
        false
    }

    /// Upsert a real or escalated conversation (used by runtime bridges / tests).
    pub async fn upsert_conversation(
        &self,
        id: &str,
        bucket: ConversationBucket,
        channel_id: &str,
        customer_label: &str,
        needs_help_reason: Option<String>,
        initial_message: Option<ConversationMessage>,
    ) -> std::result::Result<ConversationSummary, SupervisionError> {
        if !is_valid_conversation_id(id) || id == "mother" {
            return Err(SupervisionError::BadRequest("invalid conversation id".into()));
        }
        let now = utc_ms();
        let mut st = self.state.lock().await;
        if !st.conversations.contains_key(id) && st.conversations.len() >= MAX_CONVERSATIONS {
            return Err(SupervisionError::Conflict {
                message: "conversation store capacity reached".into(),
                holder_display_name: None,
                expires_at_ms: None,
            });
        }
        let is_needs_help = bucket == ConversationBucket::NeedsHelp;
        let entry = st
            .conversations
            .entry(id.to_string())
            .or_insert_with(|| StoredConversation {
                summary: ConversationSummary {
                    id: id.to_string(),
                    bucket: bucket.clone(),
                    channel_id: channel_id.to_string(),
                    customer_label: customer_label.to_string(),
                    needs_help_reason: needs_help_reason.clone(),
                    waiting_since_ms: if is_needs_help { Some(now) } else { None },
                    updated_at_ms: now,
                    ai_paused: false,
                    lease: None,
                    unread_count: 0,
                    last_preview: String::new(),
                },
                messages: Vec::new(),
            });
        entry.summary.bucket = bucket;
        entry.summary.channel_id = channel_id.to_string();
        entry.summary.customer_label = customer_label.to_string();
        entry.summary.needs_help_reason = needs_help_reason;
        if is_needs_help && entry.summary.waiting_since_ms.is_none() {
            entry.summary.waiting_since_ms = Some(now);
        }
        entry.summary.updated_at_ms = now;
        if let Some(msg) = initial_message {
            entry.summary.last_preview = msg.text.chars().take(120).collect();
            entry.messages.push(msg);
            if entry.messages.len() > MAX_MESSAGES_PER_CONVERSATION {
                let excess = entry.messages.len() - MAX_MESSAGES_PER_CONVERSATION;
                entry.messages.drain(0..excess);
            }
        }
        let summary = entry.summary.clone();
        self.persist_state_locked(&st)?;
        drop(st);
        self.emit("conversation.updated", json!({ "conversation": summary }));
        if is_needs_help {
            self.emit("needs_help.changed", json!({ "conversation_id": id }));
        }
        Ok(summary)
    }

    pub async fn list_conversations(
        &self,
        channel_filter: Option<&str>,
        cursor: Option<usize>,
        limit: usize,
    ) -> ConversationsListResponse {
        let now = utc_ms();
        let mut st = self.state.lock().await;
        let mut expired_any = false;
        for c in st.conversations.values_mut() {
            if Self::clear_expired_lease(&mut c.summary, now) {
                expired_any = true;
            }
        }
        if expired_any {
            let _ = self.persist_state_locked(&st);
        }

        let mother = st
            .conversations
            .get("mother")
            .map(|c| c.summary.clone())
            .unwrap_or_else(|| ConversationSummary {
                id: "mother".into(),
                bucket: ConversationBucket::Mother,
                channel_id: "web".into(),
                customer_label: "Ask Alex".into(),
                needs_help_reason: None,
                waiting_since_ms: None,
                updated_at_ms: now,
                ai_paused: false,
                lease: None,
                unread_count: 0,
                last_preview: String::new(),
            });

        let mut needs_help = Vec::new();
        let mut active = Vec::new();
        let mut practice = Vec::new();
        let filter = channel_filter.map(str::trim).filter(|s| !s.is_empty());

        for c in st.conversations.values() {
            if c.summary.bucket == ConversationBucket::Mother {
                continue;
            }
            if let Some(ch) = filter
                && !c.summary.channel_id.eq_ignore_ascii_case(ch)
            {
                continue;
            }
            match c.summary.bucket {
                ConversationBucket::Mother => {}
                ConversationBucket::NeedsHelp => needs_help.push(c.summary.clone()),
                ConversationBucket::Active => active.push(c.summary.clone()),
                ConversationBucket::Practice => practice.push(c.summary.clone()),
            }
        }

        // Needs help: sorted oldest-waiting first so longest-waiting customer is at top.
        needs_help.sort_by_key(|c| (c.waiting_since_ms.unwrap_or(c.updated_at_ms), c.id.clone()));
        // Active & Practice: most recently updated first.
        active.sort_by(|a, b| b.updated_at_ms.cmp(&a.updated_at_ms).then_with(|| a.id.cmp(&b.id)));
        practice.sort_by(|a, b| b.updated_at_ms.cmp(&a.updated_at_ms).then_with(|| a.id.cmp(&b.id)));

        let cap = limit.clamp(1, 100);
        let offset = cursor.unwrap_or(0);
        let mut has_more = false;
        if offset > 0 || active.len() > cap {
            if offset < active.len() {
                let end = (offset + cap).min(active.len());
                has_more = end < active.len();
                active = active[offset..end].to_vec();
            } else {
                active.clear();
            }
        }
        let next_cursor = if has_more {
            Some((offset + cap).to_string())
        } else {
            None
        };

        ConversationsListResponse {
            boot_utc_ms: self.boot_utc_ms,
            seq: self.seq.load(Ordering::SeqCst),
            mother,
            needs_help,
            active,
            practice,
            next_cursor,
        }
    }

    pub async fn get_messages(
        &self,
        conv_id: &str,
        training_xray: bool,
    ) -> std::result::Result<(ConversationSummary, Vec<ConversationMessage>), SupervisionError> {
        if !is_valid_conversation_id(conv_id) {
            return Err(SupervisionError::BadRequest("invalid conversation id".into()));
        }
        let now = utc_ms();
        let mut st = self.state.lock().await;
        let Some(conv) = st.conversations.get_mut(conv_id) else {
            return Err(SupervisionError::NotFound(format!(
                "conversation `{conv_id}` not found"
            )));
        };
        if Self::clear_expired_lease(&mut conv.summary, now) {
            let _ = self.persist_state_locked(&st);
        }
        let conv = st.conversations.get(conv_id).unwrap();
        let msgs = conv
            .messages
            .iter()
            .map(|m| m.redacted_for_capability(training_xray))
            .collect();
        Ok((conv.summary.clone(), msgs))
    }

    /// Atomically acquire (or renew by same holder) a takeover lease on `conv_id`.
    /// Returns `409 Conflict` if another worker currently holds an active lease.
    pub async fn takeover(
        &self,
        conv_id: &str,
        principal_id: &str,
        display_name: &str,
        ttl_ms: Option<u64>,
    ) -> std::result::Result<ConversationSummary, SupervisionError> {
        if !is_valid_conversation_id(conv_id) {
            return Err(SupervisionError::BadRequest("invalid conversation id".into()));
        }
        let now = utc_ms();
        let effective_ttl = ttl_ms
            .unwrap_or(DEFAULT_LEASE_TTL_MS)
            .clamp(MIN_LEASE_TTL_MS, MAX_LEASE_TTL_MS);

        let mut st = self.state.lock().await;
        let Some(conv) = st.conversations.get_mut(conv_id) else {
            return Err(SupervisionError::NotFound(format!(
                "conversation `{conv_id}` not found"
            )));
        };
        if matches!(conv.summary.bucket, ConversationBucket::Mother) {
            return Err(SupervisionError::BadRequest(
                "takeover lease is not applicable to the mother thread".into(),
            ));
        }
        Self::clear_expired_lease(&mut conv.summary, now);
        if let Some(ref active_lease) = conv.summary.lease
            && active_lease.holder_principal_id != principal_id
        {
            return Err(SupervisionError::Conflict {
                message: format!("Being handled by {}", active_lease.holder_display_name),
                holder_display_name: Some(active_lease.holder_display_name.clone()),
                expires_at_ms: Some(active_lease.expires_at_ms),
            });
        }
        let lease = TakeoverLease {
            holder_principal_id: principal_id.to_string(),
            holder_display_name: display_name.to_string(),
            acquired_at_ms: conv
                .summary
                .lease
                .as_ref()
                .map(|l| l.acquired_at_ms)
                .unwrap_or(now),
            expires_at_ms: now.saturating_add(effective_ttl),
        };
        conv.summary.lease = Some(lease.clone());
        conv.summary.ai_paused = true;
        conv.summary.updated_at_ms = now;
        let summary = conv.summary.clone();
        self.persist_state_locked(&st)?;
        drop(st);

        self.emit(
            "lease.changed",
            json!({ "conversation_id": conv_id, "lease": lease, "ai_paused": true }),
        );
        self.emit("conversation.updated", json!({ "conversation": summary }));
        Ok(summary)
    }

    /// Release takeover lease and resume AI auto-reply.
    pub async fn handback(
        &self,
        conv_id: &str,
        principal_id: &str,
        can_override: bool,
    ) -> std::result::Result<ConversationSummary, SupervisionError> {
        if !is_valid_conversation_id(conv_id) {
            return Err(SupervisionError::BadRequest("invalid conversation id".into()));
        }
        let now = utc_ms();
        let mut st = self.state.lock().await;
        let Some(conv) = st.conversations.get_mut(conv_id) else {
            return Err(SupervisionError::NotFound(format!(
                "conversation `{conv_id}` not found"
            )));
        };
        Self::clear_expired_lease(&mut conv.summary, now);
        if let Some(ref active_lease) = conv.summary.lease
            && active_lease.holder_principal_id != principal_id
            && !can_override
        {
            return Err(SupervisionError::Forbidden(format!(
                "cannot hand back conversation leased by {}",
                active_lease.holder_display_name
            )));
        }
        conv.summary.lease = None;
        conv.summary.ai_paused = false;
        conv.summary.updated_at_ms = now;
        let summary = conv.summary.clone();
        self.persist_state_locked(&st)?;
        drop(st);

        self.emit(
            "lease.changed",
            json!({ "conversation_id": conv_id, "lease": Value::Null, "ai_paused": false }),
        );
        self.emit("conversation.updated", json!({ "conversation": summary }));
        Ok(summary)
    }

    /// Post a human supervisor message. Real conversations (`NeedsHelp`/`Active`) strictly require
    /// an active takeover lease held by `principal_id`; `Mother` and `Practice` allow direct sends.
    pub async fn post_message(
        &self,
        conv_id: &str,
        principal_id: &str,
        display_name: &str,
        text: &str,
    ) -> std::result::Result<ConversationMessage, SupervisionError> {
        if !is_valid_conversation_id(conv_id) {
            return Err(SupervisionError::BadRequest("invalid conversation id".into()));
        }
        let trimmed = text.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_MESSAGE_BYTES {
            return Err(SupervisionError::BadRequest(
                "message text must be non-empty and <= 8192 bytes".into(),
            ));
        }
        let now = utc_ms();
        let mut st = self.state.lock().await;
        let Some(conv) = st.conversations.get_mut(conv_id) else {
            return Err(SupervisionError::NotFound(format!(
                "conversation `{conv_id}` not found"
            )));
        };
        Self::clear_expired_lease(&mut conv.summary, now);

        let requires_lease = matches!(
            conv.summary.bucket,
            ConversationBucket::NeedsHelp | ConversationBucket::Active
        );
        if requires_lease {
            match &conv.summary.lease {
                Some(l) if l.holder_principal_id == principal_id => {}
                Some(l) => {
                    return Err(SupervisionError::Conflict {
                        message: format!("Being handled by {}", l.holder_display_name),
                        holder_display_name: Some(l.holder_display_name.clone()),
                        expires_at_ms: Some(l.expires_at_ms),
                    });
                }
                None => {
                    return Err(SupervisionError::Conflict {
                        message: "Take over the conversation before replying to a live customer"
                            .into(),
                        holder_display_name: None,
                        expires_at_ms: None,
                    });
                }
            }
        }

        let msg = ConversationMessage {
            id: format!("msg-{}", uuid::Uuid::new_v4().simple()),
            conversation_id: conv_id.to_string(),
            ts_ms: now,
            sender_role: "supervisor".into(),
            sender_name: display_name.to_string(),
            text: trimmed.to_string(),
            activity_pills: Vec::new(),
            xray: None,
        };
        conv.messages.push(msg.clone());
        if conv.messages.len() > MAX_MESSAGES_PER_CONVERSATION {
            let excess = conv.messages.len() - MAX_MESSAGES_PER_CONVERSATION;
            conv.messages.drain(0..excess);
        }
        conv.summary.updated_at_ms = now;
        conv.summary.last_preview = trimmed.chars().take(120).collect();
        let summary = conv.summary.clone();
        self.persist_state_locked(&st)?;
        drop(st);

        self.emit(
            "message.added",
            json!({ "conversation_id": conv_id, "message": msg }),
        );
        self.emit("conversation.updated", json!({ "conversation": summary }));
        Ok(msg)
    }

    /// Record immutable `CurationExampleV1` under `<runtime_dir>/curation/` (NEVER touches `/alex/repo/`).
    pub async fn submit_feedback(
        &self,
        conv_id: &str,
        principal_id: &str,
        display_name: &str,
        message_id: Option<String>,
        verdict: &str,
        suggested_reply: Option<&str>,
    ) -> std::result::Result<CurationExampleV1, SupervisionError> {
        if !is_valid_conversation_id(conv_id) {
            return Err(SupervisionError::BadRequest("invalid conversation id".into()));
        }
        let verdict_norm = verdict.trim().to_ascii_lowercase();
        if verdict_norm != "good" && verdict_norm != "rewrite" {
            return Err(SupervisionError::BadRequest(
                "verdict must be `good` or `rewrite`".into(),
            ));
        }
        let (clean_suggested, scrubbed) = if verdict_norm == "rewrite" {
            let raw = suggested_reply.map(str::trim).unwrap_or("");
            if raw.is_empty() || raw.len() > MAX_MESSAGE_BYTES {
                return Err(SupervisionError::BadRequest(
                    "rewrite feedback requires a non-empty suggested_reply <= 8192 bytes".into(),
                ));
            }
            let (s, hit) = scrub_curation_pii(raw);
            (Some(s), hit)
        } else {
            (None, false)
        };

        let channel_id = {
            let st = self.state.lock().await;
            let Some(conv) = st.conversations.get(conv_id) else {
                return Err(SupervisionError::NotFound(format!(
                    "conversation `{conv_id}` not found"
                )));
            };
            conv.summary.channel_id.clone()
        };

        let example_id = format!("cur-{}", uuid::Uuid::new_v4().simple());
        let example = CurationExampleV1 {
            schema: CURATION_EXAMPLE_SCHEMA_V1.into(),
            example_id: example_id.clone(),
            conversation_id: conv_id.to_string(),
            message_id,
            channel_id,
            verdict: verdict_norm,
            suggested_reply: clean_suggested,
            submitted_by_principal: principal_id.to_string(),
            submitted_by_name: display_name.to_string(),
            created_at_ms: utc_ms(),
            pii_scrubbed: scrubbed,
            promoted: false,
            helped_conversations_7d: 0,
        };

        let target = self.curation_dir.join(format!("{example_id}.json"));
        write_json_atomic(&target, &example)
            .map_err(|e| SupervisionError::Internal(format!("persisting curation example: {e}")))?;

        let mut list = self.curation_examples.lock().await;
        list.push(example.clone());
        Ok(example)
    }

    /// Start a 2-click simulated `Practice` conversation in the same chat UI.
    pub async fn start_practice(
        &self,
        channel_id: &str,
        scenario_id: Option<&str>,
    ) -> std::result::Result<ConversationSummary, SupervisionError> {
        let ch = channel_id.trim().to_ascii_lowercase();
        if !is_valid_icon_kind(&ch) {
            return Err(SupervisionError::BadRequest("invalid channel_id".into()));
        }
        let scenario_label = scenario_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(64).collect::<String>())
            .unwrap_or_else(|| "Random customer".into());
        let conv_id = format!("prac-{}", uuid::Uuid::new_v4().simple());
        let now = utc_ms();
        let opening = ConversationMessage {
            id: format!("msg-{}", uuid::Uuid::new_v4().simple()),
            conversation_id: conv_id.clone(),
            ts_ms: now,
            sender_role: "customer".into(),
            sender_name: format!("Practice ({scenario_label})"),
            text: format!(
                "Practice session started on {ch} ({scenario_label}). Say hello or test a customer question."
            ),
            activity_pills: Vec::new(),
            xray: None,
        };
        self.upsert_conversation(
            &conv_id,
            ConversationBucket::Practice,
            &ch,
            &format!("Practice · {scenario_label}"),
            None,
            Some(opening),
        )
        .await
    }

    pub async fn curation_impact(&self, principal_id: &str) -> CurationImpactResponse {
        let list = self.curation_examples.lock().await;
        let mut submitted_count = 0u64;
        let mut promoted_count = 0u64;
        let mut helped_conversations_7d = 0u64;
        for ex in list.iter() {
            if ex.submitted_by_principal == principal_id {
                submitted_count += 1;
                if ex.promoted {
                    promoted_count += 1;
                    helped_conversations_7d += u64::from(ex.helped_conversations_7d);
                }
            }
        }
        CurationImpactResponse {
            submitted_count,
            promoted_count,
            helped_conversations_7d,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "alex-supervision-{tag}-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn svg_validator_accepts_clean_monochrome_and_rejects_xss_and_symlinks() {
        let clean = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><circle cx="12" cy="12" r="9"/></svg>"#;
        assert!(validate_safe_svg(clean).is_ok());

        for bad in [
            b"<svg><script>alert(1)</script></svg>".as_slice(),
            b"<svg onload=\"alert(1)\"></svg>".as_slice(),
            b"<svg><foreignObject><div/></foreignObject></svg>".as_slice(),
            b"<!DOCTYPE svg [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><svg>&xxe;</svg>".as_slice(),
            b"<svg><a href=\"javascript:alert(1)\"></a></svg>".as_slice(),
            b"not-an-svg".as_slice(),
        ] {
            assert!(
                validate_safe_svg(bad).is_err(),
                "expected SVG rejection for {:?}",
                String::from_utf8_lossy(bad)
            );
        }

        // Oversized (> 4 KiB) rejected fail-closed.
        let mut huge = b"<svg>".to_vec();
        huge.resize(MAX_ICON_SVG_BYTES + 16, b' ');
        huge.extend_from_slice(b"</svg>");
        assert!(validate_safe_svg(&huge).is_err());

        // Symlink escape rejected fail-closed by FD-confined open.
        #[cfg(unix)]
        {
            let root = temp_dir("svg-symlink");
            let outside = temp_dir("svg-outside");
            let secret = outside.join("secret.svg");
            fs::write(&secret, clean).unwrap();
            let wf = root.join("workflows/custom_wf");
            fs::create_dir_all(&wf).unwrap();
            fs::write(
                wf.join("workflow.json"),
                r#"{"kind":"custom.wf","ui":{"icon":"activity","icon_file":"icon.svg","label":"Custom"}}"#,
            )
            .unwrap();
            std::os::unix::fs::symlink(&secret, wf.join("icon.svg")).unwrap();

            let reg = IconManifestRegistry::new(vec![root.clone()]);
            let err = reg.load_validated_svg("custom.wf").unwrap_err();
            assert_eq!(err.status_code(), 404);
            let _ = fs::remove_dir_all(&root);
            let _ = fs::remove_dir_all(&outside);
        }
    }

    #[tokio::test]
    async fn atomic_takeover_conflict_409_read_only_guard_and_immutable_curation_ledger() {
        let base = temp_dir("takeover-curation");
        let repo_dir = base.join("repo");
        let runtime_dir = base.join("runtime");
        fs::create_dir_all(&repo_dir).unwrap();
        let soul_path = repo_dir.join("SOUL.md");
        fs::write(&soul_path, "Original immutable soul").unwrap();

        let store = SupervisionStore::open(runtime_dir.clone(), vec![repo_dir.clone()]).unwrap();
        store
            .upsert_conversation(
                "conv-live-1",
                ConversationBucket::NeedsHelp,
                "whatsapp",
                "Customer #42",
                Some("Asked for a human".into()),
                Some(ConversationMessage {
                    id: "m-1".into(),
                    conversation_id: "conv-live-1".into(),
                    ts_ms: utc_ms(),
                    sender_role: "assistant".into(),
                    sender_name: "Alex".into(),
                    text: "How can I help?".into(),
                    activity_pills: vec![],
                    xray: Some(json!({ "ttft_ms": 420, "kv_hit": 0.91 })),
                }),
            )
            .await
            .unwrap();

        // Curator lacks training_xray -> xray overlay MUST be stripped!
        let (_, curator_msgs) = store.get_messages("conv-live-1", false).await.unwrap();
        assert!(curator_msgs[0].xray.is_none());
        let (_, trainer_msgs) = store.get_messages("conv-live-1", true).await.unwrap();
        assert!(trainer_msgs[0].xray.is_some());

        // Posting before takeover MUST fail with 409 Conflict (read-only by default!).
        let pre_err = store
            .post_message("conv-live-1", "curator:alice", "Alice", "Hi there!")
            .await
            .unwrap_err();
        assert_eq!(pre_err.status_code(), 409);

        // Alice acquires atomic takeover lease -> AI paused.
        let leased = store
            .takeover("conv-live-1", "curator:alice", "Alice", None)
            .await
            .unwrap();
        assert!(leased.ai_paused);
        assert_eq!(leased.lease.as_ref().unwrap().holder_display_name, "Alice");

        // Concurrent Bob takeover MUST fail with 409 Conflict citing Alice!
        let bob_err = store
            .takeover("conv-live-1", "curator:bob", "Bob", None)
            .await
            .unwrap_err();
        assert_eq!(bob_err.status_code(), 409);
        assert_eq!(bob_err.to_json()["holder_display_name"], json!("Alice"));

        // Bob cannot hand back Alice's lease without Owner/Operator override -> 403!
        let bob_hb = store
            .handback("conv-live-1", "curator:bob", false)
            .await
            .unwrap_err();
        assert_eq!(bob_hb.status_code(), 403);

        // Alice can reply while holding lease.
        let sent = store
            .post_message("conv-live-1", "curator:alice", "Alice", "I am here to help!")
            .await
            .unwrap();
        assert_eq!(sent.sender_name, "Alice");

        // Alice hands back -> AI resumes.
        let handed = store
            .handback("conv-live-1", "curator:alice", false)
            .await
            .unwrap();
        assert!(!handed.ai_paused);
        assert!(handed.lease.is_none());

        // Feedback writes immutable CurationExampleV1 under runtime/curation/ with PII scrubbed
        // and ZERO bytes modified in repo/!
        let ex = store
            .submit_feedback(
                "conv-live-1",
                "curator:alice",
                "Alice",
                Some("m-1".into()),
                "rewrite",
                Some("Please contact alice@example.com or 12345678901 for confirmation."),
            )
            .await
            .unwrap();
        assert!(ex.pii_scrubbed);
        assert!(!ex.suggested_reply.as_deref().unwrap().contains("alice@example.com"));
        assert!(!ex.suggested_reply.as_deref().unwrap().contains("12345678901"));
        assert!(runtime_dir.join("curation").join(format!("{}.json", ex.example_id)).exists());
        assert_eq!(fs::read_to_string(&soul_path).unwrap(), "Original immutable soul");

        let impact = store.curation_impact("curator:alice").await;
        assert_eq!(impact.submitted_count, 1);

        let _ = fs::remove_dir_all(&base);
    }
}
