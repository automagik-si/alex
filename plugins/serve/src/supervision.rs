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

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::future::Future;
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
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use alex_protocol::utc_ms;
use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{Mutex, broadcast, watch};

pub const CURATION_EXAMPLE_SCHEMA_V1: &str = "alex.curation_example.v1";
pub const MAX_ICON_SVG_BYTES: usize = 4 * 1024;
pub const MAX_MANIFEST_JSON_BYTES: usize = 64 * 1024;
pub const MAX_MESSAGE_BYTES: usize = 8 * 1024;
pub const MAX_CONVERSATIONS: usize = 256;
pub const MAX_MESSAGES_PER_CONVERSATION: usize = 500;
pub const MAX_CURATION_EXAMPLES_IN_MEMORY: usize = 1024;
pub const MAX_CURATION_EXAMPLES_ACTIVE_DISK: usize = 2048;
pub const MAX_CURATION_EXAMPLES_TOTAL_DISK: usize = 8192;
pub const MAX_OUTBOUND_DELIVERY_RECEIPTS: usize = 512;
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_url: Option<String>,
    pub status: String,
    pub elapsed_s: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

/// Outbound delivery receipt recorded whenever a leased supervisor message is dispatched
/// through the supervision channel delivery bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundDeliveryReceipt {
    pub conversation_id: String,
    pub channel_id: String,
    pub message_id: String,
    pub sender_name: String,
    pub text: String,
    pub delivered_at_ms: u64,
}

/// Optional host bridge that delivers leased human supervisor replies to the external customer channel.
pub trait SupervisionDeliveryBridge: Send + Sync {
    fn deliver_supervisor_message<'a>(
        &'a self,
        receipt: OutboundDeliveryReceipt,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>;
}

/// Production HTTP delivery bridge that POSTs leased supervisor replies as JSON
/// `OutboundDeliveryReceipt` to an external channel webhook (`ALEX_SUPERVISION_DELIVERY_URL`).
/// Fails closed (returns `Err`) on transport errors or non-2xx HTTP status without leaking
/// upstream response bodies or credentials.
pub struct HttpSupervisionDeliveryBridge {
    client: reqwest::Client,
    endpoint_url: String,
    bearer_token: Option<String>,
}

impl HttpSupervisionDeliveryBridge {
    pub fn new(endpoint_url: String, bearer_token: Option<String>) -> Result<Self> {
        let trimmed = endpoint_url.trim().to_string();
        if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
            bail!("supervision delivery URL must start with http:// or https://");
        }
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("building supervision delivery HTTP client")?;
        let token = bearer_token
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());
        Ok(Self {
            client,
            endpoint_url: trimmed,
            bearer_token: token,
        })
    }
}

impl SupervisionDeliveryBridge for HttpSupervisionDeliveryBridge {
    fn deliver_supervisor_message<'a>(
        &'a self,
        receipt: OutboundDeliveryReceipt,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let mut req = self.client.post(&self.endpoint_url).json(&receipt);
            if let Some(ref tok) = self.bearer_token {
                req = req.bearer_auth(tok);
            }
            let resp = req
                .send()
                .await
                .map_err(|_| anyhow!("outbound channel delivery transport error"))?;
            if !resp.status().is_success() {
                bail!(
                    "outbound channel delivery returned HTTP {}",
                    resp.status().as_u16()
                );
            }
            Ok(())
        })
    }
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
    BadGateway(String),
    ServiceUnavailable(String),
    Internal(String),
}

impl SupervisionError {
    pub fn status_code(&self) -> u16 {
        match self {
            Self::NotFound(_) => 404,
            Self::BadRequest(_) => 400,
            Self::Forbidden(_) => 403,
            Self::Conflict { .. } => 409,
            Self::BadGateway(_) => 502,
            Self::ServiceUnavailable(_) => 503,
            Self::Internal(_) => 500,
        }
    }

    pub fn to_json(&self) -> Value {
        match self {
            Self::NotFound(m)
            | Self::BadRequest(m)
            | Self::Forbidden(m)
            | Self::BadGateway(m)
            | Self::ServiceUnavailable(m)
            | Self::Internal(m) => {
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

fn is_safe_svg_rel_path(rel: &str) -> bool {
    if rel.is_empty()
        || rel.len() > 256
        || rel.contains('\0')
        || rel.contains('\\')
        || rel.starts_with('/')
    {
        return false;
    }
    let lower = rel.to_ascii_lowercase();
    if !lower.ends_with(".svg") {
        return false;
    }
    let p = Path::new(rel);
    let mut saw_normal = false;
    for comp in p.components() {
        match comp {
            Component::Normal(_) => saw_normal = true,
            Component::CurDir => {}
            _ => return false,
        }
    }
    saw_normal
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
            let Ok(root_meta) = fs::symlink_metadata(root) else {
                continue;
            };
            if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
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
                        let trimmed = rel.trim();
                        if is_safe_svg_rel_path(trimmed) {
                            custom_icons.insert(
                                id.clone(),
                                CustomIconRef {
                                    root: root.clone(),
                                    rel_path: PathBuf::from(trimmed),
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

            // 2. Optional `workflows/<dir>/workflow.json` inside confined root (refuse symlinked workflows/).
            let wf_dir = root.join("workflows");
            let wf_ok = fs::symlink_metadata(&wf_dir)
                .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink());
            if wf_ok
                && let Ok(entries) = fs::read_dir(&wf_dir)
            {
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
                        if is_safe_svg_rel_path(trimmed) {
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
            .map_err(|_| SupervisionError::NotFound("icon unavailable".into()))?;
        validate_safe_svg(&bytes)
            .map_err(|_| SupervisionError::BadRequest("unsafe icon.svg rejected".into()))?;
        Ok(bytes)
    }
}

/// Deterministic lightweight PII scrubber applied before persisting `CurationExampleV1`.
/// Redacts email addresses and 9+ digit sequences (phones/national IDs/card numbers), including
/// digit runs separated by spaces or punctuation (e.g. `+55 11 98765 4321` or `123 456 789 01`).
pub fn scrub_curation_pii(input: &str) -> (String, bool) {
    let mut scrubbed = false;
    // Pass 1: scrub email addresses and single-token 9+ digit identifiers.
    let mut tokens: Vec<String> = Vec::new();
    for tok in input.split_whitespace() {
        let stripped = tok.trim_matches(|c: char| matches!(c, ',' | ';' | ':' | '(' | ')' | '<' | '>' | '"' | '\''));
        if let Some((local, domain)) = stripped.split_once('@')
            && !local.is_empty()
            && domain.contains('.')
            && stripped.len() >= 5
        {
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
    let pass1 = tokens.join(" ");

    // Pass 2: scrub cross-whitespace / punctuation digit runs with >= 9 digits.
    let mut out = String::with_capacity(pass1.len());
    let mut run_start: Option<usize> = None;
    let mut run_digits = 0usize;
    let mut last_digit_end = 0usize;
    for (idx, ch) in pass1.char_indices() {
        let ch_end = idx + ch.len_utf8();
        if ch.is_ascii_digit() {
            if run_start.is_none() {
                run_start = Some(idx);
            }
            run_digits += 1;
            last_digit_end = ch_end;
        } else if run_start.is_some() && matches!(ch, ' ' | '-' | '.' | '/' | '(' | ')' | '+') {
            // Potential separator inside phone/CPF/card digit run; keep scanning.
        } else {
            if let Some(st) = run_start.take() {
                if run_digits >= 9 {
                    out.push_str("[REDACTED_ID]");
                    scrubbed = true;
                } else {
                    out.push_str(&pass1[st..last_digit_end]);
                }
                if last_digit_end < idx {
                    out.push_str(&pass1[last_digit_end..idx]);
                }
                run_digits = 0;
            }
            out.push(ch);
        }
    }
    if let Some(st) = run_start.take() {
        if run_digits >= 9 {
            out.push_str("[REDACTED_ID]");
            scrubbed = true;
        } else {
            out.push_str(&pass1[st..last_digit_end]);
        }
        if last_digit_end < pass1.len() {
            out.push_str(&pass1[last_digit_end..]);
        }
    }
    (out, scrubbed)
}

fn ensure_private_dir(path: &Path) -> Result<()> {
    if path.exists() {
        return Ok(());
    }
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

#[derive(Debug, Default)]
struct CurationLedgerIndex {
    recent: VecDeque<CurationExampleV1>,
    active_files: VecDeque<PathBuf>,
    archived_disk_count: usize,
    impact_by_principal: HashMap<String, CurationImpactResponse>,
    max_in_memory: usize,
    max_active_disk: usize,
    max_total_disk: usize,
}

impl CurationLedgerIndex {
    fn record_impact(&mut self, ex: &CurationExampleV1) {
        let entry = self
            .impact_by_principal
            .entry(ex.submitted_by_principal.clone())
            .or_insert(CurationImpactResponse {
                submitted_count: 0,
                promoted_count: 0,
                helped_conversations_7d: 0,
            });
        entry.submitted_count = entry.submitted_count.saturating_add(1);
        if ex.promoted {
            entry.promoted_count = entry.promoted_count.saturating_add(1);
            entry.helped_conversations_7d = entry
                .helped_conversations_7d
                .saturating_add(u64::from(ex.helped_conversations_7d));
        }
    }

    fn total_disk_count(&self) -> usize {
        self.active_files.len().saturating_add(self.archived_disk_count)
    }
}

/// Durable human supervision + atomic takeover + immutable curation ledger runtime.
pub struct SupervisionStore {
    supervision_dir: PathBuf,
    curation_dir: PathBuf,
    curation_archive_dir: PathBuf,
    icons: IconManifestRegistry,
    boot_utc_ms: u64,
    seq: AtomicU64,
    state: Mutex<PersistedSupervisionState>,
    curation: Mutex<CurationLedgerIndex>,
    outbound_deliveries: Mutex<VecDeque<OutboundDeliveryReceipt>>,
    delivery_bridge: Mutex<Option<Arc<dyn SupervisionDeliveryBridge>>>,
    /// In-flight AI turn cancellation handles keyed by `conversation_id`.
    /// Lock ordering invariant: ALWAYS acquire `self.state` BEFORE `self.active_turns` when taking both.
    active_turns: Mutex<HashMap<String, Vec<(u64, watch::Sender<bool>)>>>,
    turn_reg_seq: AtomicU64,
    events: broadcast::Sender<SupervisionEvent>,
    #[cfg(test)]
    clock_override_ms: Mutex<Option<u64>>,
    #[cfg(test)]
    pre_reply_commit_barrier: Mutex<Option<(watch::Sender<bool>, watch::Receiver<bool>)>>,
}

impl SupervisionStore {
    pub fn open(runtime_dir: PathBuf, icon_roots: Vec<PathBuf>) -> Result<Self> {
        let supervision_dir = runtime_dir.join("supervision");
        let curation_dir = runtime_dir.join("curation");
        let curation_archive_dir = curation_dir.join("archive");
        ensure_private_dir(&supervision_dir)?;
        ensure_private_dir(&curation_dir)?;
        ensure_private_dir(&curation_archive_dir)?;

        // Fail closed on corrupted `conversations.json` so existing conversation history is NEVER
        // silently wiped or overwritten on restart!
        let state_path = supervision_dir.join("conversations.json");
        let mut persisted: PersistedSupervisionState = if state_path.exists() {
            let raw = fs::read(&state_path).context("reading supervision conversations state")?;
            serde_json::from_slice(&raw).map_err(|_| {
                anyhow!("corrupted supervision state file; refusing to overwrite existing history")
            })?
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

        let mut curation_idx = CurationLedgerIndex {
            recent: VecDeque::new(),
            active_files: VecDeque::new(),
            archived_disk_count: 0,
            impact_by_principal: HashMap::new(),
            max_in_memory: MAX_CURATION_EXAMPLES_IN_MEMORY,
            max_active_disk: MAX_CURATION_EXAMPLES_ACTIVE_DISK,
            max_total_disk: MAX_CURATION_EXAMPLES_TOTAL_DISK,
        };

        // Count archived immutable examples into O(1) aggregate impact without loading all into RAM.
        if let Ok(entries) = fs::read_dir(&curation_archive_dir) {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.extension().and_then(|e| e.to_str()) == Some("json")
                    && let Ok(raw) = fs::read(&p)
                    && let Ok(ex) = serde_json::from_slice::<CurationExampleV1>(&raw)
                {
                    curation_idx.archived_disk_count += 1;
                    curation_idx.record_impact(&ex);
                }
            }
        }

        // Load active immutable examples sorted oldest-first, keeping bounded memory tail.
        let mut active_loaded: Vec<(u64, PathBuf, CurationExampleV1)> = Vec::new();
        if let Ok(entries) = fs::read_dir(&curation_dir) {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.extension().and_then(|e| e.to_str()) == Some("json")
                    && let Ok(raw) = fs::read(&p)
                    && let Ok(ex) = serde_json::from_slice::<CurationExampleV1>(&raw)
                {
                    active_loaded.push((ex.created_at_ms, p, ex));
                }
            }
        }
        active_loaded.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        for (_, p, ex) in active_loaded {
            curation_idx.record_impact(&ex);
            curation_idx.active_files.push_back(p);
            curation_idx.recent.push_back(ex);
            while curation_idx.recent.len() > curation_idx.max_in_memory {
                curation_idx.recent.pop_front();
            }
        }

        let (events, _) = broadcast::channel(256);
        Ok(Self {
            supervision_dir,
            curation_dir,
            curation_archive_dir,
            icons: IconManifestRegistry::new(icon_roots),
            boot_utc_ms: now,
            seq: AtomicU64::new(0),
            state: Mutex::new(persisted),
            curation: Mutex::new(curation_idx),
            outbound_deliveries: Mutex::new(VecDeque::new()),
            delivery_bridge: Mutex::new(None),
            active_turns: Mutex::new(HashMap::new()),
            turn_reg_seq: AtomicU64::new(0),
            events,
            #[cfg(test)]
            clock_override_ms: Mutex::new(None),
            #[cfg(test)]
            pre_reply_commit_barrier: Mutex::new(None),
        })
    }

    async fn now_ms(&self) -> u64 {
        #[cfg(test)]
        {
            if let Some(t) = *self.clock_override_ms.lock().await {
                return t;
            }
        }
        utc_ms()
    }

    #[cfg(test)]
    pub async fn set_test_clock_ms(&self, ts: Option<u64>) {
        *self.clock_override_ms.lock().await = ts;
    }

    #[cfg(test)]
    pub async fn set_pre_reply_commit_barrier(
        &self,
        barrier: Option<(watch::Sender<bool>, watch::Receiver<bool>)>,
    ) {
        *self.pre_reply_commit_barrier.lock().await = barrier;
    }

    #[cfg(test)]
    pub async fn set_curation_limits_for_test(
        &self,
        max_in_memory: usize,
        max_active_disk: usize,
        max_total_disk: usize,
    ) {
        let mut idx = self.curation.lock().await;
        idx.max_in_memory = max_in_memory.max(1);
        idx.max_active_disk = max_active_disk.max(1);
        idx.max_total_disk = max_total_disk.max(idx.max_active_disk);
    }

    pub async fn set_delivery_bridge(&self, bridge: Option<Arc<dyn SupervisionDeliveryBridge>>) {
        *self.delivery_bridge.lock().await = bridge;
    }

    pub async fn outbound_deliveries(&self) -> Vec<OutboundDeliveryReceipt> {
        self.outbound_deliveries
            .lock()
            .await
            .iter()
            .cloned()
            .collect()
    }

    /// Atomically check pause state and register an in-flight AI turn cancellation handle for
    /// `conv_id`. Returns `None` (and fires `cancel_tx.send(true)`) if a human already holds an
    /// active takeover lease on `conv_id`.
    ///
    /// Lock ordering: acquires `self.state` BEFORE `self.active_turns` (matching `takeover`),
    /// eliminating any race window where a turn starts right as a human acquires a lease.
    pub async fn register_active_turn(
        &self,
        conv_id: &str,
        cancel_tx: watch::Sender<bool>,
    ) -> Option<u64> {
        if !is_valid_conversation_id(conv_id) {
            return None;
        }
        let now = self.now_ms().await;
        let mut st = self.state.lock().await;
        let lease_expired = st
            .conversations
            .get(conv_id)
            .and_then(|c| c.summary.lease.as_ref())
            .is_some_and(|l| l.expires_at_ms <= now);
        if lease_expired {
            let mut staged = st.clone();
            if let Some(c) = staged.conversations.get_mut(conv_id)
                && Self::clear_expired_lease(&mut c.summary, now)
            {
                let summary = c.summary.clone();
                if self.persist_state_locked(&staged).is_ok() {
                    *st = staged;
                    self.emit_locked(
                        &st,
                        now,
                        "lease.changed",
                        json!({ "conversation_id": conv_id, "lease": Value::Null, "ai_paused": false }),
                    );
                    self.emit_locked(
                        &st,
                        now,
                        "conversation.updated",
                        json!({ "conversation": summary }),
                    );
                }
            }
        }
        if st
            .conversations
            .get(conv_id)
            .is_some_and(|c| c.summary.ai_paused)
        {
            let _ = cancel_tx.send(true);
            return None;
        }
        let reg_id = self.turn_reg_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let mut active = self.active_turns.lock().await;
        active
            .entry(conv_id.to_string())
            .or_default()
            .push((reg_id, cancel_tx));
        Some(reg_id)
    }

    /// Unregister an in-flight AI turn cancellation handle once the turn finishes or cancels.
    pub async fn unregister_active_turn(&self, conv_id: &str, reg_id: u64) {
        let mut active = self.active_turns.lock().await;
        if let Some(list) = active.get_mut(conv_id) {
            list.retain(|(id, _)| *id != reg_id);
            if list.is_empty() {
                active.remove(conv_id);
            }
        }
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

    /// Commit-ordered SSE sequence assignment & broadcast strictly while holding `self.state` lock,
    /// AFTER durable persistence has succeeded.
    fn emit_locked(
        &self,
        _state_guard: &PersistedSupervisionState,
        now: u64,
        event: &str,
        payload: Value,
    ) -> SupervisionEvent {
        let seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let ev = SupervisionEvent {
            boot_utc_ms: self.boot_utc_ms,
            seq,
            ts_ms: now,
            event: event.to_string(),
            payload,
        };
        let _ = self.events.send(ev.clone());
        ev
    }

    fn persist_state_locked(&self, st: &PersistedSupervisionState) -> std::result::Result<(), SupervisionError> {
        let state_path = self.supervision_dir.join("conversations.json");
        write_json_atomic(&state_path, st)
            .map_err(|_| SupervisionError::Internal("failed to persist supervision state".into()))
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

    /// Check whether AI auto-reply is currently paused by an active human takeover lease on `conv_id`.
    /// Automatically expires stale TTL leases (atomically persisted + broadcast in commit order).
    pub async fn is_ai_paused(&self, conv_id: &str) -> bool {
        if !is_valid_conversation_id(conv_id) {
            return false;
        }
        let now = self.now_ms().await;
        let mut st = self.state.lock().await;
        let Some(conv) = st.conversations.get(conv_id) else {
            return false;
        };
        let lease_expired = conv
            .summary
            .lease
            .as_ref()
            .is_some_and(|l| l.expires_at_ms <= now);
        if lease_expired {
            let mut staged = st.clone();
            if let Some(c) = staged.conversations.get_mut(conv_id) {
                Self::clear_expired_lease(&mut c.summary, now);
                let summary = c.summary.clone();
                if self.persist_state_locked(&staged).is_ok() {
                    *st = staged;
                    self.emit_locked(
                        &st,
                        now,
                        "lease.changed",
                        json!({ "conversation_id": conv_id, "lease": Value::Null, "ai_paused": false }),
                    );
                    self.emit_locked(&st, now, "conversation.updated", json!({ "conversation": summary }));
                }
            }
        }
        st.conversations
            .get(conv_id)
            .is_some_and(|c| c.summary.ai_paused)
    }

    /// Record an incoming live customer message from a channel/HTTP inference bridge and return
    /// `(summary, ai_paused)`. When `ai_paused == true`, the caller MUST suspend AI inference!
    pub async fn record_customer_message(
        &self,
        conv_id: &str,
        channel_id: &str,
        customer_label: &str,
        text: &str,
    ) -> std::result::Result<(ConversationSummary, bool), SupervisionError> {
        if !is_valid_conversation_id(conv_id) || conv_id == "mother" {
            return Err(SupervisionError::BadRequest("invalid conversation id".into()));
        }
        let trimmed = text.trim();
        let safe_text: String = trimmed.chars().take(MAX_MESSAGE_BYTES).collect();
        let now = self.now_ms().await;
        let mut st = self.state.lock().await;
        let mut staged = st.clone();
        if !staged.conversations.contains_key(conv_id)
            && staged.conversations.len() >= MAX_CONVERSATIONS
        {
            return Err(SupervisionError::Conflict {
                message: "conversation store capacity reached".into(),
                holder_display_name: None,
                expires_at_ms: None,
            });
        }
        let ch = channel_id.trim();
        let ch_norm = if is_valid_icon_kind(&ch.to_ascii_lowercase()) {
            ch.to_ascii_lowercase()
        } else {
            "web".to_string()
        };
        let label = customer_label.trim();
        let label_norm = if label.is_empty() {
            conv_id.to_string()
        } else {
            label.chars().take(96).collect()
        };
        let entry = staged
            .conversations
            .entry(conv_id.to_string())
            .or_insert_with(|| StoredConversation {
                summary: ConversationSummary {
                    id: conv_id.to_string(),
                    bucket: ConversationBucket::Active,
                    channel_id: ch_norm.clone(),
                    customer_label: label_norm.clone(),
                    needs_help_reason: None,
                    waiting_since_ms: None,
                    updated_at_ms: now,
                    ai_paused: false,
                    lease: None,
                    unread_count: 0,
                    last_preview: String::new(),
                },
                messages: Vec::new(),
            });
        let lease_expired = Self::clear_expired_lease(&mut entry.summary, now);
        let msg = ConversationMessage {
            id: format!("msg-{}", uuid::Uuid::new_v4().simple()),
            conversation_id: conv_id.to_string(),
            ts_ms: now,
            sender_role: "customer".into(),
            sender_name: entry.summary.customer_label.clone(),
            text: safe_text.clone(),
            activity_pills: Vec::new(),
            xray: None,
        };
        entry.messages.push(msg.clone());
        if entry.messages.len() > MAX_MESSAGES_PER_CONVERSATION {
            let excess = entry.messages.len() - MAX_MESSAGES_PER_CONVERSATION;
            entry.messages.drain(0..excess);
        }
        entry.summary.updated_at_ms = now;
        entry.summary.unread_count = entry.summary.unread_count.saturating_add(1);
        entry.summary.last_preview = safe_text.chars().take(120).collect();
        let summary = entry.summary.clone();
        let paused = summary.ai_paused;
        self.persist_state_locked(&staged)?;
        *st = staged;

        if lease_expired {
            self.emit_locked(
                &st,
                now,
                "lease.changed",
                json!({ "conversation_id": conv_id, "lease": Value::Null, "ai_paused": false }),
            );
        }
        self.emit_locked(
            &st,
            now,
            "message.added",
            json!({ "conversation_id": conv_id, "message": msg }),
        );
        self.emit_locked(
            &st,
            now,
            "conversation.updated",
            json!({ "conversation": summary }),
        );
        Ok((summary, paused))
    }

    /// Record an assistant reply produced for an unpaused supervised conversation.
    pub async fn record_assistant_reply(
        &self,
        conv_id: &str,
        text: &str,
        activity_pills: Vec<InlineActivityPill>,
        xray: Option<Value>,
    ) -> std::result::Result<ConversationMessage, SupervisionError> {
        if !is_valid_conversation_id(conv_id) {
            return Err(SupervisionError::BadRequest("invalid conversation id".into()));
        }
        #[cfg(test)]
        {
            let pair = self.pre_reply_commit_barrier.lock().await.take();
            if let Some((entered_tx, mut release_rx)) = pair {
                let _ = entered_tx.send(true);
                while !*release_rx.borrow_and_update() {
                    if release_rx.changed().await.is_err() {
                        break;
                    }
                }
            }
        }
        let now = self.now_ms().await;
        let mut st = self.state.lock().await;
        let mut staged = st.clone();
        let Some(entry) = staged.conversations.get_mut(conv_id) else {
            return Err(SupervisionError::NotFound(format!(
                "conversation `{conv_id}` not found"
            )));
        };
        let lease_expired = Self::clear_expired_lease(&mut entry.summary, now);
        if entry.summary.ai_paused {
            return Err(SupervisionError::Conflict {
                message: "AI auto-reply is paused by an active human takeover lease".into(),
                holder_display_name: entry
                    .summary
                    .lease
                    .as_ref()
                    .map(|l| l.holder_display_name.clone()),
                expires_at_ms: entry.summary.lease.as_ref().map(|l| l.expires_at_ms),
            });
        }
        let safe_text: String = text.trim().chars().take(MAX_MESSAGE_BYTES).collect();
        let msg = ConversationMessage {
            id: format!("msg-{}", uuid::Uuid::new_v4().simple()),
            conversation_id: conv_id.to_string(),
            ts_ms: now,
            sender_role: "assistant".into(),
            sender_name: "Alex".into(),
            text: safe_text.clone(),
            activity_pills,
            xray,
        };
        entry.messages.push(msg.clone());
        if entry.messages.len() > MAX_MESSAGES_PER_CONVERSATION {
            let excess = entry.messages.len() - MAX_MESSAGES_PER_CONVERSATION;
            entry.messages.drain(0..excess);
        }
        entry.summary.updated_at_ms = now;
        entry.summary.last_preview = safe_text.chars().take(120).collect();
        let summary = entry.summary.clone();
        self.persist_state_locked(&staged)?;
        *st = staged;

        if lease_expired {
            self.emit_locked(
                &st,
                now,
                "lease.changed",
                json!({ "conversation_id": conv_id, "lease": Value::Null, "ai_paused": false }),
            );
        }
        self.emit_locked(
            &st,
            now,
            "message.added",
            json!({ "conversation_id": conv_id, "message": msg }),
        );
        self.emit_locked(
            &st,
            now,
            "conversation.updated",
            json!({ "conversation": summary }),
        );
        Ok(msg)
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
        let now = self.now_ms().await;
        let mut st = self.state.lock().await;
        let mut staged = st.clone();
        if !staged.conversations.contains_key(id) && staged.conversations.len() >= MAX_CONVERSATIONS {
            return Err(SupervisionError::Conflict {
                message: "conversation store capacity reached".into(),
                holder_display_name: None,
                expires_at_ms: None,
            });
        }
        let is_needs_help = bucket == ConversationBucket::NeedsHelp;
        let entry = staged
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
        self.persist_state_locked(&staged)?;
        *st = staged;

        self.emit_locked(&st, now, "conversation.updated", json!({ "conversation": summary }));
        if is_needs_help {
            self.emit_locked(&st, now, "needs_help.changed", json!({ "conversation_id": id }));
        }
        Ok(summary)
    }

    pub async fn list_conversations(
        &self,
        channel_filter: Option<&str>,
        cursor: Option<usize>,
        limit: usize,
    ) -> ConversationsListResponse {
        let now = self.now_ms().await;
        let mut st = self.state.lock().await;
        let has_expired = st.conversations.values().any(|c| {
            c.summary
                .lease
                .as_ref()
                .is_some_and(|l| l.expires_at_ms <= now)
        });
        if has_expired {
            let mut staged = st.clone();
            let mut expired_summaries = Vec::new();
            for c in staged.conversations.values_mut() {
                if Self::clear_expired_lease(&mut c.summary, now) {
                    expired_summaries.push(c.summary.clone());
                }
            }
            if !expired_summaries.is_empty() && self.persist_state_locked(&staged).is_ok() {
                *st = staged;
                for summary in expired_summaries {
                    self.emit_locked(
                        &st,
                        now,
                        "lease.changed",
                        json!({ "conversation_id": summary.id, "lease": Value::Null, "ai_paused": false }),
                    );
                    self.emit_locked(&st, now, "conversation.updated", json!({ "conversation": summary }));
                }
            }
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
        let now = self.now_ms().await;
        let mut st = self.state.lock().await;
        let Some(existing) = st.conversations.get(conv_id) else {
            return Err(SupervisionError::NotFound(format!(
                "conversation `{conv_id}` not found"
            )));
        };
        let expired = existing
            .summary
            .lease
            .as_ref()
            .is_some_and(|l| l.expires_at_ms <= now);
        if expired {
            let mut staged = st.clone();
            if let Some(conv) = staged.conversations.get_mut(conv_id)
                && Self::clear_expired_lease(&mut conv.summary, now)
            {
                let summary = conv.summary.clone();
                if self.persist_state_locked(&staged).is_ok() {
                    *st = staged;
                    self.emit_locked(
                        &st,
                        now,
                        "lease.changed",
                        json!({ "conversation_id": conv_id, "lease": Value::Null, "ai_paused": false }),
                    );
                    self.emit_locked(&st, now, "conversation.updated", json!({ "conversation": summary }));
                }
            }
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
        let now = self.now_ms().await;
        let effective_ttl = ttl_ms
            .unwrap_or(DEFAULT_LEASE_TTL_MS)
            .clamp(MIN_LEASE_TTL_MS, MAX_LEASE_TTL_MS);

        let mut st = self.state.lock().await;
        let mut staged = st.clone();
        let Some(conv) = staged.conversations.get_mut(conv_id) else {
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
        self.persist_state_locked(&staged)?;
        *st = staged;

        // Immediately cancel any in-flight AI turns on this conversation while still holding
        // `self.state` so no concurrent `register_active_turn` can slip past the lease commit!
        {
            let mut active = self.active_turns.lock().await;
            if let Some(turns) = active.remove(conv_id) {
                for (_, tx) in turns {
                    let _ = tx.send(true);
                }
            }
        }

        self.emit_locked(
            &st,
            now,
            "lease.changed",
            json!({ "conversation_id": conv_id, "lease": lease, "ai_paused": true }),
        );
        self.emit_locked(&st, now, "conversation.updated", json!({ "conversation": summary }));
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
        let now = self.now_ms().await;
        let mut st = self.state.lock().await;
        let mut staged = st.clone();
        let Some(conv) = staged.conversations.get_mut(conv_id) else {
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
        self.persist_state_locked(&staged)?;
        *st = staged;

        self.emit_locked(
            &st,
            now,
            "lease.changed",
            json!({ "conversation_id": conv_id, "lease": Value::Null, "ai_paused": false }),
        );
        self.emit_locked(&st, now, "conversation.updated", json!({ "conversation": summary }));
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
        let now = self.now_ms().await;
        // Phase A (under `self.state` lock): validate conversation, clear any expired lease,
        // verify lease ownership, and construct the candidate message + outbound delivery receipt.
        let (requires_lease, msg, delivery_receipt) = {
            let mut st = self.state.lock().await;
            let Some(existing) = st.conversations.get(conv_id) else {
                return Err(SupervisionError::NotFound(format!(
                    "conversation `{conv_id}` not found"
                )));
            };
            let lease_expired = existing
                .summary
                .lease
                .as_ref()
                .is_some_and(|l| l.expires_at_ms <= now);
            if lease_expired {
                let mut staged_exp = st.clone();
                if let Some(c) = staged_exp.conversations.get_mut(conv_id)
                    && Self::clear_expired_lease(&mut c.summary, now)
                {
                    let summary = c.summary.clone();
                    // Fail closed if clearing an expired lease cannot be persisted so a stale
                    // holder can NEVER slip past lease enforcement and trigger outbound delivery!
                    self.persist_state_locked(&staged_exp)?;
                    *st = staged_exp;
                    self.emit_locked(
                        &st,
                        now,
                        "lease.changed",
                        json!({ "conversation_id": conv_id, "lease": Value::Null, "ai_paused": false }),
                    );
                    self.emit_locked(
                        &st,
                        now,
                        "conversation.updated",
                        json!({ "conversation": summary }),
                    );
                }
            }
            let conv = st.conversations.get(conv_id).unwrap();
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
                            message:
                                "Take over the conversation before replying to a live customer"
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
            let receipt = if requires_lease {
                Some(OutboundDeliveryReceipt {
                    conversation_id: conv_id.to_string(),
                    channel_id: conv.summary.channel_id.clone(),
                    message_id: msg.id.clone(),
                    sender_name: display_name.to_string(),
                    text: trimmed.to_string(),
                    delivered_at_ms: now,
                })
            } else {
                None
            };
            (requires_lease, msg, receipt)
        };

        // Phase B (unlocked): live customer conversations (`NeedsHelp`/`Active`) STRICTLY require
        // a configured external delivery bridge — fail closed with `503 Service Unavailable` when
        // unconfigured or `502 Bad Gateway` on delivery error, producing ZERO persisted phantom
        // message, ZERO SSE broadcast, and ZERO false `OutboundDeliveryReceipt`! (`Mother` and
        // `Practice` threads stay direct with `delivery_receipt == None`.)
        let mut bridge_dispatched = false;
        if let Some(ref receipt) = delivery_receipt {
            let Some(b) = self.delivery_bridge.lock().await.clone() else {
                return Err(SupervisionError::ServiceUnavailable(
                    "outbound channel delivery bridge is not configured".into(),
                ));
            };
            if b.deliver_supervisor_message(receipt.clone()).await.is_err() {
                return Err(SupervisionError::BadGateway(
                    "outbound channel delivery failed".into(),
                ));
            }
            bridge_dispatched = true;
        }

        // Phase C (re-acquire `self.state` lock): re-verify lease (unless external delivery
        // already succeeded under Phase A's verified lease), stage & atomically persist,
        // emit commit-ordered SSE events, and record the confirmed delivery receipt.
        let commit_now = self.now_ms().await;
        {
            let mut st = self.state.lock().await;
            let mut staged = st.clone();
            let Some(conv) = staged.conversations.get_mut(conv_id) else {
                return Err(SupervisionError::NotFound(format!(
                    "conversation `{conv_id}` not found"
                )));
            };
            Self::clear_expired_lease(&mut conv.summary, commit_now);
            if requires_lease && !bridge_dispatched {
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
                            message:
                                "Take over the conversation before replying to a live customer"
                                    .into(),
                            holder_display_name: None,
                            expires_at_ms: None,
                        });
                    }
                }
            }
            conv.messages.push(msg.clone());
            if conv.messages.len() > MAX_MESSAGES_PER_CONVERSATION {
                let excess = conv.messages.len() - MAX_MESSAGES_PER_CONVERSATION;
                conv.messages.drain(0..excess);
            }
            conv.summary.updated_at_ms = commit_now;
            conv.summary.last_preview = trimmed.chars().take(120).collect();
            let summary = conv.summary.clone();
            self.persist_state_locked(&staged)?;
            *st = staged;

            self.emit_locked(
                &st,
                commit_now,
                "message.added",
                json!({ "conversation_id": conv_id, "message": msg }),
            );
            self.emit_locked(
                &st,
                commit_now,
                "conversation.updated",
                json!({ "conversation": summary }),
            );
        }

        if let Some(receipt) = delivery_receipt {
            let mut q = self.outbound_deliveries.lock().await;
            q.push_back(receipt);
            while q.len() > MAX_OUTBOUND_DELIVERY_RECEIPTS {
                q.pop_front();
            }
        }
        Ok(msg)
    }

    /// Record immutable `CurationExampleV1` under `<runtime_dir>/curation/` (NEVER touches `/alex/repo/`).
    /// Enforces bounded active disk/memory capacity while preserving immutable records via archival.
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

        let now = self.now_ms().await;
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
            created_at_ms: now,
            pii_scrubbed: scrubbed,
            promoted: false,
            helped_conversations_7d: 0,
        };

        let mut idx = self.curation.lock().await;
        if idx.total_disk_count() >= idx.max_total_disk {
            return Err(SupervisionError::Conflict {
                message: "curation ledger capacity reached".into(),
                holder_display_name: None,
                expires_at_ms: None,
            });
        }

        let target = self.curation_dir.join(format!("{example_id}.json"));
        write_json_atomic(&target, &example)
            .map_err(|_| SupervisionError::Internal("failed to persist curation example".into()))?;

        idx.record_impact(&example);
        idx.active_files.push_back(target);
        idx.recent.push_back(example.clone());
        while idx.recent.len() > idx.max_in_memory {
            idx.recent.pop_front();
        }
        // Rotate oldest immutable active records into `curation/archive/` to bound active dir size
        // while preserving every immutable file untouched!
        while idx.active_files.len() > idx.max_active_disk {
            if let Some(oldest_path) = idx.active_files.pop_front() {
                if let Some(fname) = oldest_path.file_name() {
                    let archive_target = self.curation_archive_dir.join(fname);
                    if fs::rename(&oldest_path, &archive_target).is_ok() {
                        idx.archived_disk_count += 1;
                    } else {
                        // Preserve path in active queue if archive rename failed.
                        idx.active_files.push_front(oldest_path);
                        break;
                    }
                }
            }
        }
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
        let now = self.now_ms().await;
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
        let idx = self.curation.lock().await;
        idx.impact_by_principal
            .get(principal_id)
            .cloned()
            .unwrap_or(CurationImpactResponse {
                submitted_count: 0,
                promoted_count: 0,
                helped_conversations_7d: 0,
            })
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
        struct AcceptAllTestBridge;
        impl SupervisionDeliveryBridge for AcceptAllTestBridge {
            fn deliver_supervisor_message<'a>(
                &'a self,
                _receipt: OutboundDeliveryReceipt,
            ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
                Box::pin(async { Ok(()) })
            }
        }
        store
            .set_delivery_bridge(Some(Arc::new(AcceptAllTestBridge)))
            .await;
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

    #[tokio::test]
    async fn r2_concurrent_takeover_ttl_expiry_rollback_corrupt_json_bounded_curation_and_sse_order() {
        let base = temp_dir("r2-hardening");
        let runtime_dir = base.join("runtime");

        // 1. Cross-whitespace PII scrubbing (spaced phone & CPF).
        let (scrubbed_text, hit) =
            scrub_curation_pii("Call +55 11 98765 4321 or doc 123 456 789 01 or mail a@b.co.");
        assert!(hit);
        assert!(!scrubbed_text.contains("98765"), "spaced phone leaked: {scrubbed_text}");
        assert!(!scrubbed_text.contains("456"), "spaced ID leaked: {scrubbed_text}");
        assert!(!scrubbed_text.contains("a@b.co"), "email leaked: {scrubbed_text}");

        // 2. Non-.svg icon_file & symlinked workflows/ dir rejected fail-closed, AND errors leak ZERO host paths.
        #[cfg(unix)]
        {
            let icon_root = base.join("icon-root");
            let ext_wf = base.join("external-workflows");
            fs::create_dir_all(&icon_root).unwrap();
            fs::create_dir_all(&ext_wf).unwrap();
            fs::write(
                icon_root.join("channels.json"),
                r#"{"channels":[{"id":"badext","label":"Bad","icon_file":"not_svg.txt"}]}"#,
            )
            .unwrap();
            std::os::unix::fs::symlink(&ext_wf, icon_root.join("workflows")).unwrap();
            let reg = IconManifestRegistry::new(vec![icon_root.clone()]);
            let (cat, _) = reg.load_catalog();
            assert!(
                cat.channels
                    .iter()
                    .find(|c| c.id == "badext")
                    .is_some_and(|c| c.icon_url.is_none()),
                "non-.svg icon_file MUST be ignored"
            );
            let err = reg.load_validated_svg("badext").unwrap_err();
            let err_str = err.to_json().to_string();
            assert!(!err_str.contains(&base.display().to_string()), "error leaked host path: {err_str}");
        }

        // 3. Genuinely concurrent `tokio::join!` takeover race -> EXACTLY 1 succeeds, others get 409!
        let store = Arc::new(SupervisionStore::open(runtime_dir.clone(), vec![]).unwrap());
        let t0 = 1_750_000_000_000u64;
        store.set_test_clock_ms(Some(t0)).await;
        let mut rx = store.subscribe_events();
        store
            .upsert_conversation(
                "wa:race-1",
                ConversationBucket::NeedsHelp,
                "whatsapp",
                "Customer Race",
                Some("Escalated".into()),
                None,
            )
            .await
            .unwrap();

        let (r1, r2, r3) = tokio::join!(
            store.takeover("wa:race-1", "curator:a", "Alice", Some(30_000)),
            store.takeover("wa:race-1", "curator:b", "Bob", Some(30_000)),
            store.takeover("wa:race-1", "curator:c", "Carol", Some(30_000)),
        );
        let results = [r1, r2, r3];
        let wins: Vec<_> = results.iter().filter(|r| r.is_ok()).collect();
        let conflicts: Vec<_> = results
            .iter()
            .filter(|r| matches!(r, Err(SupervisionError::Conflict { .. })))
            .collect();
        assert_eq!(wins.len(), 1, "exactly 1 concurrent takeover MUST win");
        assert_eq!(conflicts.len(), 2, "all other concurrent takeovers MUST get 409 Conflict");
        assert!(store.is_ai_paused("wa:race-1").await);

        // 4. Lease TTL expiry auto-resumes AI & emits lease.changed(ai_paused: false).
        store.set_test_clock_ms(Some(t0 + 35_000)).await;
        assert!(
            !store.is_ai_paused("wa:race-1").await,
            "expired takeover lease MUST automatically resume AI"
        );

        // Verify strictly monotonic commit-ordered SSE sequence numbers across all events so far!
        let mut last_seq = 0u64;
        let mut saw_lease_expired = false;
        while let Ok(ev) = rx.try_recv() {
            assert!(
                ev.seq > last_seq,
                "SSE events MUST arrive strictly in commit seq order ({} <= {last_seq})",
                ev.seq
            );
            last_seq = ev.seq;
            if ev.event == "lease.changed" && ev.payload["ai_paused"] == json!(false) {
                saw_lease_expired = true;
            }
        }
        assert!(saw_lease_expired, "expired lease MUST broadcast lease.changed(ai_paused=false)");

        // 5. Persistence failure rollback: read-only supervision dir causes takeover to fail 500
        //    with ZERO host-path leakage AND leaves in-memory state completely unchanged!
        #[cfg(unix)]
        {
            let sup_dir = runtime_dir.join("supervision");
            fs::set_permissions(&sup_dir, fs::Permissions::from_mode(0o500)).unwrap();
            let err = store
                .takeover("wa:race-1", "curator:a", "Alice", Some(30_000))
                .await
                .unwrap_err();
            assert_eq!(err.status_code(), 500);
            let err_json = err.to_json().to_string();
            assert!(
                !err_json.contains(&sup_dir.display().to_string()),
                "persist error leaked host path: {err_json}"
            );
            assert!(
                !store.is_ai_paused("wa:race-1").await,
                "failed persistence MUST roll back in-memory state (ai_paused must remain false)"
            );
            fs::set_permissions(&sup_dir, fs::Permissions::from_mode(0o700)).unwrap();
            let retry_ok = store
                .takeover("wa:race-1", "curator:a", "Alice", Some(30_000))
                .await
                .unwrap();
            assert!(retry_ok.ai_paused);
        }

        // 6. Bounded curation ledger: active disk rotates oldest immutable files into archive/,
        //    total capacity fails closed with 409, and O(1) impact preserves total across restarts!
        store.set_curation_limits_for_test(2, 2, 4).await;
        for i in 0..4 {
            store
                .submit_feedback(
                    "wa:race-1",
                    "curator:a",
                    "Alice",
                    None,
                    "good",
                    None,
                )
                .await
                .unwrap_or_else(|e| panic!("feedback #{i} failed: {e:?}"));
        }
        let cap_err = store
            .submit_feedback("wa:race-1", "curator:a", "Alice", None, "good", None)
            .await
            .unwrap_err();
        assert_eq!(cap_err.status_code(), 409, "exceeding total curation cap MUST return 409");
        let active_count = fs::read_dir(runtime_dir.join("curation"))
            .unwrap()
            .flatten()
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("json"))
            .count();
        let archive_count = fs::read_dir(runtime_dir.join("curation/archive"))
            .unwrap()
            .flatten()
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("json"))
            .count();
        assert_eq!(active_count, 2, "active curation dir MUST stay bounded at max_active_disk");
        assert_eq!(archive_count, 2, "oldest immutable examples MUST rotate into curation/archive/");
        assert_eq!(store.curation_impact("curator:a").await.submitted_count, 4);

        // Reloading store preserves exact impact across active + archive!
        let reloaded = SupervisionStore::open(runtime_dir.clone(), vec![]).unwrap();
        assert_eq!(reloaded.curation_impact("curator:a").await.submitted_count, 4);

        // 7. Corrupted `conversations.json` MUST fail closed on open AND preserve exact bytes!
        let state_file = runtime_dir.join("supervision/conversations.json");
        let corrupt_bytes = b"{corrupted-json-must-not-be-wiped";
        fs::write(&state_file, corrupt_bytes).unwrap();
        let open_err = SupervisionStore::open(runtime_dir.clone(), vec![]).err();
        assert!(open_err.is_some(), "corrupt conversations.json MUST fail closed");
        assert_eq!(
            fs::read(&state_file).unwrap(),
            corrupt_bytes,
            "corrupt conversations.json MUST remain untouched on disk"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn http_delivery_bridge_fail_closed_and_active_turn_takeover_cancellation() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let base = std::env::temp_dir().join(format!(
            "alex-supervision-r3-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let runtime_dir = base.join("runtime");
        fs::create_dir_all(&runtime_dir).unwrap();

        let store = Arc::new(SupervisionStore::open(runtime_dir.clone(), vec![]).unwrap());
        store
            .upsert_conversation(
                "wa:bridge-1",
                ConversationBucket::Active,
                "whatsapp",
                "Customer Bridge",
                None,
                None,
            )
            .await
            .unwrap();

        // 1. Register in-flight turn -> takeover fires cancel_tx immediately & blocks late AI reply!
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        let reg_id = store
            .register_active_turn("wa:bridge-1", cancel_tx)
            .await
            .expect("unpaused conversation must accept turn registration");
        assert!(!*cancel_rx.borrow());

        store
            .takeover("wa:bridge-1", "curator:alice", "Alice", Some(60_000))
            .await
            .unwrap();
        assert!(
            *cancel_rx.borrow(),
            "takeover MUST immediately cancel in-flight AI turns"
        );
        // Any late registration after takeover immediately cancels and returns None.
        let (late_tx, late_rx) = watch::channel(false);
        assert!(
            store.register_active_turn("wa:bridge-1", late_tx).await.is_none(),
            "paused conversation MUST refuse new active turn registration"
        );
        assert!(*late_rx.borrow());
        // Late AI reply while paused MUST be rejected with 409 Conflict!
        let late_ai_err = store
            .record_assistant_reply("wa:bridge-1", "stale AI reply", Vec::new(), None)
            .await
            .unwrap_err();
        assert_eq!(late_ai_err.status_code(), 409);
        store.unregister_active_turn("wa:bridge-1", reg_id).await;
        // Also ensure cancel_rx stays used cleanly.
        let _ = cancel_rx.borrow_and_update();

        // 1b. Unconfigured delivery bridge on live customer thread MUST fail closed 503 with
        //     ZERO persisted phantom message and ZERO false OutboundDeliveryReceipt (while
        //     Practice threads still allow direct sends without a bridge)!
        let uncfg_err = store
            .post_message("wa:bridge-1", "curator:alice", "Alice", "No bridge configured")
            .await
            .unwrap_err();
        assert_eq!(uncfg_err.status_code(), 503, "unconfigured live delivery bridge MUST return 503");
        assert!(store.outbound_deliveries().await.is_empty());
        assert!(store.get_messages("wa:bridge-1", false).await.unwrap().1.is_empty());

        let prac = store.start_practice("whatsapp", None).await.unwrap();
        let prac_msg = store
            .post_message(&prac.id, "curator:alice", "Alice", "Practice direct message")
            .await
            .unwrap();
        assert_eq!(prac_msg.text, "Practice direct message");

        // 2. Real HttpSupervisionDeliveryBridge: 500 failure -> 502 Bad Gateway, ZERO persisted
        //    phantom message, ZERO SSE event, ZERO false delivery receipt!
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let status_mode = Arc::new(std::sync::atomic::AtomicU16::new(500));
        let received_bodies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let status_mode_srv = Arc::clone(&status_mode);
        let received_srv = Arc::clone(&received_bodies);
        let srv_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
                received_srv.lock().await.push(req_text);
                let code = status_mode_srv.load(Ordering::SeqCst);
                let reason = if code == 200 { "OK" } else { "Internal Server Error" };
                let resp = format!(
                    "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        let bridge = HttpSupervisionDeliveryBridge::new(
            format!("http://{addr}/deliver"),
            Some("test-bridge-auth".into()),
        )
        .unwrap();
        store.set_delivery_bridge(Some(Arc::new(bridge))).await;

        let mut sse_rx = store.subscribe_events();
        let fail_err = store
            .post_message("wa:bridge-1", "curator:alice", "Alice", "Should fail delivery")
            .await
            .unwrap_err();
        assert_eq!(fail_err.status_code(), 502, "failed delivery bridge MUST return 502");
        assert!(
            store.outbound_deliveries().await.is_empty(),
            "failed delivery MUST NOT record a false OutboundDeliveryReceipt"
        );
        let (_, msgs_after_fail) = store.get_messages("wa:bridge-1", false).await.unwrap();
        assert!(
            msgs_after_fail.is_empty(),
            "failed delivery MUST NOT persist a phantom supervisor message"
        );
        assert!(
            sse_rx.try_recv().is_err(),
            "failed delivery MUST NOT broadcast SSE message.added"
        );

        // 3. Flip webhook to 200 OK -> post_message succeeds, persists message, broadcasts SSE,
        //    and records verified OutboundDeliveryReceipt!
        status_mode.store(200, Ordering::SeqCst);
        let ok_msg = store
            .post_message("wa:bridge-1", "curator:alice", "Alice", "Delivered cleanly!")
            .await
            .unwrap();
        assert_eq!(ok_msg.text, "Delivered cleanly!");
        let receipts = store.outbound_deliveries().await;
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0].conversation_id, "wa:bridge-1");
        assert_eq!(receipts[0].message_id, ok_msg.id);
        let (_, msgs_after_ok) = store.get_messages("wa:bridge-1", false).await.unwrap();
        assert_eq!(msgs_after_ok.len(), 1);
        assert_eq!(msgs_after_ok[0].text, "Delivered cleanly!");
        let reqs = received_bodies.lock().await;
        assert_eq!(reqs.len(), 2);
        assert!(
            reqs[1]
                .to_ascii_lowercase()
                .contains("authorization: bearer test-bridge-auth")
        );
        assert!(reqs[1].contains("Delivered cleanly!"));
        drop(reqs);

        // 4. Expired lease + persist failure MUST propagate 500 with ZERO webhook calls!
        #[cfg(unix)]
        {
            let t_now = utc_ms();
            store.set_test_clock_ms(Some(t_now + 120_000)).await;
            let sup_dir = runtime_dir.join("supervision");
            fs::set_permissions(&sup_dir, fs::Permissions::from_mode(0o500)).unwrap();
            let exp_err = store
                .post_message("wa:bridge-1", "curator:alice", "Alice", "Stale expired holder")
                .await
                .unwrap_err();
            fs::set_permissions(&sup_dir, fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(
                exp_err.status_code(),
                500,
                "failed expired-lease cleanup persistence MUST fail closed 500 (never fall through)"
            );
            assert_eq!(
                received_bodies.lock().await.len(),
                2,
                "expired-lease persist error MUST make ZERO outbound webhook calls"
            );
        }

        srv_task.abort();
        let _ = fs::remove_dir_all(&base);
    }
}
