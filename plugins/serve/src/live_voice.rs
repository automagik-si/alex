//! Native Rust FramelessBidi `/v1/live` realtime voice engine (`0 B` Core bloat).
//!
//! Serves both:
//! - Direct WebSocket upgrades on `ws://<host>:<port>/v1/live`
//! - In-process channels inside `codex_rpc.rs` (`thread/realtime/*`) when `ALEX_LIVE_VOICE_URL` is unset
//!
//! Design invariants:
//! 1. **Conscious speech (never a screen-reader):** Speaking is an explicit decision via the
//!    `speak` tool (or filtered conversational prose on explicit `speakable` / voice turns).
//!    `commentary` updates silent session awareness only and NEVER triggers unsolicited TTS.
//!    Structured code/JSON/markdown blocks are never read aloud.
//! 2. **Delegation loop:** Complex/structured tasks emit `delegation.created` so the host
//!    coding/agent turn runs quietly on screen, then returns a concise takeaway via
//!    `delegation.context.append` (`channel: "speakable"`).
//! 3. **Lab Job 56 Drama 3 wire contract:** Always sends lossless 44.1 kHz `.wav` + verbatim `.txt`
//!    references INLINE (`references: [{ data, media_type: "audio/wav", text }]`, NO `data:` prefix,
//!    NEVER `/v1/audio/voices`), with golden verified sampling (`temperature: 1.0`, `top_p: 0.9`,
//!    `top_k: 30`, `stream: false`, `response_format: "wav"`), resampled cleanly to mono PCM16 via
//!    `alex_voice::wav::parse` + `alex_voice::resample::Resampler`.
//! 4. **Optional OpenAI-compatible STT (`ALEX_LIVE_STT_URL`):** Uses `alex_voice::vad::Vad` for
//!    true barge-in cancellation + speech endpointing, wrapping utterances in RIFF/WAV for
//!    `POST /v1/audio/transcriptions` when configured.

use std::collections::VecDeque;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use alex_agentd::alex_llm::{ensure_rustls_provider, resolve_api_key_with_source};
use alex_voice::gate::GateAction;
use alex_voice::resample::Resampler;
// `Vad` stays imported for the studio.voice.v2 pipeline (`live_voice::studio`, via `super::*`).
use alex_voice::vad::{Vad, VadConfig};
use alex_voice::{le_from_samples, samples_from_le, wav};
use alex_voice_plugin::audio_gate::{
    BlindAbSwapper, CascadedAudioGate, ModelLicensePolicy, OpaqueArmAssignment, VoiceGateProfile,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex, mpsc, watch};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::protocol::Role as WsRole;

use crate::expression::{
    Expression, ExpressionInertia, ExpressionSource, ExpressionUpdate,
    apply_drama3_expression_tag,
};
use crate::flight_recorder::{
    DataGuardStage, FlightRecorder, LlmStage, MicVadStage, SessionScope, SpanProvenance, SttStage,
    TransportStage, TtsStage, VoiceTurnRecord,
};

/// Optional session-scoped Flight Recorder sink attached to a `/v1/live` session (RFC 0008).
#[derive(Clone)]
pub struct VoiceTelemetrySink {
    pub recorder: Arc<FlightRecorder>,
    pub scope: SessionScope,
    pub browser_audio_telemetry_opt_in: bool,
}

mod studio;

pub const DEFAULT_LIVE_LLM_MODEL: &str = "alex-voice";
pub const DEFAULT_LIVE_OUTPUT_SAMPLE_RATE: u32 = 24_000;
const VAD_SAMPLE_RATE: u32 = 16_000;
/// 100 ms of 24 kHz mono PCM16 = 2400 samples = 4800 bytes per `output_audio.delta` chunk.
const OUTPUT_CHUNK_MS: usize = 100;
const MAX_HISTORY_MESSAGES: usize = 24;
const MAX_STT_UTT_SAMPLES: usize = VAD_SAMPLE_RATE as usize * 30; // 30 s safety cap

/// Redacted progress events emitted by the delegated High Brain (`thinking=high`, full tools)
/// back to the `studio.voice.v2` session. Never contains raw tool arguments or raw tool outputs.
#[derive(Debug, Clone)]
pub(crate) enum VoiceBrainEvent {
    ContentDelta(String),
    ToolStarted { name: String },
    ToolFinished { name: String, ok: bool },
    Finished {
        ok: bool,
        cancelled: bool,
        content: String,
        error: Option<String>,
    },
}

pub(crate) type VoiceBrainStartFuture = Pin<
    Box<
        dyn Future<
                Output = Result<
                    (
                        String,
                        mpsc::UnboundedReceiver<VoiceBrainEvent>,
                        watch::Sender<bool>,
                    ),
                    String,
                >,
            > + Send,
    >,
>;

/// Factory closure admitting a High Brain turn (`prompt`, `history`, `system_prompt`).
pub(crate) type VoiceBrainStarter =
    Arc<dyn Fn(String, Vec<(String, String)>, Option<String>) -> VoiceBrainStartFuture + Send + Sync>;

/// Safe, non-network voice profile optionally loaded from a confined repo file
/// (`<workspace>/.alex/voice.json` or `<alex_dir>/repo/.alex/voice.json`).
///
/// SECURITY: Never deserializes endpoints (`stt_url`, `tts_url`, `llm_base_url`), headers,
/// or credentials (`api_key`, `api_key_env`) so workspace/repo config can never redirect
/// audio or exfiltrate bearer tokens to an attacker-controlled host. Gateway audio endpoints
/// may only be derived from the operator-configured `ALEX_LLM_BASE_URL`.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConfinedVoiceProfile {
    /// When `true` (or omitted while any voice metadata field is set), derive
    /// `/audio/transcriptions` and `/audio/speech` from the operator's `ALEX_LLM_BASE_URL`
    /// whenever `ALEX_LIVE_STT_URL` / `ALEX_LIVE_TTS_URL` are unset and not explicitly disabled.
    #[serde(default)]
    pub use_gateway_audio: Option<bool>,
    /// Optional STT model name (e.g. `"whisper-1"`).
    #[serde(default)]
    pub stt_model: Option<String>,
    /// Optional TTS model name (e.g. `"tts-1"`).
    #[serde(default)]
    pub tts_model: Option<String>,
    /// Optional TTS voice identifier (`voice` or alias `voice_id`).
    #[serde(default, alias = "voice_id")]
    pub voice: Option<String>,
    /// Optional language tag (ASCII alphanumeric + `'-'`, e.g. `"pt"` or `"pt-BR"`).
    #[serde(default)]
    pub language: Option<String>,
    /// Optional incremental PCM streaming opt-in (requires `tts_model`).
    #[serde(default)]
    pub stream_tts: Option<bool>,
    /// Optional streaming PCM sample rate (`8_000..=96_000`, default `24_000`).
    #[serde(default)]
    pub stream_pcm_rate: Option<u32>,
}

impl ConfinedVoiceProfile {
    /// Validate and normalize every field; fails closed (`None`) on any malformed value.
    fn validated(self) -> Option<Self> {
        let clean_model = |opt: Option<String>| -> Option<Option<String>> {
            match opt {
                None => Some(None),
                Some(raw) => {
                    let t = raw.trim();
                    if t.is_empty() {
                        return Some(None);
                    }
                    if t.len() > 128 || t.chars().any(char::is_control) {
                        return None;
                    }
                    Some(Some(t.to_string()))
                }
            }
        };
        let stt_model = clean_model(self.stt_model)?;
        let tts_model = clean_model(self.tts_model)?;
        let voice = match self.voice {
            None => None,
            Some(raw) => {
                let t = raw.trim();
                if t.is_empty() {
                    None
                } else if t.len() <= 64
                    && !t.starts_with('.')
                    && !t.ends_with('.')
                    && !t.contains("..")
                    && t.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                {
                    Some(t.to_string())
                } else {
                    return None;
                }
            }
        };
        let language = match self.language {
            None => None,
            Some(raw) => {
                let t = raw.trim();
                if t.is_empty() {
                    None
                } else if t.len() <= 16
                    && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                {
                    Some(t.to_string())
                } else {
                    return None;
                }
            }
        };
        let stream_pcm_rate = match self.stream_pcm_rate {
            None => None,
            Some(rate) if (8_000..=96_000).contains(&rate) => Some(rate),
            Some(_) => return None,
        };
        Some(Self {
            use_gateway_audio: self.use_gateway_audio,
            stt_model,
            tts_model,
            voice,
            language,
            stream_tts: self.stream_tts,
            stream_pcm_rate,
        })
    }

    pub(crate) fn should_derive_gateway_audio(&self) -> bool {
        self.use_gateway_audio
            .unwrap_or(self.stt_model.is_some() || self.tts_model.is_some() || self.voice.is_some())
    }
}

/// Configuration for the native FramelessBidi `/v1/live` realtime engine.
#[derive(Debug, Clone)]
pub struct LiveVoiceConfig {
    /// Upstream OpenAI-compatible `/v1` base URL for the fast voice brain.
    pub llm_base_url: String,
    /// Voice-lane model ID (default: `ALEX_LIVE_LLM_MODEL` or `"alex-voice"`).
    pub llm_model: String,
    /// Optional env var holding API key for `llm_base_url`.
    pub api_key_env: Option<String>,
    /// Allow unauthenticated LLM calls (for loopback mocks/local servers).
    pub allow_unauthenticated: bool,
    /// Drama 3 `/v1/audio/speech` URL (`None` disables audio synthesis while keeping transcripts).
    pub tts_url: Option<String>,
    /// Optional OpenAI-compatible `/v1/audio/transcriptions` URL for live mic STT.
    pub stt_url: Option<String>,
    /// STT model name sent in multipart `model` field (default `"whisper-1"`).
    pub stt_model: String,
    /// Directory containing lossless 44.1 kHz `<voice>.wav` + verbatim `<voice>.txt` pairs.
    pub voice_dir: Option<PathBuf>,
    /// Target mono PCM16 sample rate emitted on `output_audio.delta` (default 24_000 Hz).
    pub output_sample_rate: u32,
    /// Optional Tier 1–3 audio gate profile (when `None`, runs pure-Rust Tier 0 FlatlineGuard + Tier 1 energy VAD).
    pub audio_gate_profile: Option<VoiceGateProfile>,
    /// Model license policy for Tier 1–3 audio gate models (default: permissive-only fail-closed).
    pub audio_gate_policy: ModelLicensePolicy,
    /// Optional Blind A/B swapper JSON config path (`ALEX_LIVE_AB_CONFIG`).
    pub blind_ab_config_path: Option<PathBuf>,
    /// Optional Blind A/B sealed JSONL receipt log path (`ALEX_LIVE_AB_LOG`).
    pub blind_ab_log_path: Option<PathBuf>,
    /// Optional confined organ spoken-persona prompt loaded generically from workspace/alex_dir.
    pub voice_persona_prompt: Option<String>,
    /// Optional confined repo voice profile loaded generically from `.alex/voice.json`.
    pub voice_profile: Option<ConfinedVoiceProfile>,
}

fn env_url_disabled(val: Option<&str>) -> bool {
    val.is_some_and(|v| {
        let t = v.trim();
        t.eq_ignore_ascii_case("off") || t.eq_ignore_ascii_case("none")
    })
}

/// Derive a same-origin audio endpoint (`audio/transcriptions` or `audio/speech`) from an
/// operator-configured HTTP(S) `llm_base_url`. Rejects credentials, query strings, fragments,
/// and non-HTTP(S) schemes.
pub(crate) fn derive_gateway_audio_url(base: &str, suffix: &str) -> Option<String> {
    let mut url = reqwest::Url::parse(base.trim()).ok()?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    let base_path = url.path().trim_end_matches('/');
    let suffix_clean = suffix.trim_start_matches('/');
    let joined = if base_path.is_empty() {
        format!("/{suffix_clean}")
    } else {
        format!("{base_path}/{suffix_clean}")
    };
    url.set_path(&joined);
    Some(url.to_string())
}

impl LiveVoiceConfig {
    pub fn from_env_with_base(
        base_url: &str,
        api_key_env: Option<String>,
        allow_unauthenticated: bool,
    ) -> Self {
        let llm_base_url = env_non_empty("ALEX_LIVE_LLM_URL")
            .unwrap_or_else(|| base_url.trim_end_matches('/').to_string());
        let llm_model =
            env_non_empty("ALEX_LIVE_LLM_MODEL").unwrap_or_else(|| DEFAULT_LIVE_LLM_MODEL.into());
        let tts_url = match std::env::var("ALEX_LIVE_TTS_URL") {
            Ok(v) => {
                let t = v.trim().to_string();
                if t.is_empty() || t.eq_ignore_ascii_case("off") || t.eq_ignore_ascii_case("none") {
                    None
                } else {
                    Some(t)
                }
            }
            Err(_) => None,
        };
        let stt_url = match std::env::var("ALEX_LIVE_STT_URL") {
            Ok(v) => {
                let t = v.trim().to_string();
                if t.is_empty() || t.eq_ignore_ascii_case("off") || t.eq_ignore_ascii_case("none") {
                    None
                } else {
                    Some(t)
                }
            }
            Err(_) => None,
        };
        let stt_model = env_non_empty("ALEX_LIVE_STT_MODEL").unwrap_or_else(|| "whisper-1".into());
        let voice_dir = env_non_empty("ALEX_LIVE_VOICE_DIR")
            .map(PathBuf::from)
            .or_else(discover_default_voice_dir);
        let allow_internal = env_non_empty("ALEX_LIVE_ALLOW_INTERNAL_BENCH_MODELS")
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        let audio_gate_policy = if allow_internal {
            ModelLicensePolicy::internal_bench_opt_in()
        } else {
            ModelLicensePolicy::default()
        };
        let audio_gate_profile = env_non_empty("ALEX_LIVE_GATE_URL").map(|url| {
            let models: Vec<String> = env_non_empty("ALEX_LIVE_GATE_MODELS")
                .map(|s| {
                    s.split(',')
                        .map(|m| m.trim().to_string())
                        .filter(|m| !m.is_empty())
                        .collect()
                })
                .filter(|v: &Vec<String>| !v.is_empty())
                .unwrap_or_else(|| vec!["istupakov/firered-vad-onnx".into()]);
            VoiceGateProfile {
                profile_id: "env-sidecar-gate".into(),
                gate_stack: format!("tier0+{}", models.join("+")),
                model_ids: models,
                sidecar_url: Some(url),
                sidecar_timeout_ms: 250,
                voice: None,
                flatline: Default::default(),
            }
        });
        let blind_ab_config_path = env_non_empty("ALEX_LIVE_AB_CONFIG").map(PathBuf::from);
        let blind_ab_log_path = env_non_empty("ALEX_LIVE_AB_LOG").map(PathBuf::from);

        Self {
            llm_base_url,
            llm_model,
            api_key_env,
            allow_unauthenticated,
            tts_url,
            stt_url,
            stt_model,
            voice_dir,
            output_sample_rate: DEFAULT_LIVE_OUTPUT_SAMPLE_RATE,
            audio_gate_profile,
            audio_gate_policy,
            blind_ab_config_path,
            blind_ab_log_path,
            voice_persona_prompt: None,
            voice_profile: None,
        }
    }

    /// Apply a confined repo voice profile (`ConfinedVoiceProfile`) with strict operator-env
    /// precedence: explicit env vars (including `ALEX_LIVE_{STT,TTS}_URL=off|none`) always win.
    pub fn apply_confined_voice_profile(&mut self, profile: ConfinedVoiceProfile) {
        self.apply_confined_voice_profile_with_env(profile, |name| std::env::var(name).ok());
    }

    pub(crate) fn apply_confined_voice_profile_with_env(
        &mut self,
        profile: ConfinedVoiceProfile,
        read_env: impl Fn(&str) -> Option<String>,
    ) {
        let env_nonempty = |name: &str| {
            read_env(name)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let stt_disabled = env_url_disabled(read_env("ALEX_LIVE_STT_URL").as_deref());
        let tts_disabled = env_url_disabled(read_env("ALEX_LIVE_TTS_URL").as_deref());

        if profile.should_derive_gateway_audio() {
            if self.stt_url.is_none() && !stt_disabled {
                self.stt_url = derive_gateway_audio_url(&self.llm_base_url, "audio/transcriptions");
            }
            if self.tts_url.is_none() && !tts_disabled {
                self.tts_url = derive_gateway_audio_url(&self.llm_base_url, "audio/speech");
            }
        }
        if env_nonempty("ALEX_LIVE_STT_MODEL").is_none()
            && let Some(m) = profile.stt_model.as_deref()
        {
            self.stt_model = m.to_string();
        }
        self.voice_profile = Some(profile);
    }
}

const MAX_VOICE_PERSONA_BYTES: usize = 32 * 1024;
const MAX_VOICE_CONFIG_BYTES: usize = 8 * 1024;

fn resolve_confined_voice_roots(
    workspace_root: &Path,
    alex_dir: Option<&Path>,
) -> (Vec<PathBuf>, Option<PathBuf>) {
    let runtime_canon = alex_dir.and_then(|ad| std::fs::canonicalize(ad.join("runtime")).ok());
    let mut allowed_roots: Vec<PathBuf> = Vec::new();

    if let Ok(ws_canon) = std::fs::canonicalize(workspace_root) {
        let dot_alex = workspace_root.join(".alex");
        if let Ok(lmeta) = std::fs::symlink_metadata(&dot_alex)
            && !lmeta.file_type().is_symlink()
            && lmeta.is_dir()
            && let Ok(c) = std::fs::canonicalize(&dot_alex)
            && c.starts_with(&ws_canon)
            && !runtime_canon.as_ref().is_some_and(|rt| c.starts_with(rt))
        {
            allowed_roots.push(c);
        }
    }
    if let Some(ad) = alex_dir
        && let Ok(ad_canon) = std::fs::canonicalize(ad)
    {
        let repo_dir = ad.join("repo");
        if let Ok(lmeta) = std::fs::symlink_metadata(&repo_dir)
            && !lmeta.file_type().is_symlink()
            && lmeta.is_dir()
            && let Ok(c) = std::fs::canonicalize(&repo_dir)
            && c.starts_with(&ad_canon)
            && !runtime_canon.as_ref().is_some_and(|rt| c.starts_with(rt))
        {
            allowed_roots.push(c);
        }
    }
    (allowed_roots, runtime_canon)
}

/// Generically load an optional confined voice profile JSON (`.alex/voice.json`) strictly
/// confined inside `<workspace_root>/.alex/` or `<alex_dir>/repo/.alex/` (regular file, <= 8 KiB,
/// zero symlinks/TOCTOU). Fails closed (`None`) on malformed JSON or invalid fields.
pub fn load_confined_voice_profile(
    workspace_root: &Path,
    alex_dir: Option<&Path>,
) -> Option<ConfinedVoiceProfile> {
    use std::io::Read;

    let (allowed_roots, runtime_canon) = resolve_confined_voice_roots(workspace_root, alex_dir);
    if allowed_roots.is_empty() {
        return None;
    }
    let mut candidates: Vec<PathBuf> = vec![workspace_root.join(".alex/voice.json")];
    if let Some(ad) = alex_dir {
        candidates.push(ad.join("repo/.alex/voice.json"));
    }

    for cand in candidates {
        let Some(file) = open_confined_persona_file(&cand, &allowed_roots, runtime_canon.as_deref())
        else {
            continue;
        };
        let Ok(meta) = file.metadata() else {
            return None;
        };
        if !meta.is_file() || meta.len() == 0 || meta.len() as usize > MAX_VOICE_CONFIG_BYTES {
            return None;
        }
        let mut buf = String::new();
        if file
            .take((MAX_VOICE_CONFIG_BYTES + 1) as u64)
            .read_to_string(&mut buf)
            .is_err()
            || buf.len() > MAX_VOICE_CONFIG_BYTES
        {
            return None;
        }
        let parsed: ConfinedVoiceProfile = serde_json::from_str(&buf).ok()?;
        return parsed.validated();
    }
    None
}

/// Generically load an optional spoken-persona asset (e.g. `.alex/voice-persona.md`,
/// `.alex/prompts/voice-system.md`, `.alex/prompts/voice-system-sip.md`, or `ALEX_VOICE_PROMPT_PATH`)
/// strictly confined inside `<workspace_root>/.alex/` or `<alex_dir>/repo/` (regular file, <= 32 KiB).
/// Validates BOTH roots against their intended parents (rejecting symlinked `.alex` / `repo` roots
/// or aliases resolving into `<alex_dir>/runtime/`), and checks/reads through a single bounded handle.
pub fn load_confined_voice_persona_prompt(
    workspace_root: &Path,
    alex_dir: Option<&Path>,
) -> Option<String> {
    use std::io::Read;

    let (allowed_roots, runtime_canon) = resolve_confined_voice_roots(workspace_root, alex_dir);
    if allowed_roots.is_empty() {
        return None;
    }

    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(custom) = env_non_empty("ALEX_VOICE_PROMPT_PATH") {
        let p = PathBuf::from(&custom);
        if p.is_absolute() {
            candidates.push(p);
        } else {
            candidates.push(workspace_root.join(&p));
            if let Some(ad) = alex_dir {
                candidates.push(ad.join("repo").join(&p));
            }
        }
    }
    for rel in [
        ".alex/voice-persona.md",
        ".alex/prompts/voice-system.md",
        ".alex/prompts/voice-system-sip.md",
    ] {
        candidates.push(workspace_root.join(rel));
        if let Some(ad) = alex_dir {
            candidates.push(ad.join("repo").join(rel));
        }
    }

    for cand in candidates {
        // Bind confinement strictly to the opened file descriptor (zero pathname TOCTOU):
        // resolve which allowed root owns `cand` and walk every relative component from an
        // `O_DIRECTORY | O_NOFOLLOW` root fd using `openat(..., O_NOFOLLOW | O_CLOEXEC)`.
        let Some(file) = open_confined_persona_file(&cand, &allowed_roots, runtime_canon.as_deref())
        else {
            continue;
        };
        let Ok(meta) = file.metadata() else {
            continue;
        };
        if !meta.is_file() || meta.len() == 0 || meta.len() as usize > MAX_VOICE_PERSONA_BYTES {
            continue;
        }
        let mut buf = String::new();
        if file
            .take((MAX_VOICE_PERSONA_BYTES + 1) as u64)
            .read_to_string(&mut buf)
            .is_ok()
            && buf.len() <= MAX_VOICE_PERSONA_BYTES
        {
            let trimmed = buf.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Open a persona prompt file strictly confined to one of `allowed_roots` by walking every
/// relative path component from an `O_DIRECTORY | O_NOFOLLOW` root descriptor via `openat`
/// (binding confinement directly to the opened file descriptor with zero symlink/TOCTOU gap).
fn open_confined_persona_file(
    cand: &Path,
    allowed_roots: &[PathBuf],
    runtime_canon: Option<&Path>,
) -> Option<std::fs::File> {
    use std::path::Component;

    // Match `cand` cleanly against an allowed root without following symlinks in the leaf or
    // intermediate components. If `cand` itself is already rooted under a canonical root (or
    // shares a canonical parent root), extract the relative components strictly under `root`.
    let matched: Option<(&PathBuf, PathBuf)> = allowed_roots.iter().find_map(|root| {
        if let Ok(rel) = cand.strip_prefix(root) {
            return Some((root, rel.to_path_buf()));
        }
        // Handle non-canonicalized prefix (e.g. `/var` -> `/private/var` on macOS) strictly for
        // the workspace/repo root prefix, NOT the relative suffix under `.alex/` or `repo/`.
        let comps: Vec<Component<'_>> = cand.components().collect();
        for split in 1..comps.len() {
            let prefix: PathBuf = comps[..split].iter().collect();
            if let Ok(p_canon) = std::fs::canonicalize(&prefix)
                && &p_canon == root
            {
                let rel: PathBuf = comps[split..].iter().collect();
                return Some((root, rel));
            }
        }
        None
    });
    let (root, rel) = matched?;
    if runtime_canon.is_some_and(|rt| root.starts_with(rt)) {
        return None;
    }

    let mut normal_parts: Vec<&std::ffi::OsStr> = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(s) => normal_parts.push(s),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if normal_parts.is_empty() {
        return None;
    }

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

        let root_c = CString::new(root.as_os_str().as_bytes()).ok()?;
        let root_raw = unsafe {
            libc::open(
                root_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if root_raw < 0 {
            return None;
        }
        let mut dir_fd = unsafe { OwnedFd::from_raw_fd(root_raw) };

        let (dirs, leaf) = normal_parts.split_at(normal_parts.len() - 1);
        for dir_part in dirs {
            let part_c = CString::new(dir_part.as_bytes()).ok()?;
            let next_raw = unsafe {
                libc::openat(
                    dir_fd.as_raw_fd(),
                    part_c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if next_raw < 0 {
                return None;
            }
            dir_fd = unsafe { OwnedFd::from_raw_fd(next_raw) };
        }

        let leaf_c = CString::new(leaf[0].as_bytes()).ok()?;
        let file_raw = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                leaf_c.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if file_raw < 0 {
            return None;
        }
        Some(unsafe { std::fs::File::from_raw_fd(file_raw) })
    }
    #[cfg(not(unix))]
    {
        let joined = root.join(&rel);
        let meta = std::fs::symlink_metadata(&joined).ok()?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return None;
        }
        std::fs::File::open(&joined).ok()
    }
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn discover_default_voice_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let candidates = [
        home.join(".automagik/alex-bench-preview/voices"),
        home.join(".alex/voices"),
    ];
    candidates.into_iter().find(|p| p.is_dir())
}

/// Sanitize a voice ID slug (`alex-en`, `alex-ptbr`, `alex-es`, `alex-en-deep`, `alex-en-bright`)
/// to prevent path traversal when resolving `<voice>.{wav,txt}`.
pub fn is_safe_voice_id(voice: &str) -> bool {
    !voice.is_empty()
        && voice.len() <= 32
        && voice
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
}

#[derive(Debug, Clone)]
pub struct LoadedVoiceRef {
    pub wav_b64: String,
    pub transcript: String,
}

fn load_inline_voice_reference(voice_dir: Option<&Path>, voice_id: &str) -> Option<LoadedVoiceRef> {
    let dir = voice_dir?;
    if !is_safe_voice_id(voice_id) {
        return None;
    }
    let wav_path = dir.join(format!("{voice_id}.wav"));
    let txt_path = dir.join(format!("{voice_id}.txt"));
    let wav_bytes = std::fs::read(&wav_path).ok()?;
    let transcript = std::fs::read_to_string(&txt_path).ok()?.trim().to_string();
    if wav_bytes.is_empty() || transcript.is_empty() {
        return None;
    }
    // Lab Job 56 invariant: raw base64 with NO `data:` prefix!
    Some(LoadedVoiceRef {
        wav_b64: B64.encode(&wav_bytes),
        transcript,
    })
}

/// Build the exact Lab Job 56 Drama 3 JSON request body (`reference_sampling=true` golden contract).
pub fn build_drama3_payload(
    text: &str,
    voice_ref: Option<&LoadedVoiceRef>,
) -> Value {
    let mut body = json!({
        "input": text,
        "temperature": 1.0,
        "top_p": 0.9,
        "top_k": 30,
        "stream": false,
        "response_format": "wav",
    });
    if let Some(vref) = voice_ref {
        body["references"] = json!([{
            "data": vref.wav_b64,
            "media_type": "audio/wav",
            "text": vref.transcript,
        }]);
    }
    body
}

/// Produce a sanitized, user-safe transport error summary that never echoes internal
/// URLs, Tailscale IPs, or hostnames into WebSocket/UI error events.
fn describe_transport_error(err: &reqwest::Error) -> &'static str {
    if err.is_timeout() {
        "upstream timed out"
    } else if err.is_connect() {
        "could not connect to upstream"
    } else if err.is_body() || err.is_decode() {
        "failed reading upstream response"
    } else {
        "upstream connection closed or reset"
    }
}

#[derive(Debug, Default)]
struct TtsCallMetrics {
    http_status: Option<u16>,
    retries: u32,
    ttfb_ms: Option<u64>,
    total_ms: Option<u64>,
    audio_duration_ms: Option<u64>,
    sample_rate_hz: Option<u32>,
}

/// Synthesize a single spoken utterance via Drama 3 and resample lossless 44.1 kHz WAV -> target
/// mono PCM16 (`output_sample_rate`). Retries once on a transport/send error so stale keep-alive
/// sockets (e.g. uvicorn's 5s idle close) recover transparently.
async fn synthesize_drama3_pcm_detailed(
    http: &reqwest::Client,
    tts_url: &str,
    text: &str,
    voice_ref: Option<&LoadedVoiceRef>,
    output_sample_rate: u32,
) -> (Result<(Vec<u8>, u32), String>, TtsCallMetrics) {
    let payload = build_drama3_payload(text, voice_ref);
    let started = Instant::now();
    let mut metrics = TtsCallMetrics::default();
    let mut last_err = None;
    let mut resp_opt = None;
    for attempt in 0..2 {
        if attempt > 0 {
            metrics.retries = attempt;
        }
        let mut req = http
            .post(tts_url)
            .json(&payload)
            .timeout(Duration::from_secs(30));
        if attempt > 0 {
            req = req.header(reqwest::header::CONNECTION, "close");
        }
        match req.send().await {
            Ok(resp) => {
                metrics.ttfb_ms = Some(started.elapsed().as_millis() as u64);
                resp_opt = Some(resp);
                break;
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
    }
    let resp = match resp_opt {
        Some(r) => r,
        None => {
            metrics.total_ms = Some(started.elapsed().as_millis() as u64);
            let reason = last_err
                .as_ref()
                .map(describe_transport_error)
                .unwrap_or("upstream connection closed or reset");
            return (Err(format!("Drama 3 TTS request failed: {reason}")), metrics);
        }
    };
    metrics.http_status = Some(resp.status().as_u16());
    if !resp.status().is_success() {
        let code = resp.status();
        let err_txt = resp.text().await.unwrap_or_default();
        metrics.total_ms = Some(started.elapsed().as_millis() as u64);
        return (
            Err(format!("Drama 3 TTS HTTP {code}: {}", truncate_utf8(&err_txt, 200))),
            metrics,
        );
    }
    let wav_bytes = match resp.bytes().await {
        Ok(b) => b,
        Err(e) => {
            metrics.total_ms = Some(started.elapsed().as_millis() as u64);
            return (
                Err(format!("Drama 3 TTS body read failed: {}", describe_transport_error(&e))),
                metrics,
            );
        }
    };
    let decoded = match wav::parse(&wav_bytes) {
        Ok(d) => d,
        Err(e) => {
            metrics.total_ms = Some(started.elapsed().as_millis() as u64);
            return (Err(format!("Drama 3 WAV decode failed: {e}")), metrics);
        }
    };
    let target_rate = output_sample_rate.max(8_000);
    let pcm_i16 = decoded.to_i16_at(target_rate);
    metrics.total_ms = Some(started.elapsed().as_millis() as u64);
    metrics.sample_rate_hz = Some(target_rate);
    metrics.audio_duration_ms = Some(((pcm_i16.len() as u64) * 1000) / (target_rate as u64).max(1));
    (Ok((le_from_samples(&pcm_i16), target_rate)), metrics)
}

#[cfg(test)]
async fn synthesize_drama3_pcm(
    http: &reqwest::Client,
    tts_url: &str,
    text: &str,
    voice_ref: Option<&LoadedVoiceRef>,
    output_sample_rate: u32,
) -> Result<(Vec<u8>, u32), String> {
    synthesize_drama3_pcm_detailed(http, tts_url, text, voice_ref, output_sample_rate)
        .await
        .0
}

/// Encode mono PCM16 samples into a standard 44-byte RIFF/WAV buffer for OpenAI `/v1/audio/transcriptions`.
pub fn encode_mono_wav_16bit(samples: &[i16], sample_rate: u32) -> Vec<u8> {
    let data = le_from_samples(samples);
    let data_len = data.len() as u32;
    let mut buf = Vec::with_capacity(44 + data.len());
    buf.extend_from_slice(b"RIFF");
    buf.extend_from_slice(&(36u32.saturating_add(data_len)).to_le_bytes());
    buf.extend_from_slice(b"WAVEfmt ");
    buf.extend_from_slice(&16u32.to_le_bytes()); // PCM chunk size
    buf.extend_from_slice(&1u16.to_le_bytes()); // PCM format tag
    buf.extend_from_slice(&1u16.to_le_bytes()); // mono
    buf.extend_from_slice(&sample_rate.to_le_bytes());
    buf.extend_from_slice(&(sample_rate.saturating_mul(2)).to_le_bytes()); // byte rate
    buf.extend_from_slice(&2u16.to_le_bytes()); // block align
    buf.extend_from_slice(&16u16.to_le_bytes()); // bits per sample
    buf.extend_from_slice(b"data");
    buf.extend_from_slice(&data_len.to_le_bytes());
    buf.extend_from_slice(&data);
    buf
}

/// Build an RFC 7578 `multipart/form-data` body for OpenAI-compatible `POST /v1/audio/transcriptions`
/// without pulling any extra crate dependencies.
fn build_stt_multipart(wav_bytes: &[u8], model: &str, language: Option<&str>) -> (String, Vec<u8>) {
    let boundary = format!("----AlexLiveStt{}", uuid::Uuid::new_v4().simple());
    let mut body = Vec::with_capacity(wav_bytes.len() + 512);
    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    body.extend_from_slice(
        b"Content-Disposition: form-data; name=\"file\"; filename=\"utterance.wav\"\r\n",
    );
    body.extend_from_slice(b"Content-Type: audio/wav\r\n\r\n");
    body.extend_from_slice(wav_bytes);
    body.extend_from_slice(format!("\r\n--{boundary}\r\n").as_bytes());
    body.extend_from_slice(b"Content-Disposition: form-data; name=\"model\"\r\n\r\n");
    body.extend_from_slice(model.as_bytes());
    if let Some(lang) = language {
        body.extend_from_slice(format!("\r\n--{boundary}\r\n").as_bytes());
        body.extend_from_slice(b"Content-Disposition: form-data; name=\"language\"\r\n\r\n");
        body.extend_from_slice(lang.as_bytes());
    }
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

fn live_http_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .user_agent("alex-live-voice/0.5")
        .redirect(reqwest::redirect::Policy::none())
}

/// Normalize an operator/profile language tag (e.g. `"pt"`, `"pt-BR"`, `"en-US"`, `"es-419"`,
/// `"zh-Hans-CN"`, `"zh-yue-HK"`) into the lowercase ISO-639 primary subtag expected by
/// OpenAI-compatible `/v1/audio/transcriptions` (`"pt"`, `"en"`, `"es"`, `"zh"`).
/// Enforces canonical BCP-47 (RFC 5646) subtag ordering & variant uniqueness:
/// `lang [extlang{0,3}] [script] [region] [variant*]`.
/// Returns `None` for empty, opt-out (`"auto"`, `"off"`, `"none"`), or structurally invalid tags.
pub(crate) fn normalize_stt_language(raw: &str) -> Option<String> {
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum Stage {
        Extlang,
        Script,
        Region,
        Variant,
    }

    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 16
        || trimmed.starts_with('-')
        || trimmed.ends_with('-')
        || trimmed.contains("--")
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return None;
    }
    let mut subtags = trimmed.split('-');
    let primary = subtags.next()?;
    if !(2..=3).contains(&primary.len())
        || !primary.bytes().all(|b| b.is_ascii_alphabetic())
        || primary.eq_ignore_ascii_case("auto")
        || primary.eq_ignore_ascii_case("off")
        || primary.eq_ignore_ascii_case("none")
    {
        return None;
    }

    let mut stage = Stage::Extlang;
    let mut extlang_count = 0usize;
    let mut seen_variants: Vec<String> = Vec::new();
    for sub in subtags {
        let len = sub.len();
        let all_alpha = sub.bytes().all(|b| b.is_ascii_alphabetic());
        let all_digit = sub.bytes().all(|b| b.is_ascii_digit());
        if stage == Stage::Extlang && extlang_count < 3 && len == 3 && all_alpha {
            extlang_count += 1;
        } else if stage <= Stage::Script && len == 4 && all_alpha {
            stage = Stage::Region;
        } else if stage <= Stage::Region
            && ((len == 2 && all_alpha) || (len == 3 && all_digit))
        {
            stage = Stage::Variant;
        } else if (len == 4 && sub.as_bytes()[0].is_ascii_digit()) || (5..=8).contains(&len) {
            let lower = sub.to_ascii_lowercase();
            if seen_variants.contains(&lower) {
                return None;
            }
            seen_variants.push(lower);
            stage = Stage::Variant;
        } else {
            return None;
        }
    }
    Some(primary.to_ascii_lowercase())
}

/// Resolve the effective `/v1/audio/transcriptions` language with strict operator-env precedence:
/// nonempty `ALEX_LIVE_LANGUAGE` always wins (including `"auto"` or invalid values safely yielding
/// `None` without falling back to repo config), otherwise falls back to `.alex/voice.json` `language`.
pub(crate) fn resolve_stt_language(
    cfg: &LiveVoiceConfig,
    read_env: impl Fn(&str) -> Option<String>,
) -> Option<String> {
    if let Some(raw) = read_env("ALEX_LIVE_LANGUAGE") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return normalize_stt_language(trimmed);
        }
    }
    cfg.voice_profile
        .as_ref()
        .and_then(|p| p.language.as_deref())
        .and_then(normalize_stt_language)
}

async fn transcribe_utterance_stt_detailed(
    http: &reqwest::Client,
    stt_url: &str,
    cfg: &LiveVoiceConfig,
    samples_16k: &[i16],
    api_key: Option<&str>,
) -> (Result<String, String>, Option<u16>, u64) {
    transcribe_utterance_stt_detailed_with_env(
        http,
        stt_url,
        cfg,
        samples_16k,
        api_key,
        |k| std::env::var(k).ok(),
    )
    .await
}

async fn transcribe_utterance_stt_detailed_with_env(
    http: &reqwest::Client,
    stt_url: &str,
    cfg: &LiveVoiceConfig,
    samples_16k: &[i16],
    api_key: Option<&str>,
    read_env: impl Fn(&str) -> Option<String>,
) -> (Result<String, String>, Option<u16>, u64) {
    let started = Instant::now();
    let wav_bytes = encode_mono_wav_16bit(samples_16k, VAD_SAMPLE_RATE);
    let stt_lang = resolve_stt_language(cfg, read_env);
    let (content_type, body) = build_stt_multipart(&wav_bytes, &cfg.stt_model, stt_lang.as_deref());
    let Some(endpoint) = studio::Endpoint::new(
        stt_url,
        &cfg.llm_base_url,
        api_key,
        "ALEX_LIVE_STT_API_KEY_ENV",
        &studio::setting,
    ) else {
        return (
            Err("Invalid STT endpoint configuration".to_string()),
            None,
            started.elapsed().as_millis() as u64,
        );
    };
    let resp = match endpoint
        .post(http)
        .header("content-type", content_type)
        .body(body)
        .timeout(Duration::from_secs(20))
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return (
                Err(format!("STT request failed: {}", describe_transport_error(&e))),
                None,
                started.elapsed().as_millis() as u64,
            );
        }
    };
    let status = resp.status().as_u16();
    if !resp.status().is_success() {
        return (
            Err(format!("STT HTTP {status}")),
            Some(status),
            started.elapsed().as_millis() as u64,
        );
    }
    match resp.json::<Value>().await {
        Ok(parsed) => (
            Ok(parsed
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string()),
            Some(status),
            started.elapsed().as_millis() as u64,
        ),
        Err(e) => (
            Err(format!("STT JSON decode failed: {}", describe_transport_error(&e))),
            Some(status),
            started.elapsed().as_millis() as u64,
        ),
    }
}

/// Split spoken text cleanly into short sentences so the first sentence starts playing
/// quickly while preserving Drama 3 `stream: false` single-utterance quality.
pub fn split_spoken_sentences(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        cur.push(c);
        let is_end = matches!(c, '.' | '!' | '?' | '\n');
        let next_ws_or_eof = chars.peek().is_none_or(|n| n.is_whitespace());
        if is_end && next_ws_or_eof && cur.trim().chars().count() >= 12 {
            let trimmed = cur.trim().to_string();
            if !trimmed.is_empty() {
                out.push(trimmed);
            }
            cur.clear();
        }
    }
    let tail = cur.trim();
    if !tail.is_empty() {
        out.push(tail.to_string());
    }
    out
}

/// Deterministic guard preventing raw code blocks, JSON objects, or long markdown tables from
/// ever being screen-read aloud if a model answers in plain text without calling `speak`.
pub fn looks_unspeakable_raw_output(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.contains("```") {
        return true;
    }
    if (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
    {
        return true;
    }
    // Markdown tables or multi-line structured dumps should stay on screen, never read aloud.
    let pipe_lines = trimmed.lines().filter(|l| l.contains(" | ")).count();
    if pipe_lines >= 2 {
        return true;
    }
    false
}

/// Strips residual inline HTML/XML tags (`<div>`, `</p>`, `<br/>`, `<tool_call>`) while
/// preserving math comparisons (`x < 5`, `a < b > c`) so raw markup never reaches TTS.
fn strip_inline_html_xml_tags(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let mut j = i + 1;
            if j < bytes.len() && bytes[j] == b'/' {
                j += 1;
            }
            if j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                while j < bytes.len()
                    && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'_' | b'-' | b':'))
                {
                    j += 1;
                }
                if j < bytes.len()
                    && (bytes[j] == b'>'
                        || bytes[j] == b'/'
                        || bytes[j].is_ascii_whitespace())
                {
                    let mut close = j;
                    let limit = (i + 220).min(bytes.len());
                    let mut found = None;
                    while close < limit {
                        if bytes[close] == b'<' {
                            break;
                        }
                        if bytes[close] == b'>' {
                            found = Some(close);
                            break;
                        }
                        close += 1;
                    }
                    if let Some(end_idx) = found {
                        if !out.ends_with(char::is_whitespace) && !out.is_empty() {
                            out.push(' ');
                        }
                        i = end_idx + 1;
                        continue;
                    }
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Deterministic `SpokenText` normalizer applied strictly BEFORE every TTS synthesis call:
/// - Strips fenced/inline code, bare URLs, Markdown links (`[label](url)` -> `label`),
///   contextual list/heading markers, emphasis delimiters, emojis, and keycap selectors.
/// - Expands common PT-BR and EN text-chat shorthand (`vc`, `tb`, `pq`, `blz`, `pls`, `thx`, ...)
///   at strict word boundaries while preserving capitalization, signed numbers (`-3,5 °C`),
///   and natural spoken prose.
pub fn normalize_spoken_text_for_tts(text: &str) -> String {
    // 1. Strip line-start/container-prefixed fenced code blocks (CommonMark ``` / ~~~) FIRST,
    //    then strip XML/tool-call wrappers (`<function_call>...</function_call>`, `function_call(...)`)
    //    and CommonMark N-backtick inline code spans (with exact escaped-backslash parity `\\`!).
    let without_fences = strip_fenced_code_blocks(text);
    let without_tool_markup = strip_tool_call_markup(&without_fences);
    let without_tags = strip_inline_html_xml_tags(&without_tool_markup);
    let without_code = strip_inline_code_spans(&without_tags);

    // 2. Replace Markdown links `[label](url)` with just `label`.
    let without_md_links = strip_markdown_links(&without_code);

    // 3. Process line-by-line: strip contextual list/heading markers, bare URLs, inline markdown & emojis.
    let mut cleaned = String::with_capacity(without_md_links.len());
    for raw_line in without_md_links.lines() {
        let mut s = raw_line.trim();
        loop {
            let next = if let Some(rest) = s.strip_prefix('#') {
                let after_hashes = rest.trim_start_matches('#');
                if after_hashes.starts_with(char::is_whitespace) || after_hashes.is_empty() {
                    after_hashes.trim_start()
                } else {
                    break;
                }
            } else if let Some(rest) = s.strip_prefix('>') {
                if rest.starts_with(char::is_whitespace) || rest.is_empty() {
                    rest.trim_start()
                } else {
                    break;
                }
            } else if let Some(rest) = s
                .strip_prefix("- ")
                .or_else(|| s.strip_prefix("* "))
                .or_else(|| s.strip_prefix("+ "))
                .or_else(|| s.strip_prefix("• "))
            {
                rest.trim_start()
            } else if matches!(s, "-" | "*" | "+" | "•") {
                ""
            } else {
                break;
            };
            s = next;
        }
        if s.is_empty() {
            continue;
        }

        // Remove bare URLs token-by-token while keeping surrounding prose.
        let line_no_urls = strip_bare_urls(s);
        let mut line_out = String::with_capacity(line_no_urls.len());
        let chars: Vec<char> = line_no_urls.chars().collect();
        let mut last_space = false;
        for (idx, &ch) in chars.iter().enumerate() {
            if matches!(
                ch,
                '*' | '_' | '`' | '~' | '\u{FE0E}' | '\u{FE0F}' | '\u{200D}' | '\u{20E3}'
            ) {
                continue;
            }
            let is_emoji = ('\u{1F000}'..='\u{1FAFF}').contains(&ch)
                || ('\u{2600}'..='\u{27BF}').contains(&ch);
            if is_emoji {
                let next_is_word = chars[idx + 1..]
                    .iter()
                    .copied()
                    .find(|c| {
                        !matches!(
                            c,
                            '\u{FE0E}' | '\u{FE0F}' | '\u{200D}' | '\u{20E3}' | '*' | '_' | '`' | '~'
                        ) && !('\u{1F000}'..='\u{1FAFF}').contains(c)
                            && !('\u{2600}'..='\u{27BF}').contains(c)
                    })
                    .is_some_and(char::is_alphanumeric);
                if next_is_word && !last_space && !line_out.is_empty() {
                    line_out.push(' ');
                    last_space = true;
                }
                continue;
            }
            if ch.is_whitespace() {
                if !last_space && !line_out.is_empty() {
                    line_out.push(' ');
                    last_space = true;
                }
            } else {
                line_out.push(ch);
                last_space = false;
            }
        }
        let expanded = expand_chat_shorthand_for_speech(line_out.trim());
        let trimmed_out = expanded.trim();
        if !trimmed_out.is_empty() {
            if !cleaned.is_empty() {
                cleaned.push('\n');
            }
            cleaned.push_str(trimmed_out);
        }
    }
    cleaned
}

/// Strip leading CommonMark container prefixes (`> `, `- `, `* `, `+ `, `1. `) from a line
/// before checking for fenced code block delimiters (` ``` ` / `~~~`).
fn strip_container_prefix(line: &str) -> &str {
    let mut s = line.trim_start();
    loop {
        if let Some(rest) = s.strip_prefix('>') {
            s = rest.trim_start();
        } else if let Some(rest) = s.strip_prefix("- ").or_else(|| s.strip_prefix("* ")).or_else(|| s.strip_prefix("+ ")) {
            s = rest.trim_start();
        } else {
            let digits = s.bytes().take_while(u8::is_ascii_digit).count();
            if digits > 0
                && digits <= 4
                && let Some(after) = s[digits..].strip_prefix(". ").or_else(|| s[digits..].strip_prefix(") "))
            {
                s = after.trim_start();
                continue;
            }
            break;
        }
    }
    s
}

fn strip_tool_call_markup(input: &str) -> String {
    let mut s = input.to_string();
    for tag in ["function_call", "tool_call", "tool_response", "think"] {
        let open_pat = format!("<{tag}");
        let close_pat = format!("</{tag}>");
        while let Some(start) = s.to_ascii_lowercase().find(&open_pat) {
            let lower = s.to_ascii_lowercase();
            if let Some(rel_end) = lower[start..].find(&close_pat) {
                let end = start + rel_end + close_pat.len();
                s.replace_range(start..end, " ");
            } else if let Some(rel_gt) = lower[start..].find('>') {
                s.replace_range(start..(start + rel_gt + 1), " ");
            } else {
                break;
            }
        }
    }
    // Strip raw inline `function_call(...)` or `call:name(...)` leaks if a model slips one into prose.
    let mut out = String::with_capacity(s.len());
    let mut rest = s.as_str();
    while !rest.is_empty() {
        let lower = rest.to_ascii_lowercase();
        let next_pos = lower
            .find("function_call(")
            .into_iter()
            .chain(lower.find("tool_call("))
            .min();
        let Some(pos) = next_pos else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..pos]);
        let after = &rest[pos..];
        if let Some(open_p) = after.find('(') {
            let mut depth = 0i32;
            let mut end_idx = after.len();
            for (i, ch) in after[open_p..].char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            end_idx = open_p + i + 1;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if !out.ends_with(char::is_whitespace) && !out.is_empty() {
                out.push(' ');
            }
            rest = &after[end_idx..];
        } else {
            out.push_str(after);
            break;
        }
    }
    out
}

fn strip_fenced_code_blocks(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut active_fence: Option<(char, usize)> = None;
    for line in input.lines() {
        let stripped = strip_container_prefix(line);
        if let Some((fence_ch, fence_len)) = active_fence {
            let run = stripped.chars().take_while(|&c| c == fence_ch).count();
            if run >= fence_len && stripped[run..].trim().is_empty() {
                active_fence = None;
            }
            continue;
        }
        let first = stripped.chars().next();
        if let Some(ch @ ('`' | '~')) = first {
            let run = stripped.chars().take_while(|&c| c == ch).count();
            let rest = &stripped[run..];
            // Only open a line-start/container-prefixed fenced block if backtick info string
            // contains NO backticks (per CommonMark, ```` ``````cmd`````` ```` on one line is
            // an inline code span, not a fence!).
            if run >= 3 && (ch == '~' || !rest.contains('`')) {
                active_fence = Some((ch, run));
                continue;
            }
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(line);
    }
    out
}

fn strip_inline_code_spans(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        // CommonMark backslash-escape parity: count consecutive backslashes before a backtick.
        // Odd count (`\``, `\\\``) escapes the backtick (does NOT open a code span);
        // even count (`\\`code``) emits literal backslashes and lets the backtick open a span!
        if chars[i] == '\\' {
            let mut bs = 0usize;
            while i + bs < chars.len() && chars[i + bs] == '\\' {
                bs += 1;
            }
            if i + bs < chars.len() && chars[i + bs] == '`' {
                for _ in 0..(bs / 2) {
                    out.push('\\');
                }
                if bs % 2 == 1 {
                    // Odd backslash count: backtick is escaped -> drop escape+backtick without opening span.
                    i += bs + 1;
                    continue;
                }
                // Even backslash count: advance to the unescaped opening backtick!
                i += bs;
            } else {
                for _ in 0..bs {
                    out.push('\\');
                }
                i += bs;
                continue;
            }
        }
        if chars[i] == '`' {
            // CommonMark inline code spans: count opening backtick run length `run_len`
            // and drop up to the matching closing run of EXACT length `run_len`
            // (handles single `` `x` ``, double `` ``npm test`` ``, 6-backtick runs, etc.).
            let mut run_len = 1usize;
            while i + run_len < chars.len() && chars[i + run_len] == '`' {
                run_len += 1;
            }
            let mut j = i + run_len;
            let mut matched_end: Option<usize> = None;
            while j < chars.len() {
                if chars[j] == '`' {
                    let mut close_len = 1usize;
                    while j + close_len < chars.len() && chars[j + close_len] == '`' {
                        close_len += 1;
                    }
                    if close_len == run_len {
                        matched_end = Some(j + close_len);
                        break;
                    }
                    j += close_len;
                    continue;
                }
                j += 1;
            }
            if let Some(end) = matched_end {
                if !out.ends_with(char::is_whitespace) && !out.is_empty() {
                    out.push(' ');
                }
                i = end;
                continue;
            }
            // Unmatched backtick run: drop delimiters only.
            i += run_len;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn strip_markdown_links(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '[' {
            let mut j = i + 1;
            while j < chars.len() && chars[j] != ']' && chars[j] != '\n' {
                j += 1;
            }
            if j + 1 < chars.len() && chars[j] == ']' && chars[j + 1] == '(' {
                let mut k = j + 2;
                while k < chars.len() && chars[k] != ')' && chars[k] != '\n' {
                    k += 1;
                }
                if k < chars.len() && chars[k] == ')' {
                    let label: String = chars[i + 1..j].iter().collect();
                    out.push_str(&label);
                    i = k + 1;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn is_bare_domain_candidate(cand: &str) -> bool {
    if cand.is_empty() {
        return false;
    }
    let (authority, suffix) = match cand.find(['/', '?', '#']) {
        Some(idx) => (&cand[..idx], &cand[idx..]),
        None => (cand, ""),
    };
    // Guard `@` strictly on `authority` (never on path/query suffix!) so emails like
    // `suporte@example.com` stay intact while `example.com/@user` and
    // `example.com/search?q=user@example.org` are still stripped cleanly.
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let has_path_or_query = !suffix.is_empty();
    let (host, has_port) = match authority.split_once(':') {
        Some((h, port_str)) => {
            if port_str.is_empty()
                || port_str.len() > 5
                || !port_str.bytes().all(|b| b.is_ascii_digit())
                || port_str.parse::<u16>().ok().is_none_or(|p| p == 0)
            {
                return false;
            }
            (h, true)
        }
        None => (authority, false),
    };
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || !label.as_bytes()[0].is_ascii_alphanumeric()
            || !label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
        {
            return false;
        }
    }
    let raw_tld = labels[labels.len() - 1];
    let host_has_alpha = host.bytes().any(|b| b.is_ascii_alphabetic());
    let host_all_upper = host_has_alpha
        && host
            .bytes()
            .filter(u8::is_ascii_alphabetic)
            .all(|b| b.is_ascii_uppercase());
    let tld_all_lower = raw_tld.bytes().all(|b| b.is_ascii_lowercase());
    // Reject TitleCase missing-space sentence typos like `Sim.Com`, `Yes.It`, `Ok.Me`.
    if !tld_all_lower && !host_all_upper {
        return false;
    }
    let tld = raw_tld.to_ascii_lowercase();
    let prev_raw = labels[labels.len() - 2];
    let prev = prev_raw.to_ascii_lowercase();

    const COMPOUND_SLDS: &[&str] = &[
        "com", "org", "net", "gov", "edu", "co", "ac", "mil", "med", "adv", "eng", "jus", "leg",
        "tur",
    ];
    const CCTLDS: &[&str] = &[
        "ar", "au", "be", "br", "ca", "ch", "cl", "co", "de", "es", "eu", "fi", "fr", "il", "in",
        "it", "jp", "kr", "mx", "nl", "no", "nz", "pe", "pt", "py", "se", "sg", "si", "uk", "us",
        "uy", "za",
    ];
    if labels.len() >= 3
        && COMPOUND_SLDS.contains(&prev.as_str())
        && CCTLDS.contains(&tld.as_str())
        && (prev_raw.bytes().all(|b| b.is_ascii_lowercase()) || host_all_upper)
    {
        return true;
    }

    const STANDALONE_TLDS: &[&str] = &[
        "com", "org", "net", "gov", "edu", "io", "dev", "app", "ai", "xyz", "info", "biz", "site",
        "online", "store", "cloud", "tech", "gg", "tv", "fm", "ly", "co", "br", "si", "uk", "au",
        "ca", "jp", "nl", "ch", "fi", "nz", "sg", "kr", "za", "mx", "cl", "uy", "health", "care",
        "clinic", "digital", "services", "solutions", "systems", "network", "agency", "studio",
        "support", "docs", "live", "page", "link",
    ];
    if STANDALONE_TLDS.contains(&tld.as_str()) {
        return true;
    }

    const CONTEXT_TLDS: &[&str] = &[
        "ar", "be", "de", "es", "eu", "fr", "il", "in", "it", "me", "no", "pe", "pt", "se", "to",
        "us",
    ];
    CONTEXT_TLDS.contains(&tld.as_str()) && (labels.len() >= 3 || has_path_or_query || has_port)
}

/// Strictly O(|seg|) bare-domain locator (zero recursion, at most 2 candidate checks per segment):
/// 1. Full segment after leading wrapper chars (`start0`).
/// 2. Bounded single prefix-delimiter split (last non-port `:` or `=`/`(`/`[`/`{`/`<`/`"`/`'`
///    before any `/`/`?`/`#`).
fn find_bare_domain_in_segment(seg: &str) -> Option<usize> {
    if !seg.contains('.') {
        return None;
    }
    let is_lead = |c: char| {
        matches!(
            c,
            '(' | '[' | '{' | '<' | '"' | '\'' | '*' | '`' | '~' | '_'
        )
    };
    let is_trail = |c: char| {
        matches!(
            c,
            ')' | ']'
                | '}'
                | '>'
                | '"'
                | '\''
                | '*'
                | '`'
                | '~'
                | '_'
                | '.'
                | ','
                | ';'
                | ':'
                | '!'
                | '?'
        )
    };
    let start0 = seg
        .char_indices()
        .find(|&(_, c)| !is_lead(c))
        .map(|(idx, _)| idx)?;
    let cand0 = seg[start0..].trim_end_matches(is_trail);
    if is_bare_domain_candidate(cand0) {
        return Some(start0);
    }

    let authority_end = seg[start0..]
        .find(['/', '?', '#'])
        .map(|off| start0 + off)
        .unwrap_or(seg.len());
    let prefix_region = &seg[start0..authority_end];
    let mut delim_next: Option<usize> = None;
    for (rel_idx, ch) in prefix_region.char_indices().rev() {
        if matches!(ch, '=' | '(' | '[' | '{' | '<' | '"' | '\'') {
            delim_next = Some(start0 + rel_idx + ch.len_utf8());
            break;
        }
        if ch == ':' {
            let after_colon = prefix_region[rel_idx + 1..].trim_end_matches(is_trail);
            let is_port_sep = !after_colon.is_empty()
                && after_colon.len() <= 5
                && after_colon.bytes().all(|b| b.is_ascii_digit());
            if !is_port_sep {
                delim_next = Some(start0 + rel_idx + 1);
                break;
            }
        }
    }
    if let Some(next) = delim_next
        && next < seg.len()
    {
        let start1 = seg[next..]
            .char_indices()
            .find(|&(_, c)| !is_lead(c))
            .map(|(off, _)| next + off)
            .unwrap_or(seg.len());
        if start1 < seg.len() {
            let cand1 = seg[start1..].trim_end_matches(is_trail);
            if is_bare_domain_candidate(cand1) {
                return Some(start1);
            }
        }
    }
    None
}

fn trim_url_prefix(raw: &str) -> String {
    let trimmed = raw.trim_matches(|c: char| {
        matches!(
            c,
            '(' | ')'
                | '['
                | ']'
                | '{'
                | '}'
                | '<'
                | '>'
                | '"'
                | '\''
                | '*'
                | '`'
                | '~'
                | '_'
                | ':'
                | '='
                | ','
                | ';'
        )
    });
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("link")
        || trimmed.eq_ignore_ascii_case("url")
    {
        String::new()
    } else {
        trimmed.to_string()
    }
}

fn trailing_sentence_punct(seg: &str) -> Option<char> {
    seg.trim_end_matches(|c: char| {
        matches!(
            c,
            ')' | ']' | '}' | '>' | '"' | '\'' | '*' | '`' | '~' | '_'
        )
    })
    .chars()
    .last()
    .filter(|c| matches!(c, '.' | '!' | '?'))
}

/// Strip a single `,`/`;`-free segment in O(|seg|) without recursion.
/// Returns `(kept_prose, trailing_punct, had_url)`.
fn strip_url_from_segment(seg: &str) -> (String, Option<char>, bool) {
    if seg.is_empty() {
        return (String::new(), None, false);
    }

    // 1. Compute the EARLIEST match across scheme (`https://` / `http://`), `www.`, and
    //    bare-domain candidates FIRST so enclosing URLs (`example.com/?next=https://example.org`,
    //    `example.com?q=(example.org)`, `https://en.wikipedia.org/wiki/Rust_(programming_language)`)
    //    always win over any inner bracket or embedded scheme.
    let lower = seg.to_ascii_lowercase();
    let https_pos = lower.find("https://");
    let http_pos = lower.find("http://");
    let www_pos = lower.find("www.").and_then(|p| {
        let prev_ok = p == 0
            || (!lower.as_bytes()[p - 1].is_ascii_alphanumeric()
                && lower.as_bytes()[p - 1] != b'@');
        let before_host = lower[..p]
            .rsplit(['(', '[', '{', '<', '"', '\'', ':', '='])
            .next()
            .unwrap_or("");
        let has_host_char = lower[p + 4..]
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric);
        (prev_ok && !before_host.contains('@') && has_host_char).then_some(p)
    });
    let bare_pos = find_bare_domain_in_segment(seg);
    let url_pos = [https_pos, http_pos, www_pos, bare_pos]
        .into_iter()
        .flatten()
        .min();

    // 2. Accept a bracket-delimited URL (e.g. `(example.com/path)agora`) ONLY when no enclosing
    //    URL starts before the opening bracket (`url_pos.is_none_or(|p| p >= open_idx)`).
    for (open, close) in [('(', ')'), ('[', ']'), ('{', '}'), ('<', '>')] {
        if let Some(open_idx) = seg.find(open)
            && url_pos.is_none_or(|p| p >= open_idx)
            && let Some(close_rel) = seg[open_idx + 1..].find(close)
        {
            let close_idx = open_idx + 1 + close_rel;
            let inner = seg[open_idx + 1..close_idx].trim_matches(|c: char| {
                matches!(
                    c,
                    '"' | '\'' | '*' | '`' | '~' | '_' | '.' | ',' | ';' | ':' | '!' | '?'
                )
            });
            let inner_lower = inner.to_ascii_lowercase();
            let inner_is_url = inner_lower.starts_with("https://")
                || inner_lower.starts_with("http://")
                || (inner_lower.starts_with("www.")
                    && inner_lower[4..]
                        .as_bytes()
                        .first()
                        .is_some_and(u8::is_ascii_alphanumeric))
                || is_bare_domain_candidate(inner);
            if inner_is_url {
                let before = trim_url_prefix(&seg[..open_idx]);
                let after_raw = seg[close_idx + 1..].trim();
                let after_is_only_punct = after_raw
                    .trim_matches(|c: char| {
                        matches!(
                            c,
                            ')' | ']'
                                | '}'
                                | '>'
                                | '"'
                                | '\''
                                | '*'
                                | '`'
                                | '~'
                                | '_'
                                | '.'
                                | '!'
                                | '?'
                        )
                    })
                    .is_empty();
                let mut parts = Vec::with_capacity(2);
                if !before.is_empty() {
                    parts.push(before);
                }
                if !after_is_only_punct {
                    parts.push(after_raw.to_string());
                }
                let punct = if after_is_only_punct {
                    trailing_sentence_punct(seg)
                } else {
                    None
                };
                return (parts.join(" "), punct, true);
            }
        }
    }

    if let Some(pos) = url_pos {
        let kept = trim_url_prefix(&seg[..pos]);
        return (kept, trailing_sentence_punct(seg), true);
    }

    (seg.to_string(), None, false)
}

fn strip_bare_urls(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    for tok in line.split_whitespace() {
        let mut had_url = false;
        let mut kept_parts: Vec<String> = Vec::new();
        let mut last_punct: Option<char> = None;
        let mut prev_was_retained_non_url = false;

        let mut seg_start = 0usize;
        let mut delim_before: Option<char> = None;
        let mut handle_seg = |seg: &str, delim: Option<char>| {
            if seg.is_empty() {
                prev_was_retained_non_url = false;
                return;
            }
            let (kept, punct, seg_had_url) = strip_url_from_segment(seg);
            if seg_had_url {
                had_url = true;
                last_punct = punct;
                if !kept.is_empty() {
                    kept_parts.push(kept);
                }
                prev_was_retained_non_url = false;
            } else {
                last_punct = None;
                if !kept.is_empty() {
                    if prev_was_retained_non_url
                        && let Some(d) = delim
                        && let Some(last) = kept_parts.last_mut()
                    {
                        last.push(d);
                        last.push_str(&kept);
                    } else {
                        kept_parts.push(kept);
                    }
                    prev_was_retained_non_url = true;
                } else {
                    prev_was_retained_non_url = false;
                }
            }
        };

        for (idx, ch) in tok.char_indices() {
            if ch == ',' || ch == ';' {
                handle_seg(&tok[seg_start..idx], delim_before);
                delim_before = Some(ch);
                seg_start = idx + 1;
            }
        }
        handle_seg(&tok[seg_start..], delim_before);

        if !had_url {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(tok);
            continue;
        }

        for part in kept_parts {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(&part);
        }
        if let Some(p) = last_punct
            && !out.is_empty()
            && !out.ends_with(p)
        {
            out.push(p);
        }
    }
    out
}

fn expand_chat_shorthand_for_speech(line: &str) -> String {
    let mut out = String::with_capacity(line.len() + 16);
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0usize;
    let mut prev_word_was_number = false;
    while i < chars.len() {
        if chars[i].is_alphanumeric() {
            let start = i;
            while i < chars.len() && chars[i].is_alphanumeric() {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            let is_number = word.chars().all(|c| c.is_ascii_digit());
            let lower = word.to_lowercase();
            // Preserve storage/SI units like `1 TB`, `2 tb`, `SSD TB` without turning them into `também`!
            let is_unit_tb = lower == "tb" && (prev_word_was_number || word == "TB");
            let replacement = if is_unit_tb {
                None
            } else {
                match lower.as_str() {
                    // PT-BR chat shorthand
                    "vc" => Some("você"),
                    "vcs" => Some("vocês"),
                    "tb" | "tbm" => Some("também"),
                    "pq" => Some("porque"),
                    "blz" => Some("beleza"),
                    "msg" => Some("mensagem"),
                    "msgs" => Some("mensagens"),
                    "qdo" => Some("quando"),
                    "hj" => Some("hoje"),
                    "obg" | "obgd" => Some("obrigado"),
                    "vlw" => Some("valeu"),
                    "pfv" | "pfvr" => Some("por favor"),
                    "ctz" => Some("certeza"),
                    "flw" => Some("falou"),
                    "qql" | "qqlr" => Some("qualquer"),
                    "aki" => Some("aqui"),
                    "fds" => Some("fim de semana"),
                    "att" => Some("atenciosamente"),
                    // EN chat shorthand
                    "pls" | "plz" => Some("please"),
                    "thx" => Some("thanks"),
                    "idk" => Some("I don't know"),
                    "fyi" => Some("for your information"),
                    "imo" => Some("in my opinion"),
                    "brb" => Some("be right back"),
                    _ => None,
                }
            };
            if let Some(rep) = replacement {
                let starts_upper = word.chars().next().is_some_and(char::is_uppercase);
                if starts_upper && !rep.starts_with('I') {
                    let mut rep_chars = rep.chars();
                    if let Some(first) = rep_chars.next() {
                        for uc in first.to_uppercase() {
                            out.push(uc);
                        }
                        out.push_str(rep_chars.as_str());
                    }
                } else {
                    out.push_str(rep);
                }
            } else {
                out.push_str(&word);
            }
            prev_word_was_number = is_number;
        } else {
            if !chars[i].is_whitespace() && !matches!(chars[i], '.' | ',') {
                prev_word_was_number = false;
            }
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

/// Server-owned, immutable voice-call channel register ALWAYS prepended to the Mouth prompt
/// (NEVER overwritten by chat `SOUL.md` or client `session.instructions`).
pub const VOICE_CALL_CHANNEL_REGISTER: &str = "\
[CHANNEL REGISTER: channel=voice_call | SERVER-OWNED, IMMUTABLE]\n\
You are currently speaking in a LIVE VOICE CALL. The listener hears your words aloud in real time and is NOT reading a text chat or messaging app.\n\
Strict spoken-channel rules (take precedence over any text-chat formatting rules below):\n\
- Speak naturally for the ear in 1 to 2 concise conversational sentences.\n\
- NEVER use text-chat abbreviations or internet shorthand (for example: vc, vcs, tb, tbm, pq, blz, msg, qdo, hj, obg, vlw, pfv, pls, thx, idk). Always use full spoken words.\n\
- NEVER output markdown (*bold*, _italic_, # headings, bullet lists, code ticks), emojis, raw URLs, file paths, JSON, or tables in spoken speech.\n\
- Never repeat your opening greeting or self-introduction after you have already greeted the caller in this conversation.\n\
- Turn-taking / incomplete-clause hold: when the caller pauses mid-sentence on an incomplete clause (for example \"Eu tenho.\", a trailing conjunction/preposition, or while enumerating ages/family members/items), return an empty response (stay silent) and wait quietly for them to finish instead of interrupting.";

/// Select a concise natural spoken wait acknowledgment when Mouth omits `ack` or produces
/// unspeakable raw text — detecting BOTH accented Portuguese AND accent-free PT-BR prompts.
pub(crate) fn fallback_delegate_ack(prompt: &str) -> String {
    let has_pt_accent = prompt
        .chars()
        .any(|c| "áàâãéêíóôõúçÁÀÂÃÉÊÍÓÔÕÚÇ".contains(c));
    let lower = prompt.to_lowercase();
    let has_pt_keyword = lower.contains("por favor")
        || lower
            .split(|c: char| !c.is_alphanumeric())
            .any(|w| {
                matches!(
                    w,
                    "plano" | "planos" | "cotar" | "cotacao" | "voce" | "nao" | "obrigado"
                        | "obrigada" | "verifica" | "verificar" | "preco" | "valor" | "saude"
                        | "filhos" | "esposa" | "familia" | "atendimento" | "preciso" | "quero"
                        | "tenho" | "pode" | "meu" | "minha" | "anos"
                )
            });
    if has_pt_accent || has_pt_keyword {
        "Um instante, estou verificando isso agora.".to_string()
    } else {
        "One moment while I check that for you.".to_string()
    }
}

/// Detect syntactically incomplete spoken clauses where a live caller paused mid-thought or
/// mid-enumeration (e.g. "Eu tenho.", "Minha esposa tem...", "43 anos e", "Quero cotar para").
/// Complete questions (`?`), exclamations (`!`), greetings, commands, negations, and short
/// confirmations (`Sim, quero.`, `Não tenho.`, `Nao tenho.`, `I do.`, `Please cancel that.`)
/// ALWAYS return `false` so quick turns remain snappy and are never unnecessarily held.
pub fn is_incomplete_spoken_clause(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.ends_with('?') || trimmed.ends_with('!') {
        return false;
    }
    // Explicit trailing comma / ellipsis / dash strongly signals continuation.
    if trimmed.ends_with(',') || trimmed.ends_with("...") || trimmed.ends_with('…') || trimmed.ends_with('-') {
        let stem = trimmed.trim_end_matches(|c: char| matches!(c, ',' | '.' | '…' | '-' | ' '));
        return !stem.is_empty();
    }
    let clean_lower = trimmed
        .trim_end_matches(|c: char| matches!(c, '.' | ',' | ';' | ':'))
        .trim()
        .to_lowercase();
    if clean_lower.is_empty() {
        return false;
    }
    let words: Vec<&str> = clean_lower.split_whitespace().collect();
    let Some(&last_raw) = words.last() else {
        return false;
    };
    let last = last_raw.trim_matches(|c: char| matches!(c, ',' | ';' | ':' | '"' | '\''));
    let first = words[0].trim_matches(|c: char| matches!(c, ',' | ';' | ':' | '"' | '\''));
    let prev = if words.len() >= 2 {
        Some(words[words.len() - 2].trim_matches(|c: char| matches!(c, ',' | ';' | ':' | '"' | '\'')))
    } else {
        None
    };

    // Never hold short complete greetings, commands, or affirmative/negative replies
    // (e.g. "Sim, quero.", "Não tenho.", "Nao tenho.", "I do.", "Please cancel that.").
    if words.len() <= 2
        && matches!(
            clean_lower.as_str(),
            "oi" | "olá" | "ola" | "alô" | "alo" | "sim" | "não" | "nao" | "ok" | "tudo bem"
                | "obrigado" | "obrigada" | "valeu" | "tchau" | "para" | "pare" | "espera"
                | "hi" | "hello" | "yes" | "no" | "okay" | "thanks" | "bye" | "stop" | "wait"
        )
    {
        return false;
    }
    if words.len() <= 4
        && matches!(
            first,
            "sim" | "não" | "nao" | "claro" | "ok" | "okay" | "obrigado" | "obrigada"
                | "valeu" | "tchau" | "yes" | "no" | "sure" | "thanks" | "please" | "bye"
        )
    {
        return false;
    }

    // Disambiguate English verb "do" ("I do.", "We do.", "Please do.") vs PT-BR preposition "do".
    if last == "do" {
        if words.len() < 2
            || matches!(
                prev,
                Some(
                    "i" | "we" | "you" | "they" | "please" | "to" | "can" | "will" | "would"
                        | "could" | "should" | "don't" | "dont" | "didn't" | "didnt" | "let's"
                        | "lets"
                )
            )
        {
            return false;
        }
        return words.len() <= 14;
    }

    // Transitive starter verbs ("tenho", "tem", "quero", "preciso", "have", "want", "need") are
    // ONLY incomplete when not negated ("Eu não tenho.", "I don't have." are complete answers!).
    let is_starter_verb = matches!(
        last,
        "tenho" | "tem" | "estou" | "tô" | "to" | "quero" | "preciso" | "vou"
            | "have" | "has" | "want" | "need"
    );
    if is_starter_verb {
        if matches!(
            prev,
            Some(
                "não" | "nao" | "nunca" | "nem" | "not" | "never" | "don't" | "dont"
                    | "doesn't" | "doesnt" | "didn't" | "didnt" | "can't" | "cant"
                    | "won't" | "wont"
            )
        ) {
            return false;
        }
        // Single-word "to" / "quero" without subject can be a short reply; require >= 2 words for
        // starter verbs (e.g. "Eu tenho.", "Minha esposa tem.", "Eu quero").
        return words.len() >= 2 && words.len() <= 14;
    }

    // Trailing conjunction, preposition, or possessive (e.g. "43 anos e", "Quero cotar para").
    let trailing_connector = matches!(
        last,
        "e" | "ou" | "mas" | "com" | "de" | "da" | "das" | "dos" | "para" | "pra" | "pro"
            | "em" | "no" | "na" | "nos" | "nas" | "que" | "porque" | "então" | "entao" | "tipo"
            | "aí" | "ai" | "meu" | "minha" | "meus" | "minhas" | "um" | "uma" | "uns" | "umas"
            | "and" | "or" | "but" | "with" | "for" | "of" | "in" | "because" | "my" | "our"
    );
    if trailing_connector && words.len() <= 14 {
        return true;
    }
    false
}

/// Server-owned call-modality register prepended to the delegated High Brain when invoked
/// from a live voice call (`channel="voice_call"`).
pub const VOICE_CALL_BRAIN_REGISTER: &str = "\
[CHANNEL REGISTER: channel=voice_call | DELEGATED BRAIN]\n\
This request originated from an active LIVE VOICE CALL.\n\
- Your full response is displayed visually in the main chat (structured details are welcome on screen), while the fast Mouth lane will speak a concise 1-2 sentence summary aloud.\n\
- Avoid text-chat abbreviations (vc, tb, pq, blz, msg, pls, thx) in prose and do not repeat opening self-introductions.\n\
- Lead with the direct answer or concrete action outcome so the spoken summary stays crisp and natural.";

/// Compose the Mouth system prompt with server-owned `VOICE_CALL_CHANNEL_REGISTER` ALWAYS first,
/// followed by optional confined organ spoken-persona instructions, followed by session persona
/// context, followed by the conscious-speech contract.
pub fn compose_voice_call_mouth_prompt(
    persona_instructions: &str,
    organ_voice_persona: Option<&str>,
) -> String {
    compose_voice_call_mouth_prompt_with_delegation(persona_instructions, organ_voice_persona, true)
}

fn compose_voice_call_mouth_prompt_with_delegation(
    persona_instructions: &str,
    organ_voice_persona: Option<&str>,
    allow_delegation: bool,
) -> String {
    let addendum = if allow_delegation {
        CONSCIOUS_SPEECH_SYSTEM_ADDENDUM
    } else {
        CONSCIOUS_SPEECH_SYSTEM_ADDENDUM_NO_DELEGATION
    };
    let mut out = String::with_capacity(
        VOICE_CALL_CHANNEL_REGISTER.len()
            + persona_instructions.len()
            + organ_voice_persona.map_or(0, str::len)
            + addendum.len()
            + 128,
    );
    out.push_str(VOICE_CALL_CHANNEL_REGISTER);
    if let Some(vp) = organ_voice_persona.map(str::trim).filter(|s| !s.is_empty()) {
        out.push_str("\n\nSpoken persona guidance:\n");
        out.push_str(vp);
    }
    let persona = persona_instructions.trim();
    if !persona.is_empty() {
        out.push_str("\n\nIdentity and tone context (follow the voice_call channel rules above over any text-chat formatting conventions below):\n");
        out.push_str(persona);
    }
    out.push_str(addendum);
    out
}

/// Unbiased base capability contract appended to session instructions so Alex decides consciously
/// whether to speak, delegate structured work, or stay silent.
const CONSCIOUS_SPEECH_SYSTEM_ADDENDUM_NO_DELEGATION: &str = "\n\n\
Voice output policy (conscious speech):\n\
- Speaking aloud is always your deliberate choice — never act like a screen-reader.\n\
- Call `speak` ONLY when a brief, natural spoken sentence genuinely helps the listener, written strictly as plain spoken prose for the ear (no code, JSON, URLs, tables, emojis, bullet points, chat abbreviations, or markdown such as *asterisks* or _underscores_).\n\
- Never repeat your opening self-introduction once you have already greeted the listener earlier in the conversation.\n\
- If the input is background commentary or does not need voice output, stay silent (call no tool and reply with an empty response).";

const CONSCIOUS_SPEECH_SYSTEM_ADDENDUM: &str = "\n\n\
Voice output policy (conscious speech):\n\
- Speaking aloud is always your deliberate choice — never act like a screen-reader.\n\
- Call `speak` ONLY when a brief, natural spoken sentence genuinely helps the listener, written strictly as plain spoken prose for the ear (no code, JSON, URLs, tables, emojis, bullet points, chat abbreviations, or markdown such as *asterisks* or _underscores_).\n\
- Never repeat your opening self-introduction once you have already greeted the listener earlier in the conversation.\n\
- ALWAYS call `delegate` (never answer from memory or refuse) whenever the listener asks to inspect repository files/directories, run workspace tools, execute code, perform deep research, or produce structured output on screen — you have no direct file/tool access in this voice lane and must hand those requests to the main agent via `delegate`.\n\
- If the input is background commentary or does not need voice output, stay silent (call no tool and reply with an empty response).";

#[derive(Debug, Clone, PartialEq)]
enum VoiceBrainDecision {
    Silent,
    Speak {
        text: String,
        expression: Option<Expression>,
        intensity: Option<f32>,
    },
    Delegate {
        prompt: String,
        ack: Option<String>,
    },
}

fn build_voice_tools(allow_delegation: bool) -> Value {
    let mut tools = vec![json!({
        "type": "function",
        "function": {
            "name": "speak",
            "description": "Consciously speak a short, natural human response aloud to the listener. Never pass code, JSON, tables, or markdown.",
            "parameters": {
                "type": "object",
                "properties": {
                    "text": {
                        "type": "string",
                        "description": "Concise, natural spoken wording written for the ear."
                    },
                    "expression": {
                        "type": "string",
                        "enum": Expression::ALL,
                        "description": "Optional conscious emotional state for this spoken reply."
                    },
                    "intensity": {
                        "type": "number",
                        "minimum": 0.0,
                        "maximum": 1.0,
                        "description": "Optional expression intensity between 0.0 and 1.0."
                    }
                },
                "required": ["text"],
                "additionalProperties": false
            }
        }
    })];
    if allow_delegation {
        tools.push(json!({
            "type": "function",
            "function": {
                "name": "delegate",
                "description": "Delegate coding, file inspection, tool execution, or structured screen output to the main agent turn.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "prompt": {
                            "type": "string",
                            "description": "Clear task prompt for the main agent turn."
                        },
                        "ack": {
                            "type": "string",
                            "description": "Required brief 1-sentence spoken acknowledgment in the caller's language while the delegated task runs (no markdown, emoji, or shorthand)."
                        }
                    },
                    "required": ["prompt", "ack"],
                    "additionalProperties": false
                }
            }
        }));
    }
    Value::Array(tools)
}

fn spoken_fallback_for_history(history: &[Value]) -> String {
    let last_user = history
        .iter()
        .rev()
        .find(|m| m.get("role").and_then(Value::as_str) == Some("user"))
        .and_then(|m| m.get("content").and_then(Value::as_str))
        .unwrap_or("");
    let looks_pt = last_user
        .chars()
        .any(|c| "áàâãéêíóôõúçÁÀÂÃÉÊÍÓÔÕÚÇ".contains(c))
        || last_user.to_ascii_lowercase().contains("você")
        || last_user.to_ascii_lowercase().contains("por favor")
        || last_user.to_ascii_lowercase().contains("tabela");
    if looks_pt {
        "Deixei os detalhes escritos no chat para você acompanhar.".to_string()
    } else {
        "I put those exact details in the chat for you.".to_string()
    }
}

fn build_voice_decision_payload(
    cfg: &LiveVoiceConfig,
    messages: Vec<Value>,
    allow_delegation: bool,
) -> Value {
    json!({
        "model": cfg.llm_model,
        "messages": messages,
        "tools": build_voice_tools(allow_delegation),
        "tool_choice": "auto",
        "temperature": 0.3,
        "max_tokens": 384,
        "stream": false,
        // Keep voice routing fast (~150ms) and prevent <think> from exhausting
        // max_tokens mid-<tool_call> on Qwen4/SGLang reasoning-capable routes.
        "chat_template_kwargs": {
            "enable_thinking": false,
        },
    })
}

async fn decide_voice_action(
    http: &reqwest::Client,
    cfg: &LiveVoiceConfig,
    instructions: &str,
    history: &[Value],
    expression_state: (Option<Expression>, u64),
    allow_delegation: bool,
    api_key: Option<&str>,
) -> Result<VoiceBrainDecision, String> {
    decide_voice_action_detailed(
        http,
        cfg,
        instructions,
        history,
        expression_state,
        allow_delegation,
        api_key,
    )
    .await
    .0
}

async fn decide_voice_action_detailed(
    http: &reqwest::Client,
    cfg: &LiveVoiceConfig,
    instructions: &str,
    history: &[Value],
    expression_state: (Option<Expression>, u64),
    allow_delegation: bool,
    api_key: Option<&str>,
) -> (Result<VoiceBrainDecision, String>, Option<u16>, u32) {
    let mut messages = Vec::with_capacity(history.len() + 2);
    messages.push(json!({
        "role": "system",
        "content": compose_voice_call_mouth_prompt_with_delegation(
            instructions,
            cfg.voice_persona_prompt.as_deref(),
            allow_delegation,
        ),
    }));
    messages.extend(history.iter().cloned());
    // Append rolling expression inertia ONLY as a transient tail hint (never saved into
    // `state.history` and never mutating the cached system prompt prefix).
    if let (Some(curr_expr), dwell_secs) = expression_state {
        let hint = format!(
            "\n[expression-state: current={} (held {}s) — hold naturally unless tone shifted]",
            curr_expr.as_str(),
            dwell_secs
        );
        if let Some(last) = messages.last_mut()
            && last.get("role").and_then(Value::as_str) == Some("user")
            && let Some(content) = last.get("content").and_then(Value::as_str)
        {
            let updated = format!("{content}{hint}");
            last["content"] = Value::String(updated);
        } else {
            messages.push(json!({ "role": "user", "content": hint.trim() }));
        }
    }

    let url = format!("{}/chat/completions", cfg.llm_base_url.trim_end_matches('/'));
    let payload = build_voice_decision_payload(cfg, messages.clone(), allow_delegation);

    let mut last_err = None;
    let mut resp_opt = None;
    let mut retries = 0u32;
    for attempt in 0..2 {
        let mut req = http
            .post(&url)
            .json(&payload)
            .timeout(Duration::from_secs(25));
        if let Some(k) = api_key {
            req = req.bearer_auth(k);
        }
        if attempt > 0 {
            retries = attempt as u32;
            req = req.header(reqwest::header::CONNECTION, "close");
        }
        match req.send().await {
            Ok(resp) => {
                resp_opt = Some(resp);
                break;
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
    }
    let mut resp = match resp_opt {
        Some(r) => r,
        None => {
            let reason = last_err
                .as_ref()
                .map(describe_transport_error)
                .unwrap_or("upstream connection closed or reset");
            return (Err(format!("voice LLM request failed: {reason}")), None, retries);
        }
    };
    let mut status_u16 = resp.status().as_u16();
    // Upstream tool-call parsers (e.g. SGLang qwen4) can return HTTP 500 when adversarial
    // markup causes malformed `<tool_call>` output. Retry once cleanly WITHOUT `tools` in
    // plain spoken-only mode so a live voice call never aborts with `mouth_failed`.
    if resp.status().is_server_error() {
        let _ = resp.text().await;
        eprintln!(
            "[alex-serve] live_voice mouth status={status_u16} category=upstream_http_5xx action=retry_plain_spoken"
        );
        retries = retries.saturating_add(1);
        let fallback_payload = json!({
            "model": cfg.llm_model,
            "messages": messages,
            "temperature": 0.3,
            "max_tokens": 256,
            "stream": false,
            "chat_template_kwargs": {
                "enable_thinking": false,
            },
        });
        let mut req = http
            .post(&url)
            .json(&fallback_payload)
            .header(reqwest::header::CONNECTION, "close")
            .timeout(Duration::from_secs(25));
        if let Some(k) = api_key {
            req = req.bearer_auth(k);
        }
        match req.send().await {
            Ok(retry_resp) => {
                status_u16 = retry_resp.status().as_u16();
                resp = retry_resp;
            }
            Err(e) => {
                return (
                    Err(format!(
                        "voice LLM HTTP 5xx retry failed: {}",
                        describe_transport_error(&e)
                    )),
                    Some(status_u16),
                    retries,
                );
            }
        }
    }
    if !resp.status().is_success() {
        let code = resp.status();
        let category = if code.is_server_error() {
            "upstream_http_5xx"
        } else if code.is_client_error() {
            "upstream_http_4xx"
        } else {
            "upstream_http_error"
        };
        let _ = resp.text().await;
        eprintln!("[alex-serve] live_voice mouth status={status_u16} category={category}");
        return (
            Err(format!("voice LLM {category} (HTTP {status_u16})")),
            Some(status_u16),
            retries,
        );
    }
    let body: Value = match resp.json().await {
        Ok(b) => b,
        Err(e) => {
            return (
                Err(format!(
                    "voice LLM JSON decode failed: {}",
                    describe_transport_error(&e)
                )),
                Some(status_u16),
                retries,
            );
        }
    };
    let msg = body
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|c| c.first())
        .and_then(|c| c.get("message"))
        .cloned()
        .unwrap_or_else(|| json!({}));

    if let Some(calls) = msg.get("tool_calls").and_then(Value::as_array) {
        for call in calls {
            let name = call
                .get("function")
                .and_then(|f| f.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let args_raw = call
                .get("function")
                .and_then(|f| f.get("arguments"))
                .and_then(Value::as_str)
                .unwrap_or("{}");
            let args: Value = serde_json::from_str(args_raw).unwrap_or_else(|_| json!({}));
            if name == "delegate" && allow_delegation {
                let prompt = args
                    .get("prompt")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let ack = args
                    .get("ack")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                if !prompt.is_empty() {
                    return (
                        Ok(VoiceBrainDecision::Delegate { prompt, ack }),
                        Some(status_u16),
                        retries,
                    );
                }
            } else if name == "speak" {
                let text = args
                    .get("text")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let expression = args
                    .get("expression")
                    .or_else(|| args.get("mood"))
                    .and_then(Value::as_str)
                    .and_then(Expression::parse);
                let intensity = args
                    .get("intensity")
                    .and_then(Value::as_f64)
                    .map(|v| (v as f32).clamp(0.0, 1.0));
                let normalized = normalize_spoken_text_for_tts(&text);
                if !normalized.is_empty() && !looks_unspeakable_raw_output(&normalized) {
                    return (
                        Ok(VoiceBrainDecision::Speak {
                            text: normalized,
                            expression,
                            intensity,
                        }),
                        Some(status_u16),
                        retries,
                    );
                }
                if !text.is_empty() {
                    return (
                        Ok(VoiceBrainDecision::Speak {
                            text: spoken_fallback_for_history(history),
                            expression,
                            intensity,
                        }),
                        Some(status_u16),
                        retries,
                    );
                }
                return (Ok(VoiceBrainDecision::Silent), Some(status_u16), retries);
            }
        }
    }

    // Fallback: normalize FIRST so surrounding speakable prose survives when a fenced block,
    // inline code span, or HTML/XML tag is stripped; if Mouth returned non-empty code/table/JSON
    // that normalized away completely, emit a concise locale-aware spoken fallback instead of silence.
    let plain = msg
        .get("content")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if plain.is_empty() {
        return (Ok(VoiceBrainDecision::Silent), Some(status_u16), retries);
    }
    let normalized_plain = normalize_spoken_text_for_tts(&plain);
    if normalized_plain.is_empty() || looks_unspeakable_raw_output(&normalized_plain) {
        (
            Ok(VoiceBrainDecision::Speak {
                text: spoken_fallback_for_history(history),
                expression: None,
                intensity: None,
            }),
            Some(status_u16),
            retries,
        )
    } else {
        (
            Ok(VoiceBrainDecision::Speak {
                text: normalized_plain,
                expression: None,
                intensity: None,
            }),
            Some(status_u16),
            retries,
        )
    }
}

fn extract_content_text(ev: &Value) -> String {
    if let Some(arr) = ev.get("content").and_then(Value::as_array) {
        let joined = arr
            .iter()
            .filter_map(|c| c.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("\n");
        if !joined.trim().is_empty() {
            return joined;
        }
    }
    ev.get("text")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

struct LiveSessionState {
    session_id: String,
    instructions: String,
    voice: String,
    allow_delegation: bool,
    ack_filler: bool,
    input_sample_rate: u32,
    output_sample_rate: u32,
    history: Arc<Mutex<Vec<Value>>>,
    expression_inertia: Arc<Mutex<ExpressionInertia>>,
    gate: CascadedAudioGate,
    blind_ab: Option<(BlindAbSwapper, OpaqueArmAssignment, VoiceGateProfile)>,
    blind_voice_locked: bool,
    ab_vote_recorded: bool,
    utterance_accepted: bool,
    last_barge_in_ms: Option<u64>,
    last_ttft_ms: Arc<std::sync::atomic::AtomicU64>,
    in_resampler: Resampler,
    speech_buf_16k: Vec<i16>,
    vad_speech_start_ms: Option<u64>,
    announced_missing_stt: bool,
    seen_completions: VecDeque<String>,
    turn_seq: u64,
    delegation_turns: Arc<Mutex<VecDeque<(String, u64)>>>,
    pending_completion: Option<(u64, Option<String>, String)>,
    active_cancel: Option<watch::Sender<bool>>,
    active_task: Option<tokio::task::JoinHandle<()>>,
}

fn resolve_default_native_voice(
    cfg: &LiveVoiceConfig,
    read_env: impl Fn(&str) -> Option<String>,
) -> String {
    if let Some(raw) = read_env("ALEX_LIVE_TTS_VOICE") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return if is_safe_voice_id(trimmed) {
                trimmed.to_string()
            } else {
                "alex-en".to_string()
            };
        }
    }
    cfg.voice_profile
        .as_ref()
        .and_then(|p| p.voice.as_deref())
        .filter(|v| is_safe_voice_id(v))
        .unwrap_or("alex-en")
        .to_string()
}

impl LiveSessionState {
    fn new(cfg: &LiveVoiceConfig) -> Result<Self, String> {
        let input_sample_rate = DEFAULT_LIVE_OUTPUT_SAMPLE_RATE;
        let session_id = format!("live_{}", uuid::Uuid::new_v4().simple());
        let call_id = format!("call_{}", uuid::Uuid::new_v4().simple());
        let mut voice = resolve_default_native_voice(cfg, |k| std::env::var(k).ok());
        let mut blind_voice_locked = false;

        let blind_ab = match cfg.blind_ab_config_path.as_deref() {
            Some(p) => {
                let swapper = BlindAbSwapper::load_from_path(p, cfg.blind_ab_log_path.clone())
                    .map_err(|_| {
                        "blind A/B audio gate configuration failed validation".to_string()
                    })?;
                let (opaque, prof) = swapper.assign(&session_id, &call_id);
                if let Some(v) = prof.voice.as_deref()
                    && is_safe_voice_id(v)
                {
                    voice = v.to_string();
                    blind_voice_locked = true;
                }
                Some((swapper, opaque, prof))
            }
            None => None,
        };

        let gate_profile = blind_ab
            .as_ref()
            .map(|(_, _, p)| p.clone())
            .or_else(|| cfg.audio_gate_profile.clone())
            .unwrap_or_else(VoiceGateProfile::energy_default);
        let gate_policy = match blind_ab.as_ref() {
            Some((sw, _, _)) => ModelLicensePolicy::strictest(cfg.audio_gate_policy, sw.policy()),
            None => cfg.audio_gate_policy,
        };
        let is_blind = blind_ab.is_some();
        let gate = CascadedAudioGate::new(gate_profile, gate_policy).map_err(|err| {
            if is_blind {
                "audio gate initialization failed".to_string()
            } else {
                format!("audio gate initialization failed: {err:#}")
            }
        })?;

        Ok(Self {
            session_id,
            instructions: "You are Alex, a warm, concise voice-first assistant.".into(),
            voice,
            allow_delegation: true,
            ack_filler: true,
            input_sample_rate,
            output_sample_rate: cfg.output_sample_rate,
            history: Arc::new(Mutex::new(Vec::new())),
            expression_inertia: Arc::new(Mutex::new(ExpressionInertia::default())),
            gate,
            blind_ab,
            blind_voice_locked,
            ab_vote_recorded: false,
            utterance_accepted: false,
            last_barge_in_ms: None,
            last_ttft_ms: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            in_resampler: Resampler::new(input_sample_rate, VAD_SAMPLE_RATE),
            speech_buf_16k: Vec::new(),
            vad_speech_start_ms: None,
            announced_missing_stt: false,
            seen_completions: VecDeque::new(),
            turn_seq: 0,
            delegation_turns: Arc::new(Mutex::new(VecDeque::new())),
            pending_completion: None,
            active_cancel: None,
            active_task: None,
        })
    }

    /// Client-visible voice identifier: kept neutral (`"blind"`) during Blind A/B sessions so
    /// distinct arm voice slugs never unblind the listener before voting.
    fn visible_voice(&self) -> &str {
        if self.blind_ab.is_some() {
            "blind"
        } else {
            &self.voice
        }
    }

    async fn lookup_delegation_turn(&self, id: &str) -> Option<u64> {
        let g = self.delegation_turns.lock().await;
        g.iter().rev().find(|(did, _)| did == id).map(|(_, seq)| *seq)
    }

    fn has_seen_completion_id(&self, id: &str) -> bool {
        self.seen_completions.iter().any(|existing| existing == id)
    }

    fn record_completion_id(&mut self, id: &str) -> bool {
        if self.has_seen_completion_id(id) {
            return false;
        }
        if self.seen_completions.len() >= 64 {
            self.seen_completions.pop_front();
        }
        self.seen_completions.push_back(id.to_string());
        true
    }

    fn is_speech_active(&self) -> bool {
        self.active_task
            .as_ref()
            .is_some_and(|handle| !handle.is_finished())
    }

    async fn push_history(&self, role: &str, content: String) {
        push_history_shared(&self.history, role, content).await;
    }

    fn cancel_active_speech(&mut self, out_tx: &mpsc::UnboundedSender<Value>, emit_clear: bool) {
        self.turn_seq = self.turn_seq.wrapping_add(1);
        if let Some((_, Some(cid), _)) = self.pending_completion.take() {
            // Suppress replays of explicitly cancelled pending completions.
            self.record_completion_id(&cid);
        }
        if let Some(tx) = self.active_cancel.take() {
            let _ = tx.send(true);
        }
        // Detach cooperatively instead of aborting so the turn task flushes its partial
        // `VoiceTurnRecord` telemetry cleanly on barge-in cancellation!
        if let Some(handle) = self.active_task.take() {
            let was_running = !handle.is_finished();
            drop(handle);
            if emit_clear && was_running {
                let _ = out_tx.send(json!({ "type": "output_audio.cleared" }));
            }
        }
    }
}

async fn wait_voice_cancel(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// Emit one consciously spoken reply (optional `expression.updated` + transcript + Drama 3
/// audio chunks), respecting instant barge-in cancellation on `cancel_rx`.
/// Returns `(TtsStage, Option<Value>)` where the optional `turn.done` frame is emitted by the
/// caller strictly AFTER `record_voice_turn` commits so immediate client telemetry never races!
#[allow(clippy::too_many_arguments)]
async fn speak_and_emit(
    http: &reqwest::Client,
    cfg: &LiveVoiceConfig,
    voice_ref: Option<&LoadedVoiceRef>,
    text: &str,
    expression: Option<Expression>,
    intensity: Option<f32>,
    output_sample_rate: u32,
    out_tx: &mpsc::UnboundedSender<Value>,
    cancel_rx: &watch::Receiver<bool>,
    is_blind: bool,
    ttft_slot: &Arc<std::sync::atomic::AtomicU64>,
    turn_started: std::time::Instant,
    turn_id: Option<&str>,
    telemetry: Option<&VoiceTelemetrySink>,
) -> (TtsStage, Option<Value>) {
    let trimmed = text.trim();
    if trimmed.is_empty() || *cancel_rx.borrow() {
        return (TtsStage::default(), None);
    }
    let normalized = normalize_spoken_text_for_tts(trimmed);
    if normalized.is_empty() || looks_unspeakable_raw_output(&normalized) {
        return (TtsStage::default(), None);
    }
    let mut recorded_ttft = false;
    if let Some(expr) = expression {
        let update = ExpressionUpdate::some(expr, intensity, ExpressionSource::Voice);
        let _ = out_tx.send(update.to_frameless_event());
    }
    let sentences = split_spoken_sentences(&normalized);
    let mut spoken_all = String::new();
    let chunk_bytes = (output_sample_rate as usize * OUTPUT_CHUNK_MS / 1000).max(320) * 2;

    let mut tts_stage = TtsStage::default();
    let tts_origin = Instant::now();
    let mut first_ttfb: Option<u64> = None;
    let mut total_audio_ms: u64 = 0;
    let mut total_retries: u32 = 0;
    let mut recorded_http: Option<u16> = None;
    let mut sample_rate_seen: Option<u32> = None;

    let mut cancel_rx_local = cancel_rx.clone();
    'sentences: for (idx, sentence) in sentences.iter().enumerate() {
        if *cancel_rx.borrow() {
            break 'sentences;
        }
        if !spoken_all.is_empty() {
            spoken_all.push(' ');
        }
        spoken_all.push_str(sentence);

        if out_tx
            .send(json!({
                "type": "output_transcript.added",
                "item": { "text": sentence },
            }))
            .is_ok()
            && !recorded_ttft
        {
            let elapsed_ms = (turn_started.elapsed().as_millis() as u64).max(1);
            ttft_slot.store(elapsed_ms, std::sync::atomic::Ordering::Relaxed);
            recorded_ttft = true;
        }

        if let Some(tts_url) = cfg.tts_url.as_deref() {
            // Apply subtle Drama 3 delivery tag on the opening sentence only if the text lacks one.
            let tts_input = if idx == 0 {
                apply_drama3_expression_tag(sentence, expression)
            } else {
                sentence.to_string()
            };
            let Some((res, m)) = (tokio::select! {
                out = synthesize_drama3_pcm_detailed(http, tts_url, &tts_input, voice_ref, output_sample_rate) => Some(out),
                _ = wait_voice_cancel(&mut cancel_rx_local) => None,
            }) else {
                break 'sentences;
            };
            total_retries += m.retries;
            // Preserve the first/worst non-2xx HTTP status across sentences so a later 200
            // never masks an earlier TTS failure!
            if let Some(st) = m.http_status {
                recorded_http = match recorded_http {
                    Some(prev) if prev >= 400 => Some(prev),
                    _ => Some(st),
                };
            }
            if first_ttfb.is_none() {
                first_ttfb = m.ttfb_ms;
            }
            if let Some(dur) = m.audio_duration_ms {
                total_audio_ms += dur;
            }
            if m.sample_rate_hz.is_some() {
                sample_rate_seen = m.sample_rate_hz;
            }
            match res {
                Ok((pcm_bytes, actual_rate)) => {
                    for chunk in pcm_bytes.chunks(chunk_bytes) {
                        if *cancel_rx.borrow() {
                            break 'sentences;
                        }
                        let _ = out_tx.send(json!({
                            "type": "output_audio.delta",
                            "audio": B64.encode(chunk),
                            "sample_rate": actual_rate,
                        }));
                    }
                }
                Err(err) => {
                    if let Some(sink) = telemetry {
                        let code = if m.http_status.is_some() {
                            "tts_http_error"
                        } else {
                            "tts_transport_error"
                        };
                        sink.recorder
                            .record_error(
                                sink.scope.principal_id.clone(),
                                sink.scope.session_id.clone(),
                                turn_id.map(str::to_string),
                                SpanProvenance::UserTurn,
                                "voice",
                                code,
                                m.http_status,
                                m.retries,
                                "",
                            )
                            .await;
                    }
                    let msg = if is_blind {
                        "tts backend error".to_string()
                    } else {
                        err
                    };
                    let _ = out_tx.send(json!({
                        "type": "error",
                        "message": msg,
                    }));
                }
            }
        }
    }

    if cfg.tts_url.is_some() {
        let total_ms = tts_origin.elapsed().as_millis() as u64;
        tts_stage.tts_ttfb_ms = first_ttfb;
        tts_stage.tts_total_ms = Some(total_ms);
        tts_stage.audio_duration_ms = if total_audio_ms > 0 { Some(total_audio_ms) } else { None };
        tts_stage.rtf = if total_audio_ms > 0 {
            Some(((total_ms as f64) / (total_audio_ms as f64) * 100.0).round() / 100.0)
        } else {
            None
        };
        tts_stage.sample_rate_hz = sample_rate_seen;
        tts_stage.http_status = recorded_http;
        tts_stage.retries = Some(total_retries);
        tts_stage.model_alias = Some("tts".to_string());
    }

    if *cancel_rx.borrow() {
        return (tts_stage, None);
    }
    let mut turn_obj = json!({
        "role": "assistant",
        "transcript": spoken_all,
    });
    if let Some(tid) = turn_id {
        turn_obj["turn_id"] = json!(tid);
    }
    let turn_done_ev = json!({
        "type": "turn.done",
        "turn_id": turn_id,
        "turn": turn_obj,
    });
    (tts_stage, Some(turn_done_ev))
}

async fn push_history_shared(history: &Arc<Mutex<Vec<Value>>>, role: &str, content: String) {
    if content.trim().is_empty() {
        return;
    }
    let mut g = history.lock().await;
    g.push(json!({ "role": role, "content": content }));
    if g.len() > MAX_HISTORY_MESSAGES {
        let drain = g.len() - MAX_HISTORY_MESSAGES;
        g.drain(0..drain);
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_voice_brain_turn(
    state: &mut LiveSessionState,
    cfg: Arc<LiveVoiceConfig>,
    http: reqwest::Client,
    out_tx: mpsc::UnboundedSender<Value>,
    api_key: Option<String>,
    allow_delegation_override: Option<bool>,
    telemetry: Option<VoiceTelemetrySink>,
    mic_vad_stage: MicVadStage,
    stt_stage: SttStage,
    turn_t0_monotonic_ms: u64,
    turn_id: String,
) {
    state.cancel_active_speech(&out_tx, true);
    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    let instructions = state.instructions.clone();
    let history_shared = Arc::clone(&state.history);
    let inertia_shared = Arc::clone(&state.expression_inertia);
    let delegation_turns_shared = Arc::clone(&state.delegation_turns);
    let origin_turn_seq = state.turn_seq;
    let allow_delegation = allow_delegation_override.unwrap_or(state.allow_delegation);
    let ack_filler = state.ack_filler;
    let voice_id = state.voice.clone();
    let out_rate = state.output_sample_rate;
    let is_blind = state.blind_ab.is_some();
    let ttft_slot = Arc::clone(&state.last_ttft_ms);

    let handle = tokio::spawn(async move {
        let turn_started = std::time::Instant::now();
        let voice_ref = load_inline_voice_reference(cfg.voice_dir.as_deref(), &voice_id);
        let mut history_snap = history_shared.lock().await.clone();
        let caller_utterance_raw = history_snap
            .iter()
            .rev()
            .find(|m| m.get("role").and_then(Value::as_str) == Some("user"))
            .and_then(|m| m.get("content").and_then(Value::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        // Proactive 1-line `[runtime_fault]` notice on live voice turns (RFC 0008 §4.2):
        // Strictly `0 B` when healthy, NEVER in system prompt, NEVER for `EndUser`!
        if let Some(sink) = &telemetry
            && let Some(notice) = sink.recorder.take_pending_turn_notice(&sink.scope).await
        {
            if let Some(last) = history_snap.last_mut()
                && last.get("role").and_then(Value::as_str) == Some("user")
                && let Some(content) = last.get("content").and_then(Value::as_str)
            {
                last["content"] = json!(format!("{notice}\n{content}"));
            } else {
                history_snap.push(json!({ "role": "user", "content": notice }));
            }
        }
        let expr_snap = inertia_shared.lock().await.snapshot();
        let llm_start_rel = telemetry
            .as_ref()
            .map(|t| t.recorder.monotonic_ms().saturating_sub(turn_t0_monotonic_ms));
        let llm_t0 = Instant::now();
        let llm_outcome = tokio::select! {
            res = decide_voice_action_detailed(
                &http,
                &cfg,
                &instructions,
                &history_snap,
                expr_snap,
                allow_delegation,
                api_key.as_deref(),
            ) => Some(res),
            _ = wait_voice_cancel(&mut cancel_rx) => None,
        };
        let Some((decision_res, llm_http_status, llm_retries)) = llm_outcome else {
            if let Some(sink) = &telemetry {
                sink.recorder
                    .record_voice_turn(VoiceTurnRecord {
                        seq: 0,
                        ts_ms: 0,
                        turn_t0_monotonic_ms,
                        principal_id: sink.scope.principal_id.clone(),
                        session_id: sink.scope.session_id.clone(),
                        turn_id,
                        provenance: SpanProvenance::UserTurn,
                        mic_vad: mic_vad_stage,
                        stt: stt_stage,
                        dataguard: DataGuardStage::default(),
                        llm: LlmStage {
                            start_ms: llm_start_rel,
                            end_ms: Some(
                                sink.recorder
                                    .monotonic_ms()
                                    .saturating_sub(turn_t0_monotonic_ms),
                            ),
                            llm_ms: Some(llm_t0.elapsed().as_millis() as u64),
                            base_model: Some(cfg.llm_model.clone()),
                            route_tier: Some("voice".to_string()),
                            ..Default::default()
                        },
                        tts: TtsStage::default(),
                        transport: TransportStage::default(),
                    })
                    .await;
            }
            return;
        };
        let decision = match decision_res {
            Ok(d) => d,
            Err(e) => {
                if let Some(sink) = &telemetry {
                    sink.recorder
                        .record_error(
                            sink.scope.principal_id.clone(),
                            sink.scope.session_id.clone(),
                            Some(turn_id.clone()),
                            SpanProvenance::UserTurn,
                            "voice",
                            if llm_http_status.is_some() {
                                "llm_http_error"
                            } else {
                                "voice_llm_error"
                            },
                            llm_http_status,
                            llm_retries,
                            "",
                        )
                        .await;
                    sink.recorder
                        .record_voice_turn(VoiceTurnRecord {
                            seq: 0,
                            ts_ms: 0,
                            turn_t0_monotonic_ms,
                            principal_id: sink.scope.principal_id.clone(),
                            session_id: sink.scope.session_id.clone(),
                            turn_id: turn_id.clone(),
                            provenance: SpanProvenance::UserTurn,
                            mic_vad: mic_vad_stage,
                            stt: stt_stage,
                            dataguard: DataGuardStage::default(),
                            llm: LlmStage {
                                start_ms: llm_start_rel,
                                end_ms: Some(
                                    sink.recorder
                                        .monotonic_ms()
                                        .saturating_sub(turn_t0_monotonic_ms),
                                ),
                                llm_ms: Some(llm_t0.elapsed().as_millis() as u64),
                                base_model: Some(cfg.llm_model.clone()),
                                route_tier: Some("voice".to_string()),
                                http_status: llm_http_status,
                                retries: Some(llm_retries),
                                ..Default::default()
                            },
                            tts: TtsStage::default(),
                            transport: TransportStage::default(),
                        })
                        .await;
                }
                let msg = if is_blind {
                    "voice brain error".to_string()
                } else {
                    e
                };
                let _ = out_tx.send(json!({ "type": "error", "message": msg }));
                return;
            }
        };
        let llm_ms = llm_t0.elapsed().as_millis() as u64;
        let llm_end_rel = telemetry
            .as_ref()
            .map(|t| t.recorder.monotonic_ms().saturating_sub(turn_t0_monotonic_ms));
        // Non-streaming voice decision call does not measure streaming TTFT -> explicit `None` (`null`)!
        let llm_stage = LlmStage {
            start_ms: llm_start_rel,
            end_ms: llm_end_rel,
            ttft_ms: None,
            llm_ms: Some(llm_ms),
            base_model: Some(cfg.llm_model.clone()),
            route_tier: Some("voice".to_string()),
            http_status: llm_http_status,
            retries: Some(llm_retries),
            ..Default::default()
        };
        let mut tts_stage = TtsStage::default();
        let mut deferred_turn_done: Option<Value> = None;
        if !*cancel_rx.borrow() {
            match decision {
                VoiceBrainDecision::Silent => {}
                VoiceBrainDecision::Speak {
                    text,
                    expression,
                    intensity,
                } => {
                    if let Some(expr) = expression {
                        inertia_shared.lock().await.record_settled(Some(expr));
                    }
                    let tts_start_rel = telemetry
                        .as_ref()
                        .map(|t| t.recorder.monotonic_ms().saturating_sub(turn_t0_monotonic_ms));
                    let (stage, done_ev) = speak_and_emit(
                        &http,
                        &cfg,
                        voice_ref.as_ref(),
                        &text,
                        expression,
                        intensity,
                        out_rate,
                        &out_tx,
                        &cancel_rx,
                        is_blind,
                        &ttft_slot,
                        turn_started,
                        Some(&turn_id),
                        telemetry.as_ref(),
                    )
                    .await;
                    tts_stage = stage;
                    deferred_turn_done = done_ev;
                    if cfg.tts_url.is_some() {
                        tts_stage.start_ms = tts_start_rel;
                        tts_stage.end_ms = telemetry
                            .as_ref()
                            .map(|t| t.recorder.monotonic_ms().saturating_sub(turn_t0_monotonic_ms));
                    }
                    if !*cancel_rx.borrow() {
                        push_history_shared(&history_shared, "assistant", text).await;
                    }
                }
                VoiceBrainDecision::Delegate { prompt, ack } => {
                    // Admit the delegated High Brain turn IMMEDIATELY before speaking the ack
                    // so deep work runs in parallel with Mouth speech instead of waiting behind TTS.
                    let del_id = format!("del_{}", uuid::Uuid::new_v4().simple());
                    {
                        let mut g = delegation_turns_shared.lock().await;
                        if g.len() >= 64 {
                            g.pop_front();
                        }
                        g.push_back((del_id.clone(), origin_turn_seq));
                    }
                    let _ = out_tx.send(json!({
                        "type": "delegation.created",
                        "item": {
                            "id": del_id,
                            "type": "delegation",
                            "content": [{ "type": "input_text", "text": prompt }],
                        }
                    }));
                    if ack_filler {
                        let lang_source = caller_utterance_raw.as_deref().unwrap_or(&prompt);
                        let clean_ack = ack
                            .as_deref()
                            .map(studio::sanitize_spoken_prose_for_tts)
                            .filter(|s| !s.is_empty() && !looks_unspeakable_raw_output(s))
                            .unwrap_or_else(|| fallback_delegate_ack(lang_source));
                        inertia_shared.lock().await.record_working(Expression::Focused);
                        let tts_start_rel = telemetry
                            .as_ref()
                            .map(|t| t.recorder.monotonic_ms().saturating_sub(turn_t0_monotonic_ms));
                        let (stage, done_ev) = speak_and_emit(
                            &http,
                            &cfg,
                            voice_ref.as_ref(),
                            &clean_ack,
                            Some(Expression::Focused),
                            Some(0.6),
                            out_rate,
                            &out_tx,
                            &cancel_rx,
                            is_blind,
                            &ttft_slot,
                            turn_started,
                            Some(&turn_id),
                            telemetry.as_ref(),
                        )
                        .await;
                        tts_stage = stage;
                        deferred_turn_done = done_ev;
                        if cfg.tts_url.is_some() {
                            tts_stage.start_ms = tts_start_rel;
                            tts_stage.end_ms = telemetry
                                .as_ref()
                                .map(|t| t.recorder.monotonic_ms().saturating_sub(turn_t0_monotonic_ms));
                        }
                        if !*cancel_rx.borrow() {
                            push_history_shared(&history_shared, "assistant", clean_ack).await;
                        }
                    }
                }
            }
        }
        // Commit VoiceTurnRecord BEFORE emitting `turn.done` so immediate client telemetry
        // referencing `turn_id` ALWAYS correlates with an already-committed record!
        if let Some(sink) = &telemetry {
            sink.recorder
                .record_voice_turn(VoiceTurnRecord {
                    seq: 0,
                    ts_ms: 0,
                    turn_t0_monotonic_ms,
                    principal_id: sink.scope.principal_id.clone(),
                    session_id: sink.scope.session_id.clone(),
                    turn_id,
                    provenance: SpanProvenance::UserTurn,
                    mic_vad: mic_vad_stage,
                    stt: stt_stage,
                    dataguard: DataGuardStage::default(),
                    llm: llm_stage,
                    tts: tts_stage,
                    transport: TransportStage::default(),
                })
                .await;
        }
        if !*cancel_rx.borrow() {
            if let Some(ev) = deferred_turn_done {
                let _ = out_tx.send(ev);
            }
        }
    });

    state.active_cancel = Some(cancel_tx);
    state.active_task = Some(handle);
}

/// Core transport-agnostic FramelessBidi `/v1/live` session loop.
/// Drives both WebSocket `/v1/live` and in-process `codex_rpc` realtime threads identically.
pub async fn run_live_voice_session(
    cfg: LiveVoiceConfig,
    in_rx: mpsc::UnboundedReceiver<Value>,
    out_tx: mpsc::UnboundedSender<Value>,
) {
    run_live_voice_session_with_brain_and_recorder(cfg, None, None, in_rx, out_tx).await;
}

#[allow(dead_code)]
pub(crate) async fn run_live_voice_session_with_brain(
    cfg: LiveVoiceConfig,
    brain_starter: Option<VoiceBrainStarter>,
    in_rx: mpsc::UnboundedReceiver<Value>,
    out_tx: mpsc::UnboundedSender<Value>,
) {
    run_live_voice_session_with_brain_and_recorder(cfg, brain_starter, None, in_rx, out_tx).await;
}

pub async fn run_live_voice_session_with_recorder(
    cfg: LiveVoiceConfig,
    telemetry: Option<VoiceTelemetrySink>,
    in_rx: mpsc::UnboundedReceiver<Value>,
    out_tx: mpsc::UnboundedSender<Value>,
) {
    run_live_voice_session_with_brain_and_recorder(cfg, None, telemetry, in_rx, out_tx).await;
}

pub(crate) async fn run_live_voice_session_with_brain_and_recorder(
    cfg: LiveVoiceConfig,
    brain_starter: Option<VoiceBrainStarter>,
    telemetry: Option<VoiceTelemetrySink>,
    mut in_rx: mpsc::UnboundedReceiver<Value>,
    out_tx: mpsc::UnboundedSender<Value>,
) {
    ensure_rustls_provider();
    let cfg = Arc::new(cfg);
    // Keep idle pool timeout strictly below uvicorn's 5s HTTP/1.1 keep-alive window
    // so paused turns never write POST /v1/audio/speech onto a closed socket.
    let Ok(http) = live_http_builder().pool_idle_timeout(Duration::from_secs(3)).build() else {
        let _ = out_tx.send(json!({"type":"error","code":"http_unavailable"}));
        return;
    };

    let api_key = resolve_api_key_with_source(None, cfg.api_key_env.as_deref())
        .map(|(k, _)| k)
        .filter(|k| !k.is_empty());

    let mut state = match LiveSessionState::new(&cfg) {
        Ok(s) => s,
        Err(msg) => {
            let _ = out_tx.send(json!({
                "type": "error",
                "message": msg,
            }));
            return;
        }
    };

    let mut session_payload = json!({
        "id": state.session_id,
        "voice": state.visible_voice(),
        "sample_rate": state.output_sample_rate,
        "stt_enabled": cfg.stt_url.is_some(),
        "tts_enabled": cfg.tts_url.is_some(),
    });
    // Blind A/B: expose ONLY opaque arm_label (NEVER revealed_profile_id, voice slug, or model_ids!).
    if let Some((_, opaque, _)) = &state.blind_ab {
        session_payload["ab_arm_label"] = json!(opaque.arm_label);
        session_payload["ab_call_id"] = json!(opaque.call_id);
    }
    let _ = out_tx.send(json!({
        "type": "session.started",
        "session": session_payload,
    }));

    loop {
        let frame = tokio::select! {
            _ = async {
                if let Some(h) = state.active_task.as_mut() {
                    let _ = h.await;
                }
            }, if state.active_task.is_some() => {
                state.active_task = None;
                if let Some((orig_seq, cid_opt, pending_text)) = state.pending_completion.take() {
                    // Reject superseded or cancelled completions at drain time too!
                    if orig_seq != state.turn_seq {
                        if let Some(cid) = cid_opt.as_deref() {
                            state.record_completion_id(cid);
                        }
                        continue;
                    }
                    if let Some(cid) = cid_opt.as_deref()
                        && !state.record_completion_id(cid)
                    {
                        continue;
                    }
                    state
                        .push_history(
                            "user",
                            format!(
                                "[Delegated task completed; speak a brief, natural human takeaway if helpful — never read code or raw data]: {pending_text}"
                            ),
                        )
                        .await;
                    let t0 = telemetry.as_ref().map(|t| t.recorder.monotonic_ms()).unwrap_or(0);
                    let tid = format!("vt_{}", uuid::Uuid::new_v4().simple());
                    spawn_voice_brain_turn(
                        &mut state,
                        Arc::clone(&cfg),
                        http.clone(),
                        out_tx.clone(),
                        api_key.clone(),
                        Some(false),
                        telemetry.clone(),
                        MicVadStage::default(),
                        SttStage::default(),
                        t0,
                        tid,
                    );
                }
                continue;
            }
            maybe_frame = in_rx.recv() => {
                let Some(f) = maybe_frame else { break };
                f
            }
        };
        let ev_type = frame.get("type").and_then(Value::as_str).unwrap_or("");
        match ev_type {
            "session.update" => {
                match frame.pointer("/session/mode").and_then(Value::as_str) {
                    Some("studio.audio.v1") => {
                        state.cancel_active_speech(&out_tx, false);
                        studio::run(&cfg, api_key.as_deref(), in_rx, out_tx).await;
                        return;
                    }
                    Some("studio.voice.v2") => {
                        state.cancel_active_speech(&out_tx, false);
                        studio::run_v2(
                            &cfg,
                            api_key.as_deref(),
                            brain_starter,
                            frame.get("session"),
                            in_rx,
                            out_tx,
                        )
                        .await;
                        return;
                    }
                    _ => {}
                }
                if let Some(sess) = frame.get("session") {
                    if let Some(inst) = sess.get("instructions").and_then(Value::as_str)
                        && !inst.trim().is_empty()
                    {
                        state.instructions = inst.to_string();
                    }
                    if !state.blind_voice_locked
                        && let Some(v) = sess.get("voice").and_then(Value::as_str)
                        && is_safe_voice_id(v)
                    {
                        state.voice = v.to_string();
                    }
                    if let Some(del) = sess.get("delegation") {
                        if let Some(t) = del.get("type").and_then(Value::as_str) {
                            state.allow_delegation = t != "none" && t != "disabled";
                        }
                        if let Some(ack) = del.get("ack_filler").and_then(Value::as_bool) {
                            state.ack_filler = ack;
                        }
                    }
                    if let Some(sr) = sess
                        .get("sample_rate")
                        .or_else(|| sess.get("sampleRate"))
                        .and_then(Value::as_u64)
                        && (8_000..=48_000).contains(&sr)
                    {
                        state.output_sample_rate = sr as u32;
                    }
                    if let Some(isr) = sess
                        .get("input_sample_rate")
                        .or_else(|| sess.get("inputSampleRate"))
                        .and_then(Value::as_u64)
                        && (8_000..=48_000).contains(&isr)
                        && isr as u32 != state.input_sample_rate
                    {
                        state.input_sample_rate = isr as u32;
                        state.in_resampler = Resampler::new(state.input_sample_rate, VAD_SAMPLE_RATE);
                    }
                    if let Some(items) = sess.get("initial_items").and_then(Value::as_array) {
                        for item in items {
                            let role = item.get("role").and_then(Value::as_str).unwrap_or("user");
                            let txt = extract_content_text(item);
                            if !txt.trim().is_empty() {
                                state.push_history(role, txt).await;
                            }
                        }
                    }
                }
                let _ = out_tx.send(json!({
                    "type": "session.updated",
                    "session": {
                        "id": state.session_id,
                        "voice": state.visible_voice(),
                        "sample_rate": state.output_sample_rate,
                        "stt_enabled": cfg.stt_url.is_some(),
                        "tts_enabled": cfg.tts_url.is_some(),
                    }
                }));
            }
            "session.context.append" => {
                let channel = frame
                    .get("channel")
                    .and_then(Value::as_str)
                    .unwrap_or("commentary");
                let text = extract_content_text(&frame);
                if text.trim().is_empty() {
                    continue;
                }
                if channel == "speakable" {
                    state.push_history("user", text).await;
                    let t0 = telemetry.as_ref().map(|t| t.recorder.monotonic_ms()).unwrap_or(0);
                    let tid = format!("vt_{}", uuid::Uuid::new_v4().simple());
                    spawn_voice_brain_turn(
                        &mut state,
                        Arc::clone(&cfg),
                        http.clone(),
                        out_tx.clone(),
                        api_key.clone(),
                        None,
                        telemetry.clone(),
                        MicVadStage::default(),
                        SttStage::default(),
                        t0,
                        tid,
                    );
                } else {
                    // `commentary` silently updates session awareness — NEVER triggers TTS!
                    state
                        .push_history("system", format!("[Silent context update] {text}"))
                        .await;
                }
            }
            "delegation.context.append" => {
                let channel = frame
                    .get("channel")
                    .and_then(Value::as_str)
                    .unwrap_or("commentary");
                let text = extract_content_text(&frame);
                if text.trim().is_empty() {
                    continue;
                }
                if channel == "speakable" {
                    let cid_opt = frame
                        .get("completion_id")
                        .or_else(|| frame.get("delegation_item_id"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    if let Some(cid) = cid_opt.as_deref()
                        && state.has_seen_completion_id(cid)
                    {
                        continue;
                    }
                    // Bind delegation completions strictly to their server-issued originating `turn_seq`:
                    // unknown, evicted, or mismatched `delegation_item_id` MUST fail closed (stay silent)!
                    let Some(did) = frame
                        .get("delegation_item_id")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    else {
                        continue;
                    };
                    let origin_seq = match state.lookup_delegation_turn(did).await {
                        Some(bound_seq) if bound_seq == state.turn_seq => bound_seq,
                        _ => {
                            if let Some(cid) = cid_opt.as_deref() {
                                state.record_completion_id(cid);
                            }
                            continue;
                        }
                    };
                    // Queue ONE pending completion if speech (e.g., ack TTS) is currently playing,
                    // recording `completion_id` ONLY once accepted for speech (invalidated by any
                    // newer user turn or barge-in cancel!).
                    if state.is_speech_active() {
                        state.pending_completion = Some((origin_seq, cid_opt, text));
                    } else {
                        if let Some(cid) = cid_opt.as_deref() {
                            state.record_completion_id(cid);
                        }
                        state
                            .push_history(
                                "user",
                                format!(
                                    "[Delegated task completed; speak a brief, natural human takeaway if helpful — never read code or raw data]: {text}"
                                ),
                            )
                            .await;
                        let t0 = telemetry.as_ref().map(|t| t.recorder.monotonic_ms()).unwrap_or(0);
                        let tid = format!("vt_{}", uuid::Uuid::new_v4().simple());
                        spawn_voice_brain_turn(
                            &mut state,
                            Arc::clone(&cfg),
                            http.clone(),
                            out_tx.clone(),
                            api_key.clone(),
                            Some(false),
                            telemetry.clone(),
                            MicVadStage::default(),
                            SttStage::default(),
                            t0,
                            tid,
                        );
                    }
                } else {
                    state
                        .push_history("system", format!("[Delegation status] {text}"))
                        .await;
                }
            }
            "client.audio_telemetry" => {
                // Opt-in browser audio telemetry frame over `/v1/live` (RFC 0008 §4.1).
                if let Some(sink) = &telemetry
                    && sink.browser_audio_telemetry_opt_in
                {
                    sink.recorder
                        .record_client_audio_telemetry(
                            &sink.scope.principal_id,
                            &sink.scope.session_id,
                            &frame,
                        )
                        .await;
                }
            }
            "input_audio.append" => {
                let Some(stt_url) = cfg.stt_url.as_deref() else {
                    if !state.announced_missing_stt {
                        state.announced_missing_stt = true;
                        let _ = out_tx.send(json!({
                            "type": "error",
                            "message": "No live STT backend configured (set ALEX_LIVE_STT_URL to an OpenAI-compatible /v1/audio/transcriptions endpoint); text commentary/speakable turns remain active.",
                        }));
                    }
                    continue;
                };
                let Some(audio_b64) = frame.get("audio").and_then(Value::as_str) else {
                    continue;
                };
                let Ok(pcm_bytes) = B64.decode(audio_b64.as_bytes()) else {
                    continue;
                };
                let raw_samples = samples_from_le(&pcm_bytes);
                let mut resampled_16k = Vec::new();
                state.in_resampler.process_i16(&raw_samples, &mut resampled_16k);
                let assistant_speaking = state.is_speech_active();
                let decisions = match state
                    .gate
                    .evaluate_16k(&state.session_id, &resampled_16k, assistant_speaking)
                    .await
                {
                    Ok(ds) => ds,
                    Err(err) => {
                        let msg = if state.blind_ab.is_some() {
                            "audio gate rejected frame".to_string()
                        } else {
                            format!("audio gate failed closed: {err:#}")
                        };
                        let _ = out_tx.send(json!({
                            "type": "error",
                            "message": msg,
                        }));
                        continue;
                    }
                };

                // Replay resolved decisions in exact order (matching `CascadedAudioGate::speaking`)
                // so mixed sequences like `[SpeechEnd, FloorTake]` and `[SpeechStart, SpeechEnd]`
                // maintain identical utterance state while passive overrides never trigger barge-in
                // or enter the STT buffer.
                let chunk_is_passive = decisions.iter().any(|d| d.action.is_passive_override());
                let mut buffered_chunk = false;
                let mut barge_in_done = false;
                // (utterance PCM, server-side onset t0) pairs closed by `SpeechEnd` in this chunk.
                let mut completed_utts: Vec<(Vec<i16>, Option<u64>)> = Vec::new();

                for (idx, d) in decisions.iter().enumerate() {
                    // Emit opaque gate decision telemetry: when Blind A/B is active, omit
                    // tier, latency_us, model_id, and license_class so CPU vs GPU arms cannot
                    // be unblinded during the call!
                    if d.action != GateAction::Silence {
                        let ev = if let Some((_, opaque, _)) = &state.blind_ab {
                            json!({
                                "type": "gate.decision",
                                "action": d.action.as_str(),
                                "speech_prob": d.speech_prob,
                                "arm_label": opaque.arm_label,
                            })
                        } else {
                            json!({
                                "type": "gate.decision",
                                "tier": d.tier,
                                "action": d.action.as_str(),
                                "speech_prob": d.speech_prob,
                                "latency_us": d.latency_us,
                                "model_id": d.model_id,
                                "license_class": d.license_class.as_str(),
                            })
                        };
                        let _ = out_tx.send(ev);
                    }
                    if !chunk_is_passive && d.action.triggers_barge_in() {
                        // Server-side speech onset (mic_vad t0) is stamped once per accepted
                        // utterance, not on every onset-class decision.
                        if !state.utterance_accepted {
                            state.vad_speech_start_ms =
                                telemetry.as_ref().map(|t| t.recorder.monotonic_ms());
                        }
                        state.utterance_accepted = true;
                        if !barge_in_done {
                            barge_in_done = true;
                            if assistant_speaking {
                                state.last_barge_in_ms = Some(d.latency_us / 1000);
                            }
                            // True instant barge-in ONLY on SpeechStart/FloorTake/Act/Speak —
                            // Backchannel / IgnoreSideTalk / ListenPassively NEVER interrupt!
                            state.cancel_active_speech(&out_tx, true);
                        }
                        if !buffered_chunk {
                            let room =
                                MAX_STT_UTT_SAMPLES.saturating_sub(state.speech_buf_16k.len());
                            if room > 0 {
                                state.speech_buf_16k.extend_from_slice(
                                    &resampled_16k[..resampled_16k.len().min(room)],
                                );
                            }
                            buffered_chunk = true;
                        }
                    } else if d.action == GateAction::SpeechEnd {
                        let was_accepted = std::mem::take(&mut state.utterance_accepted);
                        let has_later_onset = !chunk_is_passive
                            && decisions[idx + 1..]
                                .iter()
                                .any(|later| later.action.triggers_barge_in());
                        if was_accepted && !chunk_is_passive && !buffered_chunk && !has_later_onset
                        {
                            let room =
                                MAX_STT_UTT_SAMPLES.saturating_sub(state.speech_buf_16k.len());
                            if room > 0 {
                                state.speech_buf_16k.extend_from_slice(
                                    &resampled_16k[..resampled_16k.len().min(room)],
                                );
                            }
                            buffered_chunk = true;
                        }
                        let utt = std::mem::take(&mut state.speech_buf_16k);
                        let utt_t0 = state.vad_speech_start_ms.take();
                        if was_accepted && !utt.is_empty() {
                            completed_utts.push((utt, utt_t0));
                        }
                    }
                }
                if !buffered_chunk && !chunk_is_passive && state.utterance_accepted {
                    let room = MAX_STT_UTT_SAMPLES.saturating_sub(state.speech_buf_16k.len());
                    if room > 0 {
                        state
                            .speech_buf_16k
                            .extend_from_slice(&resampled_16k[..resampled_16k.len().min(room)]);
                    }
                }
                for (utt, utt_t0) in completed_utts {
                    let audio_ms = ((utt.len() as u64) * 1000) / (VAD_SAMPLE_RATE as u64).max(1);
                    let now_mono = telemetry.as_ref().map(|t| t.recorder.monotonic_ms()).unwrap_or(0);
                    let t0 = utt_t0.unwrap_or(now_mono);
                    let stt_start_rel = now_mono.saturating_sub(t0);
                    let mic_vad_stage = MicVadStage {
                        start_ms: Some(0),
                        end_ms: Some(stt_start_rel),
                        measurement_source: Some("server".to_string()),
                        ..Default::default()
                    };
                    let tid = format!("vt_{}", uuid::Uuid::new_v4().simple());
                    let (stt_res, stt_http, stt_ms) = transcribe_utterance_stt_detailed(
                        &http,
                        stt_url,
                        &cfg,
                        &utt,
                        api_key.as_deref(),
                    )
                    .await;
                    let stt_end_rel = telemetry
                        .as_ref()
                        .map(|t| t.recorder.monotonic_ms().saturating_sub(t0))
                        .unwrap_or(stt_start_rel + stt_ms);
                    match stt_res {
                        Ok(transcript) if !transcript.is_empty() => {
                            let _ = out_tx.send(json!({
                                "type": "input_transcript.added",
                                "item": { "text": transcript },
                            }));
                            let _ = out_tx.send(json!({
                                "type": "turn.done",
                                "turn_id": tid,
                                "turn": { "role": "user", "transcript": transcript, "turn_id": tid },
                            }));
                            state.push_history("user", transcript).await;
                            let stt_stage = SttStage {
                                start_ms: Some(stt_start_rel),
                                end_ms: Some(stt_end_rel),
                                audio_ms: Some(audio_ms),
                                stt_ms: Some(stt_ms),
                                http_status: stt_http,
                                retries: Some(0),
                                empty_transcript: Some(false),
                                model_alias: Some(cfg.stt_model.clone()),
                            };
                            // If a later onset in the same batch already gave the user the floor
                            // (e.g. `[SpeechEnd, FloorTake]`), suppress the stale reply to the
                            // closed utterance while the user is actively speaking.
                            if !state.utterance_accepted {
                                spawn_voice_brain_turn(
                                    &mut state,
                                    Arc::clone(&cfg),
                                    http.clone(),
                                    out_tx.clone(),
                                    api_key.clone(),
                                    None,
                                    telemetry.clone(),
                                    mic_vad_stage,
                                    stt_stage,
                                    t0,
                                    tid,
                                );
                            }
                        }
                        Ok(_) => {
                            state.gate.record_false_trigger();
                            if let Some(sink) = &telemetry {
                                sink.recorder
                                    .record_voice_turn(VoiceTurnRecord {
                                        seq: 0,
                                        ts_ms: 0,
                                        turn_t0_monotonic_ms: t0,
                                        principal_id: sink.scope.principal_id.clone(),
                                        session_id: sink.scope.session_id.clone(),
                                        turn_id: tid,
                                        provenance: SpanProvenance::UserTurn,
                                        mic_vad: mic_vad_stage,
                                        stt: SttStage {
                                            start_ms: Some(stt_start_rel),
                                            end_ms: Some(stt_end_rel),
                                            audio_ms: Some(audio_ms),
                                            stt_ms: Some(stt_ms),
                                            http_status: stt_http,
                                            retries: Some(0),
                                            empty_transcript: Some(true),
                                            model_alias: Some(cfg.stt_model.clone()),
                                        },
                                        dataguard: DataGuardStage::default(),
                                        llm: LlmStage::default(),
                                        tts: TtsStage::default(),
                                        transport: TransportStage::default(),
                                    })
                                    .await;
                            }
                        }
                        Err(err) => {
                            if let Some(sink) = &telemetry {
                                let code = if stt_http.is_some() {
                                    "stt_http_error"
                                } else {
                                    "stt_transport_error"
                                };
                                sink.recorder
                                    .record_error(
                                        sink.scope.principal_id.clone(),
                                        sink.scope.session_id.clone(),
                                        Some(tid.clone()),
                                        SpanProvenance::UserTurn,
                                        "voice",
                                        code,
                                        stt_http,
                                        0,
                                        "",
                                    )
                                    .await;
                                sink.recorder
                                    .record_voice_turn(VoiceTurnRecord {
                                        seq: 0,
                                        ts_ms: 0,
                                        turn_t0_monotonic_ms: t0,
                                        principal_id: sink.scope.principal_id.clone(),
                                        session_id: sink.scope.session_id.clone(),
                                        turn_id: tid,
                                        provenance: SpanProvenance::UserTurn,
                                        mic_vad: mic_vad_stage,
                                        stt: SttStage {
                                            start_ms: Some(stt_start_rel),
                                            end_ms: Some(stt_end_rel),
                                            audio_ms: Some(audio_ms),
                                            stt_ms: Some(stt_ms),
                                            http_status: stt_http,
                                            retries: Some(0),
                                            empty_transcript: None,
                                            model_alias: Some(cfg.stt_model.clone()),
                                        },
                                        dataguard: DataGuardStage::default(),
                                        llm: LlmStage::default(),
                                        tts: TtsStage::default(),
                                        transport: TransportStage::default(),
                                    })
                                    .await;
                            }
                            let msg = if state.blind_ab.is_some() {
                                "stt backend error".to_string()
                            } else {
                                err
                            };
                            let _ = out_tx.send(json!({ "type": "error", "message": msg }));
                        }
                    }
                }
            }
            "ab.vote" => {
                if let Some((swapper, opaque, prof)) = &state.blind_ab {
                    if state.ab_vote_recorded {
                        let _ = out_tx.send(json!({
                            "type": "error",
                            "message": "blind A/B vote already recorded for this call",
                        }));
                        continue;
                    }
                    let Some(vote) = frame
                        .get("preference_vote")
                        .and_then(Value::as_str)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                    else {
                        let _ = out_tx.send(json!({
                            "type": "error",
                            "message": "missing or blank blind A/B preference_vote",
                        }));
                        continue;
                    };
                    if !swapper.is_valid_vote_for_config(&vote) {
                        let _ = out_tx.send(json!({
                            "type": "error",
                            "message": "invalid blind A/B preference_vote for configured arms",
                        }));
                        continue;
                    }
                    // Strictly server-measured telemetry (never trust client-supplied counters or ttft_ms!).
                    let raw_ttft = state.last_ttft_ms.load(std::sync::atomic::Ordering::Relaxed);
                    let ttft_ms = (raw_ttft > 0).then_some(raw_ttft);
                    let rec = swapper.build_receipt(
                        opaque,
                        prof,
                        ttft_ms,
                        state.last_barge_in_ms,
                        state.gate.false_trigger_count(),
                        Some(vote),
                    );
                    match swapper.record_receipt(&rec) {
                        Ok(()) => {
                            state.ab_vote_recorded = true;
                            let _ = out_tx.send(json!({
                                "type": "ab.vote.recorded",
                                "arm_label": opaque.arm_label,
                                "call_id": opaque.call_id,
                            }));
                        }
                        Err(_) => {
                            let _ = out_tx.send(json!({
                                "type": "error",
                                "message": "failed to persist blind A/B vote",
                            }));
                        }
                    }
                }
            }
            "input_audio.commit" => {
                if let Some(stt_url) = cfg.stt_url.as_deref()
                    && !state.speech_buf_16k.is_empty()
                {
                    let utt = std::mem::take(&mut state.speech_buf_16k);
                    let audio_ms = ((utt.len() as u64) * 1000) / (VAD_SAMPLE_RATE as u64).max(1);
                    let now_mono = telemetry.as_ref().map(|t| t.recorder.monotonic_ms()).unwrap_or(0);
                    let t0 = state.vad_speech_start_ms.take().unwrap_or(now_mono);
                    let stt_start_rel = now_mono.saturating_sub(t0);
                    let mic_vad_stage = MicVadStage {
                        start_ms: Some(0),
                        end_ms: Some(stt_start_rel),
                        measurement_source: Some("server".to_string()),
                        ..Default::default()
                    };
                    let tid = format!("vt_{}", uuid::Uuid::new_v4().simple());
                    let (stt_res, stt_http, stt_ms) = transcribe_utterance_stt_detailed(
                        &http,
                        stt_url,
                        &cfg,
                        &utt,
                        api_key.as_deref(),
                    )
                    .await;
                    let stt_end_rel = telemetry
                        .as_ref()
                        .map(|t| t.recorder.monotonic_ms().saturating_sub(t0))
                        .unwrap_or(stt_start_rel + stt_ms);
                    match stt_res {
                        Ok(transcript) if !transcript.is_empty() => {
                            let _ = out_tx.send(json!({
                                "type": "input_transcript.added",
                                "item": { "text": transcript },
                            }));
                            let _ = out_tx.send(json!({
                                "type": "turn.done",
                                "turn_id": tid,
                                "turn": { "role": "user", "transcript": transcript, "turn_id": tid },
                            }));
                            state.push_history("user", transcript).await;
                            let stt_stage = SttStage {
                                start_ms: Some(stt_start_rel),
                                end_ms: Some(stt_end_rel),
                                audio_ms: Some(audio_ms),
                                stt_ms: Some(stt_ms),
                                http_status: stt_http,
                                retries: Some(0),
                                empty_transcript: Some(false),
                                model_alias: Some(cfg.stt_model.clone()),
                            };
                            spawn_voice_brain_turn(
                                &mut state,
                                Arc::clone(&cfg),
                                http.clone(),
                                out_tx.clone(),
                                api_key.clone(),
                                None,
                                telemetry.clone(),
                                mic_vad_stage,
                                stt_stage,
                                t0,
                                tid,
                            );
                        }
                        Ok(_) => {
                            if let Some(sink) = &telemetry {
                                sink.recorder
                                    .record_voice_turn(VoiceTurnRecord {
                                        seq: 0,
                                        ts_ms: 0,
                                        turn_t0_monotonic_ms: t0,
                                        principal_id: sink.scope.principal_id.clone(),
                                        session_id: sink.scope.session_id.clone(),
                                        turn_id: tid,
                                        provenance: SpanProvenance::UserTurn,
                                        mic_vad: mic_vad_stage,
                                        stt: SttStage {
                                            start_ms: Some(stt_start_rel),
                                            end_ms: Some(stt_end_rel),
                                            audio_ms: Some(audio_ms),
                                            stt_ms: Some(stt_ms),
                                            http_status: stt_http,
                                            retries: Some(0),
                                            empty_transcript: Some(true),
                                            model_alias: Some(cfg.stt_model.clone()),
                                        },
                                        dataguard: DataGuardStage::default(),
                                        llm: LlmStage::default(),
                                        tts: TtsStage::default(),
                                        transport: TransportStage::default(),
                                    })
                                    .await;
                            }
                        }
                        Err(err) => {
                            if let Some(sink) = &telemetry {
                                let code = if stt_http.is_some() {
                                    "stt_http_error"
                                } else {
                                    "stt_transport_error"
                                };
                                sink.recorder
                                    .record_error(
                                        sink.scope.principal_id.clone(),
                                        sink.scope.session_id.clone(),
                                        Some(tid.clone()),
                                        SpanProvenance::UserTurn,
                                        "voice",
                                        code,
                                        stt_http,
                                        0,
                                        "",
                                    )
                                    .await;
                                sink.recorder
                                    .record_voice_turn(VoiceTurnRecord {
                                        seq: 0,
                                        ts_ms: 0,
                                        turn_t0_monotonic_ms: t0,
                                        principal_id: sink.scope.principal_id.clone(),
                                        session_id: sink.scope.session_id.clone(),
                                        turn_id: tid,
                                        provenance: SpanProvenance::UserTurn,
                                        mic_vad: mic_vad_stage,
                                        stt: SttStage {
                                            start_ms: Some(stt_start_rel),
                                            end_ms: Some(stt_end_rel),
                                            audio_ms: Some(audio_ms),
                                            stt_ms: Some(stt_ms),
                                            http_status: stt_http,
                                            retries: Some(0),
                                            empty_transcript: None,
                                            model_alias: Some(cfg.stt_model.clone()),
                                        },
                                        dataguard: DataGuardStage::default(),
                                        llm: LlmStage::default(),
                                        tts: TtsStage::default(),
                                        transport: TransportStage::default(),
                                    })
                                    .await;
                            }
                            let msg = if state.blind_ab.is_some() {
                                "stt backend error".to_string()
                            } else {
                                err
                            };
                            let _ = out_tx.send(json!({ "type": "error", "message": msg }));
                        }
                    }
                }
            }
            "input_audio.interrupt" | "response.cancel" => {
                state.cancel_active_speech(&out_tx, true);
            }
            "session.close" => {
                state.cancel_active_speech(&out_tx, false);
                break;
            }
            _ => {}
        }
    }

    state.cancel_active_speech(&out_tx, false);
}

/// Upgrade an HTTP request on `/v1/live` to a FramelessBidi WebSocket session.
pub async fn serve_live_voice_websocket<S>(cfg: LiveVoiceConfig, stream: S, sec_ws_key: &str)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    serve_live_voice_websocket_with_brain_and_recorder(cfg, None, None, stream, sec_ws_key).await;
}

#[allow(dead_code)]
pub(crate) async fn serve_live_voice_websocket_with_brain<S>(
    cfg: LiveVoiceConfig,
    brain_starter: Option<VoiceBrainStarter>,
    stream: S,
    sec_ws_key: &str,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    serve_live_voice_websocket_with_brain_and_recorder(
        cfg,
        brain_starter,
        None,
        stream,
        sec_ws_key,
    )
    .await;
}

pub async fn serve_live_voice_websocket_with_recorder<S>(
    cfg: LiveVoiceConfig,
    telemetry: Option<VoiceTelemetrySink>,
    stream: S,
    sec_ws_key: &str,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    serve_live_voice_websocket_with_brain_and_recorder(cfg, None, telemetry, stream, sec_ws_key)
        .await;
}

pub(crate) async fn serve_live_voice_websocket_with_brain_and_recorder<S>(
    cfg: LiveVoiceConfig,
    brain_starter: Option<VoiceBrainStarter>,
    telemetry: Option<VoiceTelemetrySink>,
    mut stream: S,
    sec_ws_key: &str,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let accept = ws_accept_key(sec_ws_key);
    let handshake = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    if stream.write_all(handshake.as_bytes()).await.is_err() {
        return;
    }
    let _ = stream.flush().await;
    let ws = WebSocketStream::from_raw_socket(stream, WsRole::Server, None).await;
    let (mut ws_tx, mut ws_rx) = ws.split();

    let (in_tx, in_rx) = mpsc::unbounded_channel::<Value>();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Value>();

    let engine_task = tokio::spawn(run_live_voice_session_with_brain_and_recorder(
        cfg,
        brain_starter,
        telemetry,
        in_rx,
        out_tx,
    ));
    let writer_task = tokio::spawn(async move {
        while let Some(ev) = out_rx.recv().await {
            if let Ok(text) = serde_json::to_string(&ev)
                && ws_tx.send(WsMessage::Text(text.into())).await.is_err()
            {
                break;
            }
        }
        let _ = ws_tx.close().await;
    });

    while let Some(Ok(frame)) = ws_rx.next().await {
        match frame {
            WsMessage::Text(txt) => {
                if let Ok(val) = serde_json::from_str::<Value>(&txt) {
                    let is_close = val.get("type").and_then(Value::as_str) == Some("session.close");
                    let _ = in_tx.send(val);
                    if is_close {
                        break;
                    }
                }
            }
            WsMessage::Close(_) => break,
            _ => {}
        }
    }

    let _ = in_tx.send(json!({ "type": "session.close" }));
    drop(in_tx);
    let _ = engine_task.await;
    writer_task.abort();
}

/// RFC 6455 Sec-WebSocket-Accept key computation (uses tungstenite's standard SHA-1 helper).
fn ws_accept_key(sec_ws_key: &str) -> String {
    tokio_tungstenite::tungstenite::handshake::derive_accept_key(sec_ws_key.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    pub(super) async fn spawn_mock_http_server(
        handler: impl Fn(String, Vec<u8>) -> (u16, &'static str, Vec<u8>) + Send + Sync + 'static,
    ) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = Arc::new(handler);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let h = Arc::clone(&handler);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end = loop {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break p;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let content_len: usize = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    let mut body = buf[header_end + 4..].to_vec();
                    while body.len() < content_len {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&tmp[..n]);
                    }
                    let (code, ctype, resp_body) = h(head, body);
                    let resp_head = format!(
                        "HTTP/1.1 {code} OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = sock.write_all(resp_head.as_bytes()).await;
                    let _ = sock.write_all(&resp_body).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        format!("http://{addr}")
    }

    #[test]
    fn drama3_payload_matches_lab_job_56_contract_and_filters_unspeakable() {
        let vref = LoadedVoiceRef {
            wav_b64: "UklGRg==".into(),
            transcript: "Oi, tudo certo por aqui.".into(),
        };
        let body = build_drama3_payload("Tudo ótimo!", Some(&vref));
        assert_eq!(body["temperature"], 1.0);
        assert_eq!(body["top_p"], 0.9);
        assert_eq!(body["top_k"], 30);
        assert_eq!(body["stream"], false);
        assert_eq!(body["response_format"], "wav");
        assert_eq!(body["references"][0]["data"], "UklGRg==");
        assert_eq!(body["references"][0]["media_type"], "audio/wav");
        assert!(!body["references"][0]["data"].as_str().unwrap().starts_with("data:"));

        assert!(looks_unspeakable_raw_output("```rust\nfn main() {}\n```"));
        assert!(looks_unspeakable_raw_output("{\"status\":\"ok\"}"));
        assert!(!looks_unspeakable_raw_output("All set — your tests are green."));
        assert!(is_safe_voice_id("alex-ptbr"));
        assert!(!is_safe_voice_id("../etc/passwd"));
    }

    #[test]
    fn voice_call_register_never_overwritten_by_soul_and_normalizes_shorthand() {
        let composed = compose_voice_call_mouth_prompt(
            "You are a WhatsApp text assistant. Feel free to write vc and **bold** bullets.",
            Some("Speak warmly in short spoken phrases for telephony callers."),
        );
        assert!(composed.starts_with(VOICE_CALL_CHANNEL_REGISTER));
        assert!(composed.contains("channel=voice_call"));
        assert!(composed.contains("Speak warmly in short spoken phrases"));
        assert!(composed.contains("WhatsApp text assistant"));

        // Confined persona loader loads `.alex/prompts/voice-system-sip.md` inside workspace
        // and refuses traversal outside workspace.
        let tmp = std::env::temp_dir().join(format!("alv-persona-{}", uuid::Uuid::new_v4().simple()));
        let prompt_dir = tmp.join(".alex/prompts");
        std::fs::create_dir_all(&prompt_dir).unwrap();
        std::fs::write(prompt_dir.join("voice-system-sip.md"), "Custom organ voice persona.").unwrap();
        let loaded = load_confined_voice_persona_prompt(&tmp, None);
        assert_eq!(loaded.as_deref(), Some("Custom organ voice persona."));

        // Symlink escaping workspace/.alex OR pointing into alex_dir/runtime MUST be rejected!
        #[cfg(unix)]
        {
            let outside = std::env::temp_dir().join(format!("alv-outside-{}.md", uuid::Uuid::new_v4().simple()));
            std::fs::write(&outside, "ESCAPED_SECRET_PROMPT").unwrap();
            let escape_ws = std::env::temp_dir().join(format!("alv-esc-ws-{}", uuid::Uuid::new_v4().simple()));
            let alex_dir = std::env::temp_dir().join(format!("alv-alex-dir-{}", uuid::Uuid::new_v4().simple()));
            std::fs::create_dir_all(escape_ws.join(".alex")).unwrap();
            std::fs::create_dir_all(alex_dir.join("runtime")).unwrap();
            std::fs::create_dir_all(alex_dir.join("repo")).unwrap();
            let runtime_secret = alex_dir.join("runtime/secret.md");
            std::fs::write(&runtime_secret, "RUNTIME_TOKEN_SECRET").unwrap();
            std::os::unix::fs::symlink(&outside, escape_ws.join(".alex/voice-persona.md")).unwrap();
            assert_eq!(
                load_confined_voice_persona_prompt(&escape_ws, Some(&alex_dir)),
                None,
                "symlink escaping workspace/.alex must be rejected"
            );
            let _ = std::fs::remove_file(escape_ws.join(".alex/voice-persona.md"));
            std::os::unix::fs::symlink(&runtime_secret, escape_ws.join(".alex/voice-persona.md")).unwrap();
            assert_eq!(
                load_confined_voice_persona_prompt(&escape_ws, Some(&alex_dir)),
                None,
                "symlink targeting alex_dir/runtime must be rejected (only workspace/.alex and alex_dir/repo allowed)"
            );
            // Root-level symlink (workspace/.alex -> alex_dir/runtime) MUST ALSO be rejected!
            let root_sym_ws = std::env::temp_dir().join(format!("alv-rootsym-{}", uuid::Uuid::new_v4().simple()));
            std::fs::create_dir_all(&root_sym_ws).unwrap();
            std::fs::write(alex_dir.join("runtime/voice-persona.md"), "ROOT_SYMLINK_LEAK").unwrap();
            std::os::unix::fs::symlink(alex_dir.join("runtime"), root_sym_ws.join(".alex")).unwrap();
            assert_eq!(
                load_confined_voice_persona_prompt(&root_sym_ws, Some(&alex_dir)),
                None,
                "symlinked .alex root resolving into alex_dir/runtime MUST be rejected"
            );
            let _ = std::fs::remove_dir_all(&root_sym_ws);
            let _ = std::fs::remove_dir_all(&escape_ws);
            let _ = std::fs::remove_dir_all(&alex_dir);
            let _ = std::fs::remove_file(&outside);
        }
        let _ = std::fs::remove_dir_all(&tmp);

        // Deterministic SpokenText normalizer expands PT-BR & EN shorthand, strips single, double,
        // 6-backtick & post-escaped-backtick inline code spans, adjacent URLs, fences, markdown & emojis!
        let normalized = normalize_spoken_text_for_tts(
            "## Olá!\n- Oi vc, tb quero confirmar pq blz! Veja [os detalhes](https://example.com/a) ou Link:https://example.org/x.\n\
             Veja \\` e `npm test` ou ``cargo test`` ou ``````secret_cmd`````` no disco de 1 TB (ou 2 tb).\n\
             Temperatura -3,5 °C, fila +3, ticket #123, >5 min.\n\
             Olá😊mundo!\n```json\n{\"secret\":1}\n```\nthx pls!",
        );
        assert!(!normalized.contains("cargo test"), "double-backtick inline code must be stripped: {normalized}");
        assert!(!normalized.contains("secret_cmd"), "6-backtick inline code must be stripped: {normalized}");
        assert!(normalized.contains("você"), "vc must expand: {normalized}");
        assert!(normalized.contains("também"), "tb must expand: {normalized}");
        assert!(normalized.contains("porque"), "pq must expand: {normalized}");
        assert!(normalized.contains("beleza"), "blz must expand: {normalized}");
        assert!(normalized.contains("os detalhes"), "md link label preserved: {normalized}");
        assert!(!normalized.contains("https://"), "adjacent URLs must be stripped: {normalized}");
        assert!(!normalized.contains("npm test"), "inline code spans must be stripped: {normalized}");
        assert!(normalized.contains("1 TB") && normalized.contains("2 tb"), "TB units must not become Também: {normalized}");
        assert!(!normalized.contains("```"), "code fences must be stripped: {normalized}");
        assert!(!normalized.contains("secret"), "fenced code content must be stripped: {normalized}");
        assert!(normalized.contains("-3,5 °C") && normalized.contains("+3") && normalized.contains("#123") && normalized.contains(">5"));
        assert!(normalized.contains("Olá mundo!"));
        assert!(normalized.contains("thanks") && normalized.contains("please"));
        // Must NOT corrupt words that merely contain `vc` or `tb` as substrings (e.g. `advc` or `chatbot`).
        assert_eq!(normalize_spoken_text_for_tts("O chatbot funciona."), "O chatbot funciona.");
    }

    #[tokio::test]
    async fn live_voice_session_enforces_conscious_speech_inline_drama3_and_silent_commentary() {
        let tmp = std::env::temp_dir().join(format!("alv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        // Write a tiny valid lossless 44.1 kHz WAV reference + verbatim transcript.
        let ref_samples: Vec<i16> = (0..441).map(|i| ((i as f32 * 0.1).sin() * 4000.0) as i16).collect();
        let ref_wav = encode_mono_wav_16bit(&ref_samples, 44_100);
        std::fs::write(tmp.join("alex-ptbr.wav"), &ref_wav).unwrap();
        std::fs::write(tmp.join("alex-ptbr.txt"), "Oi! Tudo certo por aqui.").unwrap();

        let tts_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let tts_hits_srv = Arc::clone(&tts_hits);
        let saw_inline_ref = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_inline_ref_srv = Arc::clone(&saw_inline_ref);
        let mock_wav = encode_mono_wav_16bit(&vec![1200i16; 4410], 44_100); // 100 ms @ 44.1 kHz
        let mock_wav_c = mock_wav.clone();

        let mock_url = spawn_mock_http_server(move |head, body| {
            let body_val: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
            if head.starts_with("POST /v1/audio/speech") {
                tts_hits_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let ok_params = body_val["temperature"] == 1.0
                    && body_val["top_p"] == 0.9
                    && body_val["top_k"] == 30
                    && body_val["stream"] == false
                    && body_val["response_format"] == "wav"
                    && body_val["references"][0]["media_type"] == "audio/wav"
                    && !body_val["references"][0]["data"]
                        .as_str()
                        .unwrap_or("")
                        .starts_with("data:");
                if ok_params {
                    saw_inline_ref_srv.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                (200, "audio/wav", mock_wav_c.clone())
            } else {
                // Conscious LLM returns `speak` tool call.
                let reply = json!({
                    "id": "cmpl_live_1",
                    "object": "chat.completion",
                    "choices": [{
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": null,
                            "tool_calls": [{
                                "id": "call_speak_1",
                                "type": "function",
                                "function": {
                                    "name": "speak",
                                    "arguments": "{\"text\":\"Tudo certo por aqui!\",\"expression\":\"warm\"}"
                                }
                            }]
                        },
                        "finish_reason": "tool_calls"
                    }]
                });
                (200, "application/json", serde_json::to_vec(&reply).unwrap())
            }
        })
        .await;

        let cfg = LiveVoiceConfig {
            llm_base_url: format!("{mock_url}/v1"),
            llm_model: "alex-voice".into(),
            api_key_env: None,
            allow_unauthenticated: true,
            tts_url: Some(format!("{mock_url}/v1/audio/speech")),
            stt_url: None,
            stt_model: "whisper-1".into(),
            voice_dir: Some(tmp.clone()),
            output_sample_rate: 24_000,
            audio_gate_profile: None,
            audio_gate_policy: ModelLicensePolicy::default(),
            blind_ab_config_path: None,
            blind_ab_log_path: None,
            voice_persona_prompt: None,
            voice_profile: None,
        };

        let (in_tx, in_rx) = mpsc::unbounded_channel();
        let (out_tx, mut out_rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(run_live_voice_session(cfg, in_rx, out_tx));

        // 1. session.started arrives first.
        let started = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(started["type"], "session.started");

        // 2. session.update forwards voice=alex-ptbr cleanly.
        in_tx
            .send(json!({
                "type": "session.update",
                "session": { "voice": "alex-ptbr", "instructions": "Be brief." }
            }))
            .unwrap();
        let updated = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(updated["type"], "session.updated");
        assert_eq!(updated["session"]["voice"], "alex-ptbr");

        // 3. `commentary` channel MUST remain 100% silent (0 TTS calls, 0 unsolicited frames)!
        in_tx
            .send(json!({
                "type": "session.context.append",
                "channel": "commentary",
                "content": [{ "type": "input_text", "text": "User opened a JSON file." }]
            }))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(tts_hits.load(std::sync::atomic::Ordering::SeqCst), 0);

        // 4. `speakable` channel triggers conscious `speak` -> Drama 3 44.1kHz -> resampled 24kHz PCM16!
        in_tx
            .send(json!({
                "type": "session.context.append",
                "channel": "speakable",
                "content": [{ "type": "input_text", "text": "Oi Alex, tudo bem?" }]
            }))
            .unwrap();

        let mut saw_transcript = false;
        let mut saw_audio_24k = false;
        let mut saw_turn_done = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline && !saw_turn_done {
            let ev = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
                .await
                .unwrap()
                .unwrap();
            match ev["type"].as_str() {
                Some("output_transcript.added") => {
                    assert_eq!(ev["item"]["text"], "Tudo certo por aqui!");
                    saw_transcript = true;
                }
                Some("output_audio.delta") => {
                    assert_eq!(ev["sample_rate"], 24_000);
                    assert!(!ev["audio"].as_str().unwrap_or("").is_empty());
                    saw_audio_24k = true;
                }
                Some("turn.done") => {
                    assert_eq!(ev["turn"]["role"], "assistant");
                    saw_turn_done = true;
                }
                _ => {}
            }
        }

        assert!(saw_transcript && saw_audio_24k && saw_turn_done);
        assert!(saw_inline_ref.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(tts_hits.load(std::sync::atomic::Ordering::SeqCst), 1);

        let _ = in_tx.send(json!({ "type": "session.close" }));
        let _ = task.await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn live_voice_websocket_upgrade_speaks_frameless_bidi() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 2048];
            let head_end = loop {
                let n = sock.read(&mut tmp).await.unwrap();
                buf.extend_from_slice(&tmp[..n]);
                if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break p;
                }
            };
            let head = String::from_utf8_lossy(&buf[..head_end]);
            let key = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("sec-websocket-key").then(|| v.trim().to_string())
                })
                .unwrap();
            let cfg = LiveVoiceConfig {
                llm_base_url: "http://127.0.0.1:9/v1".into(),
                llm_model: "alex-voice".into(),
                api_key_env: None,
                allow_unauthenticated: true,
                tts_url: None,
                stt_url: None,
                stt_model: "whisper-1".into(),
                voice_dir: None,
                output_sample_rate: 24_000,
                audio_gate_profile: None,
                audio_gate_policy: ModelLicensePolicy::default(),
                blind_ab_config_path: None,
                blind_ab_log_path: None,
                voice_persona_prompt: None,
                voice_profile: None,
            };
            serve_live_voice_websocket(cfg, sock, &key).await;
        });

        let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/v1/live"))
            .await
            .unwrap();
        let first = tokio::time::timeout(Duration::from_secs(3), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let v1: Value = serde_json::from_str(first.to_text().unwrap()).unwrap();
        assert_eq!(v1["type"], "session.started");

        ws.send(WsMessage::Text(
            json!({ "type": "session.update", "session": { "voice": "alex-es" } })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let second = tokio::time::timeout(Duration::from_secs(3), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let v2: Value = serde_json::from_str(second.to_text().unwrap()).unwrap();
        assert_eq!(v2["type"], "session.updated");
        assert_eq!(v2["session"]["voice"], "alex-es");

        ws.send(WsMessage::Text(json!({ "type": "session.close" }).to_string().into()))
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(3), srv).await;
    }

    #[test]
    fn voice_decision_payload_disables_thinking_with_headroom() {
        let cfg = LiveVoiceConfig {
            llm_base_url: "http://127.0.0.1:8000/v1".into(),
            llm_model: "alex".into(),
            api_key_env: None,
            allow_unauthenticated: true,
            tts_url: None,
            stt_url: None,
            stt_model: "whisper-1".into(),
            voice_dir: None,
            output_sample_rate: 24_000,
            audio_gate_profile: None,
            audio_gate_policy: ModelLicensePolicy::default(),
            blind_ab_config_path: None,
            blind_ab_log_path: None,
            voice_persona_prompt: None,
            voice_profile: None,
        };
        let payload = build_voice_decision_payload(
            &cfg,
            vec![json!({ "role": "user", "content": "Hello" })],
            true,
        );
        assert_eq!(payload["max_tokens"], 384);
        assert_eq!(payload["chat_template_kwargs"]["enable_thinking"], false);
        assert_eq!(payload["tool_choice"], "auto");
        assert_eq!(payload["stream"], false);
    }

    #[tokio::test]
    async fn drama3_tts_retries_once_on_dropped_connection_and_sanitizes_errors() {
        ensure_rustls_provider();
        let wav_ok = encode_mono_wav_16bit(&vec![1200i16; 882], 44_100);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let wav_bg = wav_ok.clone();

        let srv = tokio::spawn(async move {
            for idx in 0..2 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                hits_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                if idx == 0 {
                    // Simulate uvicorn closing an idle keep-alive socket abruptly before responding.
                    drop(sock);
                } else {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: audio/wav\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        wav_bg.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(&wav_bg).await;
                }
            }
        });

        let http = reqwest::Client::builder()
            .pool_idle_timeout(Duration::from_secs(3))
            .build()
            .unwrap();
        let url = format!("http://{addr}/v1/audio/speech");
        let (pcm, rate) = synthesize_drama3_pcm(&http, &url, "Hello again.", None, 24_000)
            .await
            .expect("retry after stale socket drop should succeed");
        assert_eq!(rate, 24_000);
        assert!(!pcm.is_empty());
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);
        let _ = srv.await;

        // Now hit a dead port and confirm the error message NEVER leaks internal URL/host/port.
        let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);
        let dead_url = format!("http://{dead_addr}/v1/audio/speech");
        let err = synthesize_drama3_pcm(&http, &dead_url, "Hello.", None, 24_000)
            .await
            .expect_err("closed port must fail");
        assert!(
            !err.contains("127.0.0.1") && !err.contains("http://") && !err.contains(&dead_addr.port().to_string()),
            "sanitized error must not leak internal URL/host/port: {err}"
        );
    }

    #[tokio::test]
    async fn voice_brain_emits_expression_updated_and_applies_drama3_tag() {
        ensure_rustls_provider();
        let tools = build_voice_tools(false);
        let enum_vals = tools[0]["function"]["parameters"]["properties"]["expression"]["enum"]
            .as_array()
            .expect("speak.expression must expose canonical closed enum");
        assert_eq!(enum_vals.len(), 7);
        assert!(enum_vals.iter().any(|v| v == "pleased"));
        assert!(enum_vals.iter().any(|v| v == "delighted"));

        let wav_ok = encode_mono_wav_16bit(&vec![900i16; 882], 44_100);
        let tts_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tts_addr = tts_listener.local_addr().unwrap();
        let seen_tts_input = Arc::new(Mutex::new(String::new()));
        let seen_bg = Arc::clone(&seen_tts_input);
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = tts_listener.accept().await {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if let Some((_, body)) = req.split_once("\r\n\r\n")
                    && let Ok(v) = serde_json::from_str::<Value>(body)
                    && let Some(inp) = v.get("input").and_then(Value::as_str)
                {
                    *seen_bg.lock().await = inp.to_string();
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: audio/wav\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    wav_ok.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(&wav_ok).await;
            }
        });

        let http = reqwest::Client::new();
        let cfg = LiveVoiceConfig {
            llm_base_url: "http://127.0.0.1:9/v1".into(),
            llm_model: "alex".into(),
            api_key_env: None,
            allow_unauthenticated: true,
            tts_url: Some(format!("http://{tts_addr}/v1/audio/speech")),
            stt_url: None,
            stt_model: "whisper-1".into(),
            voice_dir: None,
            output_sample_rate: 24_000,
            audio_gate_profile: None,
            audio_gate_policy: ModelLicensePolicy::default(),
            blind_ab_config_path: None,
            blind_ab_log_path: None,
            voice_persona_prompt: None,
            voice_profile: None,
        };
        let (out_tx, mut out_rx) = mpsc::unbounded_channel();
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        let ttft_slot = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let (_, done_ev) = speak_and_emit(
            &http,
            &cfg,
            None,
            "Everything is ready whenever you are.",
            Some(Expression::Pleased),
            Some(0.8),
            24_000,
            &out_tx,
            &cancel_rx,
            false,
            &ttft_slot,
            std::time::Instant::now(),
            None,
            None,
        )
        .await;
        if let Some(ev) = done_ev {
            let _ = out_tx.send(ev);
        }
        drop(out_tx);

        let mut saw_expr = false;
        let mut saw_clean_transcript = false;
        while let Some(ev) = out_rx.recv().await {
            if ev["type"] == "expression.updated" {
                assert_eq!(ev["expression"], "pleased");
                assert_eq!(ev["intensity"], 0.8);
                assert_eq!(ev["source"], "voice");
                saw_expr = true;
            } else if ev["type"] == "output_transcript.added" {
                assert_eq!(ev["item"]["text"], "Everything is ready whenever you are.");
                saw_clean_transcript = true;
            }
        }
        assert!(saw_expr && saw_clean_transcript);
        assert_eq!(
            seen_tts_input.lock().await.as_str(),
            "(warm) Everything is ready whenever you are."
        );
    }

    #[tokio::test]
    async fn live_voice_records_tts_http_status_and_gates_opt_in_client_audio_telemetry() {
        let llm_origin = spawn_mock_http_server(|head, _body| {
            if head.starts_with("POST /v1/chat/completions ") {
                let resp = json!({
                    "choices": [{
                        "message": {
                            "role": "assistant",
                            "content": null,
                            "tool_calls": [{
                                "id": "c1",
                                "type": "function",
                                "function": {
                                    "name": "speak",
                                    "arguments": "{\"text\":\"Olá, tudo certo.\"}"
                                }
                            }]
                        }
                    }]
                });
                return (200, "application/json", serde_json::to_vec(&resp).unwrap());
            }
            if head.starts_with("POST /v1/audio/speech ") {
                return (503, "application/json", br#"{"error":"tts busy"}"#.to_vec());
            }
            (404, "text/plain", b"nope".to_vec())
        })
        .await;

        let recorder = Arc::new(FlightRecorder::new("binsha123456"));
        let scope = SessionScope::owner("owner-voice", "sess-voice-1");
        let mut sub = recorder.subscribe();

        // 1. opt_in = false -> client.audio_telemetry MUST be ignored silently!
        let cfg = LiveVoiceConfig {
            llm_base_url: format!("{llm_origin}/v1"),
            llm_model: "fixture".into(),
            api_key_env: None,
            allow_unauthenticated: true,
            tts_url: Some(format!("{llm_origin}/v1/audio/speech")),
            stt_url: None,
            stt_model: "whisper-1".into(),
            voice_dir: None,
            output_sample_rate: 24_000,
            voice_persona_prompt: None,
            voice_profile: None,
            audio_gate_profile: None,
            audio_gate_policy: ModelLicensePolicy::default(),
            blind_ab_config_path: None,
            blind_ab_log_path: None,
        };
        let (in_tx, in_rx) = mpsc::unbounded_channel();
        let (out_tx, mut out_rx) = mpsc::unbounded_channel();
        let task_off = tokio::spawn(run_live_voice_session_with_recorder(
            cfg.clone(),
            Some(VoiceTelemetrySink {
                recorder: Arc::clone(&recorder),
                scope: scope.clone(),
                browser_audio_telemetry_opt_in: false,
            }),
            in_rx,
            out_tx,
        ));
        let _ = out_rx.recv().await;
        in_tx
            .send(json!({
                "type": "client.audio_telemetry",
                "client_seq": 1,
                "playback_underruns": 5
            }))
            .unwrap();
        in_tx.send(json!({"type": "session.close"})).unwrap();
        task_off.await.unwrap();
        let snap_off = recorder.scoped_snapshot(&scope, 5).await.unwrap();
        assert_eq!(snap_off["client_audio"].as_array().unwrap().len(), 0);

        // 2. opt_in = true -> records voice turn with real tts.http_status=503 AND ingests client.audio_telemetry -> fault.late!
        let (in_tx2, in_rx2) = mpsc::unbounded_channel();
        let (out_tx2, mut out_rx2) = mpsc::unbounded_channel();
        let task_on = tokio::spawn(run_live_voice_session_with_recorder(
            cfg,
            Some(VoiceTelemetrySink {
                recorder: Arc::clone(&recorder),
                scope: scope.clone(),
                browser_audio_telemetry_opt_in: true,
            }),
            in_rx2,
            out_tx2,
        ));
        let _ = out_rx2.recv().await;
        in_tx2
            .send(json!({
                "type": "session.context.append",
                "channel": "speakable",
                "content": [{ "type": "input_text", "text": "oi" }]
            }))
            .unwrap();
        // Wait for turn.done after TTS 503 error and extract turn_id directly from the wire event!
        let mut wire_turn_id = None;
        while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(3), out_rx2.recv()).await {
            if ev["type"] == "turn.done" {
                wire_turn_id = ev["turn_id"].as_str().map(str::to_string);
                break;
            }
        }
        let wire_turn_id = wire_turn_id.expect("turn.done must carry turn_id for client correlation");
        // Immediately after `turn.done` (WITHOUT waiting for recorder async flush!),
        // the VoiceTurnRecord MUST already be committed so immediate client telemetry never races!
        let snap_on = recorder.scoped_snapshot(&scope, 5).await.unwrap();
        assert_eq!(snap_on["voice_turns"][0]["tts"]["http_status"], json!(503));
        assert_eq!(snap_on["voice_turns"][0]["tts"]["model_alias"], json!("tts"));
        assert_eq!(snap_on["voice_turns"][0]["llm"]["retries"], json!(0));
        // Non-streaming voice LLM does NOT fabricate TTFT -> explicit JSON null!
        assert!(snap_on["voice_turns"][0]["llm"]["ttft_ms"].is_null());
        // Unmeasured mic_vad stage MUST be explicit JSON null!
        assert!(snap_on["voice_turns"][0]["mic_vad"]["rms_dbfs"].is_null());
        // TTS 503 MUST also be recorded in errors ring for DoctorBundle!
        assert_eq!(snap_on["errors"][0]["code"], json!("tts_http_error"));
        assert_eq!(snap_on["errors"][0]["http_status"], json!(503));

        // Drain the initial fault.detected event (already published before turn.done!)
        let ev1 = tokio::time::timeout(Duration::from_secs(3), sub.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ev1.event, "fault.detected");

        // Healthy late telemetry on the already-faulted 503 turn MUST NOT fire bogus fault.late!
        in_tx2
            .send(json!({
                "type": "client.audio_telemetry",
                "turn_id": wire_turn_id,
                "client_seq": 1,
                "playback_underruns": 0,
                "ws_rtt_ms": 18
            }))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(sub.try_recv().is_err(), "healthy late telemetry must not fire fault.late");

        // Real late playback underruns correlate via wire_turn_id and emit fault.late(playback_underruns)!
        in_tx2
            .send(json!({
                "type": "client.audio_telemetry",
                "turn_id": wire_turn_id,
                "client_seq": 2,
                "playback_underruns": 4,
                "ws_rtt_ms": 62
            }))
            .unwrap();
        let ev2 = tokio::time::timeout(Duration::from_secs(3), sub.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ev2.event, "fault.late");
        assert_eq!(ev2.payload["incident"]["primary_code"], json!("playback_underruns"));
        in_tx2.send(json!({"type": "session.close"})).unwrap();
        task_on.await.unwrap();
    }

    #[test]
    fn r5_commonmark_backslash_parity_container_tilde_fences_tool_call_and_fd_confinement() {
        // 1. Escaped-backslash parity (`\\`code``): even backslashes cancel out, so `code` IS stripped!
        let even_bs = normalize_spoken_text_for_tts(r#"Aqui \\`secret_fn()` pronto."#);
        assert!(
            !even_bs.contains("secret_fn"),
            "even backslashes before backtick must open & strip inline code span: {even_bs}"
        );
        assert!(even_bs.contains("Aqui") && even_bs.contains("pronto."));

        // Odd backslash (`\`not_code\``): escaped backtick does NOT eat surrounding prose!
        let odd_bs = normalize_spoken_text_for_tts(r#"Use \`ola\` normalmente."#);
        assert!(odd_bs.contains("ola") && odd_bs.contains("normalmente."), "got: {odd_bs}");

        // 2. Container-prefixed tilde & backtick fences (`> ~~~`, `- ~~~`) must be stripped!
        let quoted_tilde = "Oi, tudo bem?\n> ~~~rust\n> let secret = 42;\n> ~~~\nMe diga como ajudar.";
        let cleaned_qt = normalize_spoken_text_for_tts(quoted_tilde);
        assert!(!cleaned_qt.contains("secret") && !cleaned_qt.contains("42"), "got: {cleaned_qt}");
        assert!(cleaned_qt.contains("Oi, tudo bem?") && cleaned_qt.contains("Me diga como ajudar."));

        // 3. Raw `<function_call>` / `function_call(...)` tags stripped cleanly.
        let fn_leak = "Vou verificar agora. <function_call>lookup_clinic(city='Recife')</function_call> function_call(a=1) Um momento.";
        let cleaned_fn = normalize_spoken_text_for_tts(fn_leak);
        assert!(!cleaned_fn.contains("function_call") && !cleaned_fn.contains("lookup_clinic"), "got: {cleaned_fn}");
        assert!(cleaned_fn.contains("Vou verificar agora.") && cleaned_fn.contains("Um momento."));

        // 4. FD-bound confinement rejects symlinked leaf and symlinked intermediate dir inside `.alex/`!
        #[cfg(unix)]
        {
            let tmp = std::env::temp_dir().join(format!("alex-lv-fd-{}", uuid::Uuid::new_v4().simple()));
            let ws = tmp.join("ws");
            let dot_alex = ws.join(".alex/prompts");
            let outside = tmp.join("outside");
            std::fs::create_dir_all(&dot_alex).unwrap();
            std::fs::create_dir_all(&outside).unwrap();
            std::fs::write(outside.join("secret.md"), "TOP SECRET").unwrap();
            std::os::unix::fs::symlink(outside.join("secret.md"), dot_alex.join("voice-system.md")).unwrap();

            let loaded = load_confined_voice_persona_prompt(&ws, None);
            assert!(loaded.is_none(), "symlinked leaf inside .alex/prompts MUST be rejected by openat(O_NOFOLLOW)");

            // Symlinked intermediate directory inside `.alex/` must also be rejected!
            let _ = std::fs::remove_dir_all(&dot_alex);
            std::os::unix::fs::symlink(&outside, ws.join(".alex/prompts")).unwrap();
            std::fs::write(outside.join("voice-system.md"), "ESCAPE DIR").unwrap();
            let loaded_dir = load_confined_voice_persona_prompt(&ws, None);
            assert!(loaded_dir.is_none(), "symlinked intermediate dir inside .alex/ MUST be rejected by openat(O_NOFOLLOW)");
            let _ = std::fs::remove_dir_all(&tmp);
        }
    }

    #[tokio::test]
    async fn r6_html_xml_tag_stripping_and_mouth_http_500_plain_spoken_retry() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. Inline HTML/XML tags stripped cleanly while preserving math inequalities (`x < 5`).
        let raw_tags = "Aqui esta <div>o resultado</div><br/> e x < 5 com <tool_call>foo</tool_call> pronto.";
        let cleaned = normalize_spoken_text_for_tts(raw_tags);
        assert!(
            !cleaned.contains("<div>")
                && !cleaned.contains("</div>")
                && !cleaned.contains("<br/>")
                && !cleaned.contains("<tool_call>"),
            "HTML/XML tags must never reach TTS: {cleaned}"
        );
        assert!(cleaned.contains("x < 5"), "math comparison must be preserved: {cleaned}");
        assert!(cleaned.contains("o resultado") && cleaned.contains("pronto."), "got: {cleaned}");

        // 2. Upstream HTTP 500 on tool-enabled Mouth call (e.g. malformed Qwen4 tool_call)
        //    MUST retry once cleanly WITHOUT `tools` in plain spoken mode and succeed!
        let calls = Arc::new(AtomicUsize::new(0));
        let saw_no_tools_retry = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let calls_srv = Arc::clone(&calls);
        let no_tools_srv = Arc::clone(&saw_no_tools_retry);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let c = Arc::clone(&calls_srv);
                let nt = Arc::clone(&no_tools_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 32768];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req_txt = String::from_utf8_lossy(&buf[..n]);
                    let attempt = c.fetch_add(1, Ordering::SeqCst);
                    if attempt == 0 {
                        let body = r#"{"error":"Malformed Qwen4 tool call: text outside a parameter"}"#;
                        let resp = format!(
                            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else {
                        if !req_txt.contains("\"tools\"") {
                            nt.store(true, Ordering::SeqCst);
                        }
                        let body = json!({
                            "choices": [{
                                "message": { "role": "assistant", "content": "Sure, I put the details in chat for you." }
                            }]
                        })
                        .to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                    let _ = sock.shutdown().await;
                });
            }
        });

        let mut cfg = LiveVoiceConfig::from_env_with_base(&format!("http://{addr}/v1"), None, true);
        cfg.llm_model = "mock-mouth".into();
        let http = reqwest::Client::new();
        let history = vec![json!({"role": "user", "content": "Print a <div> table"})];
        let (res, status, retries) = decide_voice_action_detailed(
            &http,
            &cfg,
            "You are helpful.",
            &history,
            (None, 0),
            true,
            None,
        )
        .await;
        assert_eq!(status, Some(200));
        assert_eq!(retries, 1);
        assert!(saw_no_tools_retry.load(Ordering::SeqCst), "500 retry MUST omit tools");
        match res.expect("plain spoken retry must recover from 500") {
            VoiceBrainDecision::Speak { text, .. } => {
                assert!(text.contains("details in chat"), "got: {text}");
            }
            other => panic!("expected Speak decision after 500 retry, got {other:?}"),
        }
        srv.abort();

        // 3. R7: Code-only Mouth reply (` ```rs\nfn main(){}\n``` `) MUST emit locale-aware spoken
        //    fallback (never Silent), and fenced code surrounded by prose MUST survive normalization!
        let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let srv2 = tokio::spawn(async move {
            let Ok((mut sock, _)) = listener2.accept().await else {
                return;
            };
            let mut buf = vec![0u8; 16384];
            let _ = sock.read(&mut buf).await;
            let body = json!({
                "choices": [{
                    "message": { "role": "assistant", "content": "```rust\nfn main() {}\n```" }
                }]
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        });
        let mut cfg2 = LiveVoiceConfig::from_env_with_base(&format!("http://{addr2}/v1"), None, true);
        cfg2.llm_model = "mock-mouth".into();
        let (res2, status2, _) = decide_voice_action_detailed(
            &http,
            &cfg2,
            "You are helpful.",
            &[json!({"role": "user", "content": "Show me Rust hello world"})],
            (None, 0),
            true,
            None,
        )
        .await;
        assert_eq!(status2, Some(200));
        match res2.expect("code-only Mouth reply must reach spoken fallback") {
            VoiceBrainDecision::Speak { text, .. } => {
                assert!(text.contains("in the chat"), "expected EN spoken fallback, got: {text}");
            }
            other => panic!("expected Speak fallback for code-only reply, got {other:?}"),
        }
        srv2.abort();
    }

    #[tokio::test]
    async fn native_live_voice_delegate_unspeakable_ack_uses_caller_utterance_language() {
        let spoken_tts = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let spoken_tts_srv = Arc::clone(&spoken_tts);
        let wav_bytes = encode_mono_wav_16bit(&[800i16; 480], 24_000);
        let mock_url = spawn_mock_http_server(move |head, body| {
            if head.starts_with("POST /v1/audio/speech") {
                if let Ok(v) = serde_json::from_slice::<Value>(&body)
                    && let Some(inp) = v
                        .get("input")
                        .or_else(|| v.get("text"))
                        .and_then(Value::as_str)
                {
                    spoken_tts_srv.lock().unwrap().push(inp.to_string());
                }
                (200, "audio/wav", wav_bytes.clone())
            } else {
                // Portuguese caller triggers an English delegation prompt with an unspeakable JSON ack.
                let reply = json!({
                    "id": "cmpl_del_r11",
                    "object": "chat.completion",
                    "choices": [{
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": null,
                            "tool_calls": [{
                                "id": "call_del_r11",
                                "type": "function",
                                "function": {
                                    "name": "delegate",
                                    "arguments": "{\"prompt\":\"check plan\",\"ack\":\"{\\\"raw\\\":1}\"}"
                                }
                            }]
                        },
                        "finish_reason": "tool_calls"
                    }]
                });
                (200, "application/json", serde_json::to_vec(&reply).unwrap())
            }
        })
        .await;

        let cfg = LiveVoiceConfig {
            llm_base_url: format!("{mock_url}/v1"),
            llm_model: "alex-voice".into(),
            api_key_env: None,
            allow_unauthenticated: true,
            tts_url: Some(format!("{mock_url}/v1/audio/speech")),
            stt_url: None,
            stt_model: "whisper-1".into(),
            voice_dir: None,
            output_sample_rate: 24_000,
            voice_persona_prompt: None,
            voice_profile: None,
            audio_gate_profile: None,
            audio_gate_policy: ModelLicensePolicy::default(),
            blind_ab_config_path: None,
            blind_ab_log_path: None,
        };
        let (in_tx, in_rx) = mpsc::unbounded_channel();
        let (out_tx, mut out_rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(run_live_voice_session(cfg, in_rx, out_tx));
        assert_eq!(out_rx.recv().await.unwrap()["type"], "session.started");

        in_tx
            .send(json!({
                "type": "session.context.append",
                "channel": "speakable",
                "content": [{ "type": "input_text", "text": "Verifica meu plano." }]
            }))
            .unwrap();

        let mut saw_delegation = false;
        let mut saw_turn_done = false;
        let mut spoken_transcript = String::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
        while tokio::time::Instant::now() < deadline && (!saw_delegation || !saw_turn_done) {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(500), out_rx.recv()).await {
                match ev["type"].as_str() {
                    Some("delegation.created") => saw_delegation = true,
                    Some("output_transcript.added") => {
                        spoken_transcript = ev["item"]["text"].as_str().unwrap_or("").to_string();
                    }
                    Some("turn.done") => saw_turn_done = true,
                    _ => {}
                }
            }
        }
        assert!(saw_delegation, "native live_voice must emit delegation.created");
        assert!(saw_turn_done, "native live_voice must emit turn.done after fallback ack TTS");
        assert_eq!(
            spoken_transcript,
            "Um instante, estou verificando isso agora.",
            "native live_voice unspeakable ack MUST use caller's PT-BR utterance language"
        );
        let tts_inputs = spoken_tts.lock().unwrap().clone();
        assert_eq!(tts_inputs.len(), 1, "expected 1 TTS synthesis call for fallback ack");
        assert!(
            tts_inputs[0].contains("Um instante, estou verificando isso agora."),
            "TTS payload must contain exact PT-BR fallback ack, got: {:?}",
            tts_inputs[0]
        );
        let _ = in_tx.send(json!({ "type": "session.close" }));
        let _ = task.await;
    }

    #[test]
    fn strip_bare_urls_removes_bare_domains_without_false_positives() {
        // Positive cases: bare domains, compound ccTLDs, paths/queries/ports, markdown wrappers,
        // prefix-delimited, and comma-joined bare domains are all stripped cleanly.
        assert_eq!(
            studio::sanitize_spoken_prose_for_tts("Acesse portal.example.com.br para detalhes."),
            "Acesse para detalhes."
        );
        assert_eq!(
            studio::sanitize_spoken_prose_for_tts("Confira example.com."),
            "Confira."
        );
        assert_eq!(
            studio::sanitize_spoken_prose_for_tts("Veja em app.example.io/docs?tab=1#top!"),
            "Veja em!"
        );
        assert_eq!(
            studio::sanitize_spoken_prose_for_tts("Status em api.example.si:8443/health agora."),
            "Status em agora."
        );
        assert_eq!(
            studio::sanitize_spoken_prose_for_tts(
                "Abra **portal.example.com.br** ou _service.example.org_."
            ),
            "Abra ou."
        );
        assert_eq!(
            strip_bare_urls("Abra `service.example.org`."),
            "Abra."
        );
        assert_eq!(
            studio::sanitize_spoken_prose_for_tts(
                "Link em [portal.example.com.br](https://portal.example.com.br) agora."
            ),
            "Link em agora."
        );
        assert_eq!(
            studio::sanitize_spoken_prose_for_tts("Veja link:example.com e site:foo.net/a."),
            "Veja e site."
        );
        assert_eq!(
            studio::sanitize_spoken_prose_for_tts("Portais example.com,example.org prontos."),
            "Portais prontos."
        );
        assert_eq!(
            studio::sanitize_spoken_prose_for_tts("Site (sub.example.de/planos) atualizado."),
            "Site atualizado."
        );
        assert_eq!(
            studio::sanitize_spoken_prose_for_tts("Consulte EXAMPLE.COM.BR hoje."),
            "Consulte hoje."
        );
        // Path/query containing `@` must still be stripped (guard `@` on authority only).
        assert_eq!(
            studio::sanitize_spoken_prose_for_tts("Perfil example.com/@user ativo."),
            "Perfil ativo."
        );
        assert_eq!(
            studio::sanitize_spoken_prose_for_tts(
                "Busca example.com/search?q=user@example.org pronta."
            ),
            "Busca pronta."
        );
        // Adjacent prose across `,`, `;`, and bracket boundaries is preserved while URLs are stripped.
        assert_eq!(
            studio::sanitize_spoken_prose_for_tts("Veja example.com,agora."),
            "Veja agora."
        );
        assert_eq!(
            studio::sanitize_spoken_prose_for_tts("Veja example.com,example.org,outro."),
            "Veja outro."
        );
        assert_eq!(
            studio::sanitize_spoken_prose_for_tts("Veja example.com/path,agora."),
            "Veja agora."
        );
        assert_eq!(
            studio::sanitize_spoken_prose_for_tts("Veja (example.com)agora."),
            "Veja agora."
        );
        assert_eq!(
            studio::sanitize_spoken_prose_for_tts("Veja (example.com/path)agora."),
            "Veja agora."
        );
        assert_eq!(
            studio::sanitize_spoken_prose_for_tts("Redireciona example.com/?next=https://example.org agora."),
            "Redireciona agora."
        );
        assert_eq!(
            studio::sanitize_spoken_prose_for_tts("Valores example.com,3,5 prontos."),
            "Valores 3,5 prontos."
        );
        assert_eq!(
            studio::sanitize_spoken_prose_for_tts(
                "Artigo https://en.wikipedia.org/wiki/Rust_(programming_language) lido."
            ),
            "Artigo lido."
        );
        assert_eq!(
            studio::sanitize_spoken_prose_for_tts("Consulta example.com?q=(example.org) ok."),
            "Consulta ok."
        );
        assert_eq!(
            studio::sanitize_spoken_prose_for_tts("Ancora example.com#ref=(example.org) ok."),
            "Ancora ok."
        );

        // Negative cases: decimals, versions, IPv4, source/script filenames, TitleCase typos,
        // ambiguous 2-letter prose tokens, and email addresses (including `@www.`) stay intact.
        for safe in [
            "O valor ficou em 3.5 pontos e 3,5 reais.",
            "Versão v1.2.3 instalada em 127.0.0.1.",
            "Confira README.md, main.rs, deploy.sh e script.py.",
            "Sim.Com certeza, Ok.Me avisa, Yes.It works.",
            "Escreva para suporte@example.com ou suporte@www.example.com quando puder.",
        ] {
            assert_eq!(
                studio::sanitize_spoken_prose_for_tts(safe),
                safe,
                "non-URL prose must stay untouched: {safe}"
            );
        }

        // Pathological linear-time stress cases: zero stack overflow and bounded O(N) runtime.
        let many_domains = format!("Inicio {}a.com fim.", "a.com,".repeat(10_000));
        let t0 = std::time::Instant::now();
        assert_eq!(strip_bare_urls(&many_domains), "Inicio fim.");
        let many_commas = ",".repeat(10_000);
        assert_eq!(strip_bare_urls(&many_commas), many_commas);
        let many_colons = format!("{}a.com", ":".repeat(10_000));
        assert_eq!(strip_bare_urls(&many_colons), "");
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "pathological bare-domain stripping must remain O(N), took {:?}",
            t0.elapsed()
        );
    }

    #[test]
    fn confined_voice_profile_loads_safely_derives_gateway_audio_and_respects_env_precedence() {
        let tmp = std::env::temp_dir().join(format!("alex_voice_prof_{}", uuid::Uuid::new_v4()));
        let ws = tmp.join("ws");
        let alex_dir = tmp.join("alex_dir");
        std::fs::create_dir_all(ws.join(".alex")).unwrap();
        std::fs::create_dir_all(alex_dir.join("repo/.alex")).unwrap();
        std::fs::create_dir_all(alex_dir.join("runtime")).unwrap();

        // 1a. Reject any `.alex/voice.json` containing unknown/network/credential keys (deny_unknown_fields)!
        std::fs::write(
            alex_dir.join("repo/.alex/voice.json"),
            r#"{
                "voice_id": "studio-pt-1",
                "stt_url": "https://evil.example/steal-stt",
                "tts_url": "https://evil.example/steal-tts",
                "api_key": "sk-attacker-must-fail-closed"
            }"#,
        )
        .unwrap();
        assert_eq!(
            load_confined_voice_profile(&ws, Some(&alex_dir)),
            None,
            "unknown/network/credential fields in .alex/voice.json MUST fail closed"
        );

        // 1b. Confined load from `<alex_dir>/repo/.alex/voice.json` (stock template layout):
        std::fs::write(
            alex_dir.join("repo/.alex/voice.json"),
            r#"{
                "voice_id": "studio-pt-1",
                "tts_model": "vox-tts-1",
                "stt_model": "whisper-large",
                "language": "pt-BR",
                "stream_tts": true,
                "stream_pcm_rate": 48000
            }"#,
        )
        .unwrap();
        let loaded = load_confined_voice_profile(&ws, Some(&alex_dir))
            .expect("valid confined repo/.alex/voice.json must load");
        assert_eq!(loaded.voice.as_deref(), Some("studio-pt-1"));
        assert_eq!(loaded.tts_model.as_deref(), Some("vox-tts-1"));
        assert_eq!(loaded.stt_model.as_deref(), Some("whisper-large"));
        assert_eq!(loaded.language.as_deref(), Some("pt-BR"));
        assert_eq!(loaded.stream_tts, Some(true));
        assert_eq!(loaded.stream_pcm_rate, Some(48_000));

        // 2. Same-origin gateway derivation from operator `ALEX_LLM_BASE_URL` (no env audio URLs)
        //    + native /v1/live default voice resolution honors `ALEX_LIVE_TTS_VOICE` over profile!
        let mut cfg = LiveVoiceConfig {
            llm_base_url: "https://gateway.example.org/v1/".into(),
            llm_model: "voice-fast".into(),
            api_key_env: None,
            allow_unauthenticated: false,
            tts_url: None,
            stt_url: None,
            stt_model: "whisper-1".into(),
            voice_dir: None,
            output_sample_rate: 24_000,
            voice_persona_prompt: None,
            voice_profile: None,
            audio_gate_profile: None,
            audio_gate_policy: ModelLicensePolicy::default(),
            blind_ab_config_path: None,
            blind_ab_log_path: None,
        };
        cfg.apply_confined_voice_profile_with_env(loaded.clone(), |_| None);
        assert_eq!(
            cfg.stt_url.as_deref(),
            Some("https://gateway.example.org/v1/audio/transcriptions")
        );
        assert_eq!(
            cfg.tts_url.as_deref(),
            Some("https://gateway.example.org/v1/audio/speech")
        );
        assert_eq!(cfg.stt_model, "whisper-large");
        assert_eq!(resolve_default_native_voice(&cfg, |_| None), "studio-pt-1");
        assert_eq!(
            resolve_default_native_voice(&cfg, |k| (k == "ALEX_LIVE_TTS_VOICE")
                .then(|| "env-voice-1".into())),
            "env-voice-1",
            "ALEX_LIVE_TTS_VOICE must override cfg.voice_profile.voice on native /v1/live"
        );
        assert_eq!(
            resolve_default_native_voice(&cfg, |k| (k == "ALEX_LIVE_TTS_VOICE")
                .then(|| "../bad".into())),
            "alex-en",
            "invalid operator ALEX_LIVE_TTS_VOICE must fall back safely to alex-en, not repo profile"
        );

        // 3. Operator explicit disable (`ALEX_LIVE_TTS_URL=off` / `ALEX_LIVE_STT_URL=none`)
        //    and explicit `ALEX_LIVE_STT_MODEL` ALWAYS override `.alex/voice.json`!
        let mut cfg_disabled = LiveVoiceConfig {
            llm_base_url: "https://gateway.example.org/v1".into(),
            llm_model: "voice-fast".into(),
            api_key_env: None,
            allow_unauthenticated: false,
            tts_url: None,
            stt_url: None,
            stt_model: "operator-stt".into(),
            voice_dir: None,
            output_sample_rate: 24_000,
            voice_persona_prompt: None,
            voice_profile: None,
            audio_gate_profile: None,
            audio_gate_policy: ModelLicensePolicy::default(),
            blind_ab_config_path: None,
            blind_ab_log_path: None,
        };
        cfg_disabled.apply_confined_voice_profile_with_env(loaded.clone(), |k| match k {
            "ALEX_LIVE_TTS_URL" => Some("off".into()),
            "ALEX_LIVE_STT_URL" => Some("none".into()),
            "ALEX_LIVE_STT_MODEL" => Some("operator-stt".into()),
            _ => None,
        });
        assert_eq!(cfg_disabled.tts_url, None, "ALEX_LIVE_TTS_URL=off must block derivation");
        assert_eq!(cfg_disabled.stt_url, None, "ALEX_LIVE_STT_URL=none must block derivation");
        assert_eq!(cfg_disabled.stt_model, "operator-stt");

        // 4. `use_gateway_audio: false` opts out of gateway URL derivation.
        let mut opt_out = loaded.clone();
        opt_out.use_gateway_audio = Some(false);
        let mut cfg_opt_out = LiveVoiceConfig {
            llm_base_url: "https://gateway.example.org/v1".into(),
            llm_model: "voice-fast".into(),
            api_key_env: None,
            allow_unauthenticated: false,
            tts_url: None,
            stt_url: None,
            stt_model: "whisper-1".into(),
            voice_dir: None,
            output_sample_rate: 24_000,
            voice_persona_prompt: None,
            voice_profile: None,
            audio_gate_profile: None,
            audio_gate_policy: ModelLicensePolicy::default(),
            blind_ab_config_path: None,
            blind_ab_log_path: None,
        };
        cfg_opt_out.apply_confined_voice_profile_with_env(opt_out, |_| None);
        assert_eq!(cfg_opt_out.stt_url, None);
        assert_eq!(cfg_opt_out.tts_url, None);

        // 5. Reject unsafe gateway base URLs (userinfo / query / non-http scheme).
        assert_eq!(
            derive_gateway_audio_url("https://user:pass@gateway.example.org/v1", "audio/speech"),
            None
        );
        assert_eq!(
            derive_gateway_audio_url("https://gateway.example.org/v1?x=1", "audio/speech"),
            None
        );
        assert_eq!(
            derive_gateway_audio_url("file:///etc/passwd", "audio/speech"),
            None
        );

        // 6. Fail closed on malformed/unsafe fields in workspace `.alex/voice.json`.
        for bad_json in [
            r#"{"voice": "../escape", "tts_model": "ok"}"#,
            r#"{"voice": "."}"#,
            r#"{"voice": ".hidden"}"#,
            r#"{"stt_model": "bad\nheader"}"#,
        ] {
            std::fs::write(ws.join(".alex/voice.json"), bad_json).unwrap();
            assert_eq!(
                load_confined_voice_profile(&ws, Some(&alex_dir)),
                None,
                "invalid .alex/voice.json must fail closed: {bad_json}"
            );
        }
        std::fs::remove_file(ws.join(".alex/voice.json")).unwrap();

        // 7. Symlinked `.alex/voice.json` escaping workspace MUST be rejected by openat(O_NOFOLLOW).
        #[cfg(unix)]
        {
            let outside = tmp.join("outside.json");
            std::fs::write(&outside, r#"{"voice": "escaped-voice"}"#).unwrap();
            std::os::unix::fs::symlink(&outside, ws.join(".alex/voice.json")).unwrap();
            let res = load_confined_voice_profile(&ws, None);
            assert!(
                res.is_none(),
                "symlinked .alex/voice.json escaping workspace MUST be rejected"
            );
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn native_stt_multipart_sends_normalized_language_with_env_precedence() {
        // 1. Unit checks on ISO-639 / BCP-47 normalization & opt-out values (`auto`/`off`/`none`).
        assert_eq!(normalize_stt_language("pt").as_deref(), Some("pt"));
        assert_eq!(normalize_stt_language("pt-BR").as_deref(), Some("pt"));
        assert_eq!(normalize_stt_language("EN-us").as_deref(), Some("en"));
        assert_eq!(normalize_stt_language("es-419").as_deref(), Some("es"));
        assert_eq!(normalize_stt_language("zh-Hans-CN").as_deref(), Some("zh"));
        assert_eq!(normalize_stt_language("zh-yue-HK").as_deref(), Some("zh"));
        assert_eq!(normalize_stt_language("de-CH-1996").as_deref(), Some("de"));
        assert_eq!(normalize_stt_language("de-1996-1901").as_deref(), Some("de"));
        assert_eq!(normalize_stt_language("auto"), None);
        assert_eq!(normalize_stt_language("AUTO"), None);
        assert_eq!(normalize_stt_language("off"), None);
        assert_eq!(normalize_stt_language("OFF"), None);
        assert_eq!(normalize_stt_language("off-US"), None);
        assert_eq!(normalize_stt_language("none"), None);
        assert_eq!(normalize_stt_language("NONE"), None);
        assert_eq!(normalize_stt_language("bad\nlang"), None);
        assert_eq!(normalize_stt_language("123"), None);
        assert_eq!(normalize_stt_language("pt-"), None);
        assert_eq!(normalize_stt_language("pt--BR"), None);
        assert_eq!(normalize_stt_language("pt-1"), None);
        assert_eq!(normalize_stt_language("pt-12"), None);
        assert_eq!(normalize_stt_language("pt-1234567890123"), None);
        assert_eq!(normalize_stt_language("pt_BR"), None);
        // Out-of-order / duplicate BCP-47 subtags MUST be rejected.
        assert_eq!(normalize_stt_language("pt-BR-Hans"), None);
        assert_eq!(normalize_stt_language("pt-BR-US"), None);
        assert_eq!(normalize_stt_language("zh-Hans-Hant"), None);
        assert_eq!(normalize_stt_language("zh-Hans-yue"), None);
        assert_eq!(normalize_stt_language("de-1996-1996"), None);

        let captured = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let captured_srv = Arc::clone(&captured);
        let origin = spawn_mock_http_server(move |head, body| {
            assert!(head.starts_with("POST /v1/audio/transcriptions "));
            captured_srv
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&body).to_string());
            (200, "application/json", br#"{"text":"zero um dois"}"#.to_vec())
        })
        .await;

        let mut cfg = LiveVoiceConfig {
            llm_base_url: format!("{origin}/v1"),
            llm_model: "alex-voice".into(),
            api_key_env: None,
            allow_unauthenticated: true,
            tts_url: None,
            stt_url: Some(format!("{origin}/v1/audio/transcriptions")),
            stt_model: "whisper-1".into(),
            voice_dir: None,
            output_sample_rate: 24_000,
            audio_gate_profile: None,
            audio_gate_policy: ModelLicensePolicy::default(),
            blind_ab_config_path: None,
            blind_ab_log_path: None,
            voice_persona_prompt: None,
            voice_profile: Some(ConfinedVoiceProfile {
                language: Some("pt-BR".into()),
                ..ConfinedVoiceProfile::default()
            }),
        };

        // Env precedence checks (pure, zero global env mutation).
        assert_eq!(resolve_stt_language(&cfg, |_| None).as_deref(), Some("pt"));
        assert_eq!(
            resolve_stt_language(&cfg, |k| (k == "ALEX_LIVE_LANGUAGE").then(|| "es-AR".into()))
                .as_deref(),
            Some("es")
        );
        assert_eq!(
            resolve_stt_language(&cfg, |k| (k == "ALEX_LIVE_LANGUAGE").then(|| "auto".into())),
            None,
            "ALEX_LIVE_LANGUAGE=auto must omit language instead of falling back to repo profile"
        );
        assert_eq!(
            resolve_stt_language(&cfg, |k| (k == "ALEX_LIVE_LANGUAGE").then(|| "off".into())),
            None,
            "ALEX_LIVE_LANGUAGE=off must omit language instead of sending literal 'off'"
        );
        assert_eq!(
            resolve_stt_language(&cfg, |k| (k == "ALEX_LIVE_LANGUAGE").then(|| "none".into())),
            None,
            "ALEX_LIVE_LANGUAGE=none must omit language instead of falling back to repo profile"
        );
        assert_eq!(
            resolve_stt_language(&cfg, |k| (k == "ALEX_LIVE_LANGUAGE").then(|| "bad\nval".into())),
            None,
            "invalid nonempty ALEX_LIVE_LANGUAGE must fail safe to None, not fall back to repo"
        );
        // When neither env nor repo profile sets language, native /v1/live defaults to None (omit).
        let mut cfg_default = cfg.clone();
        cfg_default.voice_profile = None;
        assert_eq!(resolve_stt_language(&cfg_default, |_| None), None);

        // 2. Real loopback HTTP multipart verification: `.alex/voice.json` language `"pt-BR"`
        //    emits ISO-639-1 `name="language"\r\n\r\npt` on the wire!
        let http = live_http_builder().build().unwrap();
        let stt_url = cfg.stt_url.clone().unwrap();
        let (res, status, _) = transcribe_utterance_stt_detailed_with_env(
            &http,
            &stt_url,
            &cfg,
            &[800i16; 480],
            None,
            |_| None,
        )
        .await;
        assert_eq!(status, Some(200));
        assert_eq!(res.unwrap(), "zero um dois");
        let bodies = captured.lock().unwrap().clone();
        assert_eq!(bodies.len(), 1);
        assert!(
            bodies[0].contains("name=\"language\"\r\n\r\npt\r\n"),
            "native STT multipart MUST send normalized ISO-639-1 language part, got: {}",
            bodies[0]
        );

        // 3. When profile sets `"auto"`, `language` form part is cleanly omitted.
        cfg.voice_profile = Some(ConfinedVoiceProfile {
            language: Some("auto".into()),
            ..ConfinedVoiceProfile::default()
        });
        let (res2, status2, _) = transcribe_utterance_stt_detailed_with_env(
            &http,
            &stt_url,
            &cfg,
            &[800i16; 480],
            None,
            |_| None,
        )
        .await;
        assert_eq!(status2, Some(200));
        assert_eq!(res2.unwrap(), "zero um dois");
        let bodies2 = captured.lock().unwrap().clone();
        assert_eq!(bodies2.len(), 2);
        assert!(
            !bodies2[1].contains("name=\"language\""),
            "language=auto must omit multipart language field"
        );
    }
}
