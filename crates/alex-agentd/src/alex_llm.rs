//! Alex-First OpenAI-compatible HTTP/SSE backend (`alex-llm`) tuned for Qwen4-35B-A3B
//! on Automagik LLM Cloud (`https://llm.automagik.si/v1`) or any OpenAI-compatible server
//! (SGLang, Strata, vLLM, llama.cpp).
//!
//! Non-negotiable empirical invariants:
//! 1. **Full-Think Replay:** `messages[].reasoning_content` is captured verbatim from SSE
//!    `delta.reasoning_content` and ALWAYS replayed on every assistant message — including
//!    assistant turns with `tool_calls` (eliminating the `omp` `resolve.ts:561` regression).
//! 2. **Official Qwen4 Sampling Profiles:**
//!    - Thinking Mode (`low` / `medium` / `high` / `xhigh`):
//!      `temperature=1.0`, `top_p=0.95`, `top_k=20`,
//!      `chat_template_kwargs: { enable_thinking: true, preserve_thinking: true }`,
//!      `reasoning_effort: "low" | "high" | "xhigh"`, `max_tokens=49152`.
//!    - Non-Thinking Mode (`off`):
//!      `temperature=0.7`, `top_p=0.80`, `top_k=20`, `presence_penalty=1.5`,
//!      `chat_template_kwargs: { enable_thinking: false }`.
//! 3. **Native Inline PNG Vision:** Raw lossless PNGs (`data:image/png;base64,...`) go straight
//!    to the model — strictly zero WebP conversion, zero 4-bit vision sidecar.
//! 4. **Zero-Retention Default & Exact Telemetry:** `"store": false` and
//!    `"stream_options": {"include_usage": true}` on every streaming request.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use alex_protocol::{ResponseStatus, utc_ms};
use anyhow::{Context, Result, bail};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue, USER_AGENT};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::backend::{Cap, Capabilities, Command, Evidence, Flags, Output, Session};
use crate::context::Turn;
use crate::media::StoredPng;

/// Install the post-quantum `aws-lc-rs` rustls `CryptoProvider` once at process startup
/// (idempotent; safe for WS + HTTPS clients) and assert that `X25519MLKEM768` (`0x11EC`)
/// is the highest-priority key exchange group.
pub fn install_pq_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let installed = rustls::crypto::CryptoProvider::get_default()
        .expect("rustls default CryptoProvider must be installed");
    assert_eq!(
        installed.kx_groups.first().map(|g| g.name()),
        Some(rustls::NamedGroup::X25519MLKEM768),
        "rustls default CryptoProvider must prioritize X25519MLKEM768 (0x11EC) over classical key exchange"
    );
}

/// Alias for [`install_pq_provider`] preserved for internal callers.
pub fn ensure_rustls_provider() {
    install_pq_provider();
}

/// Build a strict PQ-only `CryptoProvider` (`X25519MLKEM768` only, zero classical fallback)
/// for internal `Alex <-> Arca` transport links (Lab Job 44 §2.5).
pub fn pq_only_crypto_provider() -> rustls::crypto::CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    provider
}

/// Returns `true` when `group` provides post-quantum (ML-KEM or hybrid ML-KEM) key exchange.
pub fn is_pq_kx_group(group: rustls::NamedGroup) -> bool {
    matches!(
        group,
        rustls::NamedGroup::X25519MLKEM768
            | rustls::NamedGroup::secp256r1MLKEM768
            | rustls::NamedGroup::MLKEM768
            | rustls::NamedGroup::MLKEM1024
    )
}

/// Build a universal `rustls::RootCertStore` combining embedded Mozilla WebPKI roots (so slim
/// `ca-certificates`-free containers, `scratch`, and Arca sandboxes work with zero OS packages)
/// plus OS native trust anchors (so corporate/custom CAs remain honored).
pub fn build_root_cert_store() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let native = rustls_native_certs::load_native_certs();
    let _ = roots.add_parsable_certificates(native.certs);
    roots
}

/// TLS client settings on the installed post-quantum provider, with the library's default protocol versions.
pub(crate) fn tls_client_builder() -> Result<rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>> {
    install_pq_provider();
    let provider = rustls::crypto::CryptoProvider::get_default().cloned().expect("installed above");
    rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("choosing TLS protocol versions")
}

/// Build an HTTPS-ready `reqwest::Client` backed by `aws-lc-rs` PQ TLS 1.3 (`X25519MLKEM768`
/// preferred) + bundled WebPKI & native roots.
pub fn build_alex_http_client(connect_timeout: Duration, read_timeout: Duration) -> Result<reqwest::Client> {
    let mut tls = tls_client_builder()?
        .with_root_certificates(build_root_cert_store())
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    reqwest::Client::builder()
        .connect_timeout(connect_timeout)
        .read_timeout(read_timeout)
        .tls_backend_preconfigured(tls)
        .build()
        .context("building Alex HTTP client")
}

/// Build a redirect-disabled HTTPS-ready `reqwest::Client` with a bounded total request timeout
/// (used by best-effort opt-in telemetry exporters so redirects can never forward auth headers).
pub fn build_alex_http_client_no_redirect(timeout: Duration) -> Result<reqwest::Client> {
    let mut tls = tls_client_builder()?
        .with_root_certificates(build_root_cert_store())
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    reqwest::Client::builder()
        .connect_timeout(timeout)
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .tls_backend_preconfigured(tls)
        .build()
        .context("building redirect-disabled Alex HTTP client")
}

/// Canonical Automagik Alex inference endpoint.
pub const DEFAULT_BASE_URL: &str = "https://llm.automagik.si/v1";
/// Default Alex model alias on `https://llm.automagik.si/v1` (auto-routed paid orchestrator).
pub const DEFAULT_MODEL: &str = "alex";
/// Dedicated internal subagent worker pool for disposable single-window `task` calls under `alex`.
pub const ALEX_SWARM_MODEL: &str = "alex-swarm";
/// Prevents mid-tool-call `stop=length` truncations under `--thinking high`.
pub const DEFAULT_MAX_TOKENS: u32 = 49_152;
/// Safe output token cap for `alex-free` spare-capacity pool.
pub const FREE_DEFAULT_MAX_TOKENS: u32 = 8_192;
/// Soft single-window context budget for disposable subagent `task` workers (48K -> wrap-up notice).
pub const WORKER_SOFT_CONTEXT_BUDGET: u64 = 49_152;
/// Hard single-window context window for disposable subagent `task` workers (64K -> zero compaction).
pub const WORKER_HARD_CONTEXT_WINDOW: u32 = 65_536;
/// Default per-turn completion budget for disposable subagent `task` workers.
pub const WORKER_DEFAULT_MAX_TOKENS: u32 = 16_384;
/// Safe default completion budget for 65K-context `alex-vision` unless overridden.
pub const VISION_DEFAULT_MAX_TOKENS: u32 = 16_384;
/// Safe default completion budget for 8K-context `alex-voice` unless overridden.
pub const VOICE_DEFAULT_MAX_TOKENS: u32 = 1_024;
/// Default model context window (Qwen4-35B-A3B coding/swarm tiers).
pub const DEFAULT_CONTEXT_WINDOW: u32 = 131_072;
/// Default model context window for `alex-vision`.
pub const VISION_DEFAULT_CONTEXT_WINDOW: u32 = 65_536;
/// Default model context window for `alex-voice`.
pub const VOICE_DEFAULT_CONTEXT_WINDOW: u32 = 8_192;
/// Safety headroom reserved when clamping `max_tokens` against `(context_window - input_tokens)`.
pub const CONTEXT_SAFETY_MARGIN: u64 = 2_048;
/// Minimum completion budget we try to preserve before triggering emergency compaction.
pub const MIN_OUTPUT_TOKENS: u32 = 2_048;
/// Explicit User-Agent sent on every request (avoids CDN/WAF generic-UA blocks like Cloudflare 1010).
pub const ALEX_USER_AGENT: &str = concat!("alex/", env!("CARGO_PKG_VERSION"));

/// Default dynamic retry policy: up to 10/10 attempts per turn and 30 minutes total outage budget.
pub const MAX_TRANSIENT_RETRIES: usize = 10;
const MAX_OVERFLOW_SHRINK_RETRIES: usize = 2;
pub const DEFAULT_RETRY_BASE_MS: u64 = 2_000;
pub const DEFAULT_RETRY_MAX_MS: u64 = 360_000;
pub const DEFAULT_OUTAGE_BUDGET_SECS: u64 = 1_800;

/// Model-aware default `max_tokens` when the caller did not set `--max-tokens` / `ALEX_MAX_TOKENS`.
pub fn default_max_tokens_for_model(model: &str) -> u32 {
    let m = model.trim().to_ascii_lowercase();
    if m == "alex-voice" || m.ends_with("/alex-voice") {
        VOICE_DEFAULT_MAX_TOKENS
    } else if m == "alex-vision" || m.ends_with("/alex-vision") {
        VISION_DEFAULT_MAX_TOKENS
    } else if m == "alex-free" || m.ends_with("/alex-free") {
        FREE_DEFAULT_MAX_TOKENS
    } else {
        DEFAULT_MAX_TOKENS
    }
}

/// Strictly tier-honest worker model mapping for disposable `task` subagents:
/// - `alex` (auto paid) -> `alex-swarm` (dedicated parallel swarm pool)
/// - `alex-eco`         -> `alex-eco` (never silently upgrades to higher-cost/watt swarm)
/// - `alex-free`        -> `alex-free` (never silently bills paid tokens)
/// - any explicit/bench model -> preserves `parent_model` for controlled benchmarking
pub fn resolve_worker_model(parent_model: &str) -> String {
    let trimmed = parent_model.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower == "alex" || lower == "auto" {
        ALEX_SWARM_MODEL.to_string()
    } else {
        trimmed.to_string()
    }
}

/// Silicon-derived optimal concurrent `task` worker count `X` per tier and speed mode.
/// - `alex-free`: 2 (spare-capacity pool)
/// - `alex-eco`: 4 (efficiency pool)
/// - standard / local / `--fast`: 6 (restores v0.2.0 6-slot parallelism)
pub fn default_max_parallel_for_model(model: &str, fast: bool) -> usize {
    let m = model.trim().to_ascii_lowercase();
    if m == "alex-free" || m.ends_with("/alex-free") {
        2
    } else if !fast && (m == "alex-eco" || m.ends_with("/alex-eco")) {
        4
    } else {
        6
    }
}

/// Charter-honesty guard for `--fast` mode: never silently bill paid fast tokens under `alex-free`
/// or silently override `alex-eco` economics without explicit user consent to switch to `alex`.
pub fn validate_fast_mode_for_model(model: &str, fast: bool) -> Result<()> {
    if !fast {
        return Ok(());
    }
    let m = model.trim().to_ascii_lowercase();
    if m == "alex-free" || m.ends_with("/alex-free") {
        bail!("--fast is a paid speed mode and cannot be combined with `alex-free`; switch to `--model alex --fast`");
    }
    if m == "alex-eco" || m.ends_with("/alex-eco") {
        bail!("--fast overrides `alex-eco` efficiency economics; switch to `--model alex --fast` for paid fast mode");
    }
    Ok(())
}

/// Model-aware default `context_window` when `--context-window` / `ALEX_CONTEXT_WINDOW` is unset.
pub fn default_context_window_for_model(model: &str) -> u32 {
    let m = model.trim().to_ascii_lowercase();
    if m == "alex-voice" || m.ends_with("/alex-voice") {
        VOICE_DEFAULT_CONTEXT_WINDOW
    } else if m == "alex-vision" || m.ends_with("/alex-vision") {
        VISION_DEFAULT_CONTEXT_WINDOW
    } else {
        DEFAULT_CONTEXT_WINDOW
    }
}

/// Single canonical model metadata record shared across TUI, daemon, bridges, and `alex models`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalModelSpec {
    pub id: String,
    pub display_name: String,
    pub description: String,
    pub context_window: u32,
    pub max_output_tokens: u32,
    pub default_effort: ThinkingLevel,
    pub efforts: Vec<ThinkingLevel>,
    pub store_default: bool,
}

/// The 3 canonical user-facing Alex Cloud tiers (offline baseline, zero choice fatigue).
/// Use `--fast` / `/fast` for paid speed mode; disposable `task` workers route internally under `alex`.
pub fn canonical_user_tiers() -> Vec<CanonicalModelSpec> {
    let all = vec![
        ThinkingLevel::Off,
        ThinkingLevel::Low,
        ThinkingLevel::High,
        ThinkingLevel::XHigh,
    ];
    vec![
        CanonicalModelSpec {
            id: "alex".into(),
            display_name: "Alex".into(),
            description: "Default paid tier — auto-routes to the best expert while preserving KV cache (add --fast / /fast for speed)".into(),
            context_window: DEFAULT_CONTEXT_WINDOW,
            max_output_tokens: DEFAULT_MAX_TOKENS,
            default_effort: ThinkingLevel::High,
            efforts: all.clone(),
            store_default: true,
        },
        CanonicalModelSpec {
            id: "alex-eco".into(),
            display_name: "Alex Eco".into(),
            description: "Sustainable high-efficiency tier — reliable work at lowest energy & cost".into(),
            context_window: DEFAULT_CONTEXT_WINDOW,
            max_output_tokens: DEFAULT_MAX_TOKENS,
            default_effort: ThinkingLevel::High,
            efforts: all,
            store_default: true,
        },
        CanonicalModelSpec {
            id: "alex-free".into(),
            display_name: "Alex Free".into(),
            description: "Free community tier — accessible spare capacity for everyone".into(),
            context_window: DEFAULT_CONTEXT_WINDOW,
            max_output_tokens: FREE_DEFAULT_MAX_TOKENS,
            default_effort: ThinkingLevel::Low,
            efforts: vec![ThinkingLevel::Off, ThinkingLevel::Low, ThinkingLevel::High],
            store_default: true,
        },
    ]
}

fn spec_for_dynamic_model_id(id: &str, requested_default: ThinkingLevel) -> CanonicalModelSpec {
    let lower = id.trim().to_ascii_lowercase();
    let is_voice = lower == "alex-voice" || lower.ends_with("/alex-voice");
    let efforts = if is_voice {
        vec![ThinkingLevel::Off, ThinkingLevel::Low]
    } else if lower == "alex-free" || lower.ends_with("/alex-free") {
        vec![ThinkingLevel::Off, ThinkingLevel::Low, ThinkingLevel::High]
    } else {
        vec![
            ThinkingLevel::Off,
            ThinkingLevel::Low,
            ThinkingLevel::High,
            ThinkingLevel::XHigh,
        ]
    };
    let default_effort = if efforts.contains(&requested_default) {
        requested_default
    } else if is_voice {
        ThinkingLevel::Off
    } else {
        *efforts.last().unwrap_or(&ThinkingLevel::Low)
    };
    let store_default = !(lower.contains("cyber-blue") || lower.contains("cyber-red"));
    CanonicalModelSpec {
        id: id.to_string(),
        display_name: id.to_string(),
        description: "Live gateway-advertised model".into(),
        context_window: default_context_window_for_model(id),
        max_output_tokens: default_max_tokens_for_model(id),
        default_effort,
        efforts,
        store_default,
    }
}

/// Build the unified model catalog starting from the 3 canonical user tiers, dynamically enriched
/// with any live `GET /v1/models` IDs (deduplicated) and ensuring any active custom `current_model`
/// is always selectable.
pub fn canonical_model_catalog(
    live_ids: &[String],
    current_model: Option<&str>,
    current_thinking: ThinkingLevel,
) -> Vec<CanonicalModelSpec> {
    let mut list = canonical_user_tiers();
    for raw_id in live_ids {
        let id = raw_id.trim();
        if id.is_empty() || list.iter().any(|m| m.id == id) {
            continue;
        }
        list.push(spec_for_dynamic_model_id(id, ThinkingLevel::High));
    }
    if let Some(cur) = current_model.map(str::trim).filter(|s| !s.is_empty())
        && !list.iter().any(|m| m.id == cur)
    {
        let mut custom = spec_for_dynamic_model_id(cur, current_thinking);
        custom.description = "Custom configured model".into();
        list.insert(0, custom);
    }
    list
}

/// Fetch live models from `GET <base_url>/models` with a short timeout, merging them onto the
/// 3 canonical user tiers; falls back cleanly to the offline 3-tier catalog on any error.
pub async fn fetch_enriched_model_catalog(
    base_url: &str,
    api_key: Option<String>,
    current_model: Option<&str>,
    current_thinking: ThinkingLevel,
) -> Vec<CanonicalModelSpec> {
    let mut cfg = AlexLlmConfig::new(
        base_url,
        current_model.unwrap_or(DEFAULT_MODEL),
        current_thinking,
    );
    cfg.api_key = api_key;
    cfg.connect_timeout = Duration::from_secs(2);
    let live_ids = match AlexLlmClient::new(cfg) {
        Ok(client) => tokio::time::timeout(Duration::from_secs(3), client.list_models())
            .await
            .ok()
            .and_then(|res| res.ok())
            .unwrap_or_default(),
        Err(_) => Vec::new(),
    };
    canonical_model_catalog(&live_ids, current_model, current_thinking)
}

/// Typed error emitted when input messages genuinely exceed the server's context window
/// even after shrinking `max_tokens`, signaling callers to compact history and retry.
#[derive(Debug, Clone)]
pub struct ContextOverflowError {
    pub max_context: Option<u64>,
    pub input_tokens: Option<u64>,
    pub detail: String,
}

impl std::fmt::Display for ContextOverflowError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "context overflow (input={:?}, max_context={:?}): {}", self.input_tokens, self.max_context, self.detail)
    }
}

impl std::error::Error for ContextOverflowError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextOverflowInfo {
    pub max_context: Option<u64>,
    pub input_tokens: Option<u64>,
}

/// Typed error hierarchy for LLM HTTP/SSE turns so callers distinguish overflow, media 400,
/// transient transport failures, incomplete streams, and fatal errors cleanly.
#[derive(Debug)]
pub enum LlmError {
    ContextOverflow(ContextOverflowError),
    MediaBadRequest { status: u16, detail: String },
    Transient { status: Option<u16>, detail: String },
    StreamIncomplete { detail: String },
    Fatal { status: Option<u16>, detail: String },
}

impl std::fmt::Display for LlmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ContextOverflow(ov) => write!(f, "{ov}"),
            Self::MediaBadRequest { status, detail } => write!(f, "LLM HTTP {status} media bad request: {detail}"),
            Self::Transient { status: Some(code), detail } => write!(f, "LLM transient HTTP {code}: {detail}"),
            Self::Transient { status: None, detail } => write!(f, "LLM transient transport error: {detail}"),
            Self::StreamIncomplete { detail } => write!(f, "LLM incomplete SSE stream: {detail}"),
            Self::Fatal { status: Some(code), detail } => write!(f, "LLM fatal HTTP {code}: {detail}"),
            Self::Fatal { status: None, detail } => write!(f, "LLM fatal error: {detail}"),
        }
    }
}

impl std::error::Error for LlmError {}

/// Per-request wire overrides (used for anti-spiral effort step-down, thinking-off Visual Verifier,
/// and thinking-off Stage-2 compaction without mutating the shared client config).
#[derive(Debug, Clone, Default)]
pub struct RequestOverrides {
    pub thinking_override: Option<ThinkingLevel>,
    pub temperature_override: Option<f64>,
    pub max_tokens_override: Option<u32>,
    pub disable_tools: bool,
}

/// Resolve the `x-alex-lane` traffic tag (`coding` | `talk` | `speak` | `reasoning` | `anchor`)
/// for SGLang `ExpertDistributionRecorder` telemetry (Lab Job 42 / 47; `"voice"` aliases `"speak"`).
/// Precedence: allowlisted `ALEX_LANE` env override -> model heuristic -> explicit caller hint.
pub fn resolve_alex_lane(model: &str, explicit: Option<&'static str>) -> &'static str {
    if let Ok(raw) = std::env::var("ALEX_LANE") {
        match raw.trim().to_ascii_lowercase().as_str() {
            "coding" => return "coding",
            "talk" => return "talk",
            "speak" | "voice" => return "speak",
            "reasoning" => return "reasoning",
            "anchor" => return "anchor",
            _ => {}
        }
    }
    let m = model.trim().to_ascii_lowercase();
    if m == "alex-voice"
        || m.ends_with("/alex-voice")
        || m == "alex-speak"
        || m.ends_with("/alex-speak")
    {
        return "speak";
    }
    if m == "alex-talk" || m.ends_with("/alex-talk") {
        return "talk";
    }
    if let Some(lane) = explicit {
        match lane {
            "coding" | "talk" | "speak" | "reasoning" | "anchor" => return lane,
            "voice" => return "speak",
            _ => {}
        }
    }
    "coding"
}

/// Per-call retry and budget controls for `stream_turn_with_opts`.
#[derive(Debug, Clone)]
pub struct StreamTurnOpts {
    pub known_input_tokens: Option<u64>,
    pub context_window_override: Option<u32>,
    pub overrides: RequestOverrides,
    /// Stable session identifier sent as `X-Alex-Session-ID` (+ `X-Session-ID` compat) for replica affinity.
    pub session_id: Option<String>,
    /// Parent session identifier sent as `X-Alex-Parent-Session-ID` on disposable `task` subagents.
    pub parent_session_id: Option<String>,
    /// Execution role header (`X-Alex-Role`: `"orchestrator"` or `"subagent"`).
    pub alex_role: Option<&'static str>,
    /// Speed tier mode (`X-Alex-Speed`: `"fast"` or `"standard"`).
    pub alex_speed: Option<&'static str>,
    /// Traffic lane tag (`x-alex-lane`: `"coding"` | `"talk"` | `"speak"` | `"reasoning"` | `"anchor"`; `"voice"` aliases `"speak"`).
    pub alex_lane: Option<&'static str>,
    /// 1-indexed turn counter within the active session (`x-alex-turn`).
    pub alex_turn: Option<u64>,
    /// Turn kind tag (`x-alex-turn-kind`: `"main"` | `"worker"` | `"verifier"` | `"snapshot"`).
    pub alex_turn_kind: Option<&'static str>,
    /// Hard context ceiling hint (`X-Alex-Context-Budget`: e.g. `65536` on disposable workers, `131072` on parent)
    /// so edge clamping never starves the 16K handoff room past the local `49152` soft wrap-up trigger.
    pub context_budget_hint: Option<u64>,
    /// When `true` (headless agent loop), mid-stream drops and incomplete streams (no `finish_reason`
    /// and no `[DONE]`) are replayed cleanly within the retry budget. When `false` (`alex-agentd`
    /// live streaming), never replays once deltas were emitted.
    pub replay_after_deltas: bool,
    pub max_transient_attempts: usize,
    pub retry_base_delay: Duration,
    pub retry_max_delay: Duration,
    pub outage_budget: Duration,
}

impl Default for StreamTurnOpts {
    fn default() -> Self {
        Self {
            known_input_tokens: None,
            context_window_override: None,
            overrides: RequestOverrides::default(),
            session_id: None,
            parent_session_id: None,
            alex_role: None,
            alex_speed: None,
            alex_lane: None,
            alex_turn: None,
            alex_turn_kind: None,
            context_budget_hint: None,
            replay_after_deltas: true,
            max_transient_attempts: MAX_TRANSIENT_RETRIES,
            retry_base_delay: Duration::from_millis(DEFAULT_RETRY_BASE_MS),
            retry_max_delay: Duration::from_millis(DEFAULT_RETRY_MAX_MS),
            outage_budget: Duration::from_secs(DEFAULT_OUTAGE_BUDGET_SECS),
        }
    }
}

/// Detect deterministic upstream vision/media preprocessor HTTP 500 errors (e.g. SGLang
/// channel-broadcast shape crashes on 1-channel images or unparseable image payloads) so the
/// harness immediately triggers `LlmError::MediaBadRequest` instead of burning 20m retrying
/// the exact same crashing payload.
pub fn is_deterministic_media_server_error(body: &str) -> bool {
    let low = body.to_ascii_lowercase();
    if low.contains("doesn't match the broadcast shape")
        || low.contains("does not match the broadcast shape")
        || low.contains("cannot identify image file")
        || low.contains("invalid image")
        || low.contains("unsupported image")
        || low.contains("corrupt image")
        || low.contains("truncated image")
    {
        return true;
    }
    let mentions_media = low.contains("image") || low.contains("vision") || low.contains("pixel_values");
    let mentions_shape = low.contains("shape") || low.contains("channel") || low.contains("broadcast");
    mentions_media && mentions_shape
}

/// Non-overflow HTTP 400 / 413 (or deterministic upstream vision-preprocessor HTTP 500)
/// when carrying inline media -> allow caller progressive degraded retry.
fn should_treat_as_media_bad_request(code: u16, has_images: bool, err_body: &str) -> bool {
    has_images
        && (code == 400 || code == 413 || (code == 500 && is_deterministic_media_server_error(err_body)))
}

/// Returns true if any message currently carries an inline multimodal media attachment
/// (image, audio, video, or media file).
pub fn messages_have_images(messages: &[ChatMessage]) -> bool {
    messages.iter().any(|m| match m {
        ChatMessage::User { parts } => parts.iter().any(ContentPart::is_multimodal),
        _ => false,
    })
}

/// Derive the canonical comma-separated `X-Alex-Capabilities` routing header value from the
/// outgoing conversation messages so multi-expert gateways (e.g. `llm.automagik.si` `adjudex`)
/// can route pure-text turns to fast text-only experts and multimodal turns to vision/audio
/// experts without ever sending media payloads to a text-only backend.
///
/// Always includes `"text"` first, followed by `"vision"` (for inline images, video, PDFs, or
/// non-audio binary media) and/or `"audio"` (for `InputAudio` or `audio/*` `MediaFile` parts)
/// in canonical order: `"text"`, `"text,vision"`, `"text,audio"`, or `"text,vision,audio"`.
pub fn detect_required_capabilities(messages: &[ChatMessage]) -> &'static str {
    let mut needs_vision = false;
    let mut needs_audio = false;
    for msg in messages {
        if let ChatMessage::User { parts } = msg {
            for part in parts {
                match part {
                    ContentPart::Text(_) => {}
                    ContentPart::ImagePng { .. } | ContentPart::ImageUrl { .. } => {
                        needs_vision = true;
                    }
                    ContentPart::InputAudio { .. } => {
                        needs_audio = true;
                    }
                    ContentPart::MediaFile { mime_type, .. } => {
                        let m = mime_type.trim().to_ascii_lowercase();
                        if m.starts_with("audio/") {
                            needs_audio = true;
                        } else {
                            // Images, video frames, PDFs, and other multimodal attachments require vision/omni.
                            needs_vision = true;
                        }
                    }
                }
            }
        }
    }
    match (needs_vision, needs_audio) {
        (false, false) => "text",
        (true, false) => "text,vision",
        (false, true) => "text,audio",
        (true, true) => "text,vision,audio",
    }
}

/// Default proactive inline media request-body byte budget (~10 MiB raw base64/URL payload)
/// so accumulated lossless PNGs never blow HTTP reverse-proxy / vLLM Rust frontend body limits.
pub const DEFAULT_MAX_MEDIA_REQUEST_BYTES: usize = 10 * 1024 * 1024;

/// Summary of selective media pruning (proactive byte-budget or HTTP 400 `MediaBadRequest` recovery).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrunedMediaReport {
    pub stubbed_count: usize,
    pub kept_images: usize,
    pub dropped_sha256s: Vec<String>,
    pub bytes_before: usize,
    pub bytes_after: usize,
}

fn inline_media_part_bytes(part: &ContentPart) -> Option<usize> {
    match part {
        ContentPart::ImagePng { data_url, .. } => Some(data_url.len()),
        ContentPart::ImageUrl { url, .. } => Some(url.len()),
        ContentPart::InputAudio { data_base64, .. } => Some(data_base64.len()),
        ContentPart::MediaFile { url_or_data, .. } => Some(url_or_data.len()),
        ContentPart::Text(_) => None,
    }
}

/// Total inline media payload bytes across `messages` (base64 / data-URI lengths).
pub fn estimate_inline_media_bytes(messages: &[ChatMessage]) -> usize {
    let mut total = 0usize;
    for m in messages {
        if let ChatMessage::User { parts } = m {
            for p in parts {
                if let Some(b) = inline_media_part_bytes(p) {
                    total = total.saturating_add(b);
                }
            }
        }
    }
    total
}

fn stub_single_media_part(p: &mut ContentPart, reason: &str) -> Option<Option<String>> {
    match p {
        ContentPart::ImagePng { sha256, width, height, .. } => {
            let full_sha = sha256.clone();
            let short = &full_sha[..full_sha.len().min(12)];
            let w = *width;
            let h = *height;
            *p = ContentPart::Text(format!(
                "[earlier PNG omitted ({reason}): {w}x{h} sha256={short}; re-open with view_image if needed]"
            ));
            Some(Some(full_sha))
        }
        ContentPart::ImageUrl { url, .. } => {
            let kind = if url.starts_with("data:") { "inline-image" } else { "remote-image" };
            *p = ContentPart::Text(format!("[{kind} omitted ({reason})]"));
            Some(None)
        }
        ContentPart::InputAudio { format, data_base64 } => {
            let bytes = data_base64.len() * 3 / 4;
            let fmt = format.clone();
            *p = ContentPart::Text(format!(
                "[audio omitted ({reason}): format={fmt}, ~{bytes} bytes]"
            ));
            Some(None)
        }
        ContentPart::MediaFile { mime_type, filename, .. } => {
            let label = filename.as_deref().unwrap_or("attachment").to_string();
            let mime = mime_type.clone();
            *p = ContentPart::Text(format!("[media omitted ({reason}): {label} ({mime})]"));
            Some(None)
        }
        ContentPart::Text(_) => None,
    }
}

#[derive(Debug, Clone)]
struct MediaSlot {
    msg_idx: usize,
    part_idx: usize,
    bytes: usize,
    is_full_frame_png: bool,
    sha256: Option<String>,
}

fn collect_media_slots(messages: &[ChatMessage]) -> Vec<MediaSlot> {
    let mut slots = Vec::new();
    for (msg_idx, m) in messages.iter().enumerate() {
        if let ChatMessage::User { parts } = m {
            for (part_idx, p) in parts.iter().enumerate() {
                let Some(bytes) = inline_media_part_bytes(p) else {
                    continue;
                };
                let is_zoom_label = part_idx > 0
                    && matches!(&parts[part_idx - 1], ContentPart::Text(t) if t.contains("#zoom("));
                let sha256 = match p {
                    ContentPart::ImagePng { sha256, .. } => Some(sha256.clone()),
                    _ => None,
                };
                let is_full_frame_png = sha256.is_some() && !is_zoom_label;
                slots.push(MediaSlot {
                    msg_idx,
                    part_idx,
                    bytes,
                    is_full_frame_png,
                    sha256,
                });
            }
        }
    }
    slots
}

/// Mark up to `keep_newest_full_frames` **distinct** newest full-frame PNGs as protected
/// (so duplicate occurrences of the same SHA never consume multiple protection slots or evict
/// unique frames). Falls back to newest non-full-frame media only if zero full-frame PNGs exist.
fn mark_protected_slots(slots: &[MediaSlot], keep_newest_full_frames: usize) -> Vec<bool> {
    let mut protected = vec![false; slots.len()];
    if keep_newest_full_frames == 0 {
        return protected;
    }
    let mut protected_shas = std::collections::HashSet::with_capacity(keep_newest_full_frames);
    for (idx, slot) in slots.iter().enumerate().rev() {
        if protected_shas.len() >= keep_newest_full_frames {
            break;
        }
        if slot.is_full_frame_png
            && let Some(sha) = &slot.sha256
            && protected_shas.insert(sha.as_str())
        {
            protected[idx] = true;
        }
    }
    if protected_shas.is_empty() {
        for idx in (0..slots.len()).rev().take(keep_newest_full_frames) {
            protected[idx] = true;
        }
    }
    protected
}

/// Compute which slots in `slots` would be stubbed by `prune_oldest_media_for_budget`, returning
/// `(protected, stubbed_flags, bytes_before, bytes_after)`. Shared between live pruning and
/// deduplication simulation so both use the exact same two-pass eviction rule.
fn compute_pruned_slot_flags(
    slots: &[MediaSlot],
    max_media_bytes: usize,
    keep_newest_full_frames: usize,
) -> (Vec<bool>, Vec<bool>, usize, usize) {
    let bytes_before: usize = slots.iter().map(|s| s.bytes).fold(0usize, usize::saturating_add);
    let protected = mark_protected_slots(slots, keep_newest_full_frames);
    let mut stubbed_flags = vec![false; slots.len()];
    if max_media_bytes == 0 || bytes_before <= max_media_bytes || slots.is_empty() {
        return (protected, stubbed_flags, bytes_before, bytes_before);
    }

    let mut cur_bytes = bytes_before;
    // Pass 1: drop oldest non-protected media (zoom crops & older full frames) until within budget.
    for (idx, slot) in slots.iter().enumerate() {
        if cur_bytes <= max_media_bytes {
            break;
        }
        if protected[idx] {
            continue;
        }
        stubbed_flags[idx] = true;
        cur_bytes = cur_bytes.saturating_sub(slot.bytes);
    }

    // Pass 2: if protected newest media alone still exceed `max_media_bytes`, drop oldest protected
    // items too — including the final item if it alone exceeds the cap — so `bytes_after <= max_media_bytes`
    // is strictly enforced whenever a positive budget is configured.
    if cur_bytes > max_media_bytes {
        for (idx, slot) in slots.iter().enumerate() {
            if cur_bytes <= max_media_bytes {
                break;
            }
            if protected[idx] && !stubbed_flags[idx] {
                stubbed_flags[idx] = true;
                cur_bytes = cur_bytes.saturating_sub(slot.bytes);
            }
        }
    }

    (protected, stubbed_flags, bytes_before, cur_bytes)
}

/// Simulate `prune_oldest_media_for_budget` over `existing_messages` plus a candidate tail of
/// `(sha256, data_url_bytes, is_full_frame_png)` attachments and return the exact set of
/// full-frame PNG SHA-256s that are BOTH protected in the newest `keep_newest_full_frames`
/// distinct full-frame window AND survive byte-budget eviction under `max_media_bytes`.
pub fn simulate_surviving_full_frame_png_shas(
    existing_messages: &[ChatMessage],
    candidate_tail: &[(Option<&str>, usize, bool)],
    max_media_bytes: usize,
    keep_newest_full_frames: usize,
) -> std::collections::HashSet<String> {
    let mut slots = collect_media_slots(existing_messages);
    slots.reserve(candidate_tail.len());
    for (tail_idx, &(sha, bytes, is_full_frame_png)) in candidate_tail.iter().enumerate() {
        slots.push(MediaSlot {
            msg_idx: existing_messages.len(),
            part_idx: tail_idx,
            bytes,
            is_full_frame_png,
            sha256: sha.map(str::to_string),
        });
    }
    let (protected, stubbed, _, _) =
        compute_pruned_slot_flags(&slots, max_media_bytes, keep_newest_full_frames);
    let mut surviving = std::collections::HashSet::new();
    for (idx, slot) in slots.iter().enumerate() {
        if slot.is_full_frame_png
            && protected[idx]
            && !stubbed[idx]
            && let Some(sha) = &slot.sha256
        {
            surviving.insert(sha.clone());
        }
    }
    surviving
}

/// Proactively prune oldest inline media when total media payload exceeds `max_media_bytes`,
/// preserving up to `keep_newest_full_frames` distinct newest full-frame PNGs (zero mutation when under cap).
pub fn prune_oldest_media_for_budget(
    messages: &mut [ChatMessage],
    max_media_bytes: usize,
    keep_newest_full_frames: usize,
    reason: &str,
) -> PrunedMediaReport {
    let slots = collect_media_slots(messages);
    let (_, stubbed_flags, bytes_before, bytes_after) =
        compute_pruned_slot_flags(&slots, max_media_bytes, keep_newest_full_frames);
    if !stubbed_flags.iter().any(|&f| f) {
        return PrunedMediaReport {
            stubbed_count: 0,
            kept_images: slots.len(),
            dropped_sha256s: Vec::new(),
            bytes_before,
            bytes_after,
        };
    }

    let mut dropped_sha256s = Vec::new();
    let mut stubbed_count = 0usize;
    for (idx, slot) in slots.iter().enumerate() {
        if !stubbed_flags[idx] {
            continue;
        }
        if let ChatMessage::User { parts } = &mut messages[slot.msg_idx]
            && let Some(sha_opt) = stub_single_media_part(&mut parts[slot.part_idx], reason)
        {
            if let Some(sha) = sha_opt {
                dropped_sha256s.push(sha);
            }
            stubbed_count += 1;
        }
    }

    PrunedMediaReport {
        stubbed_count,
        kept_images: slots.len().saturating_sub(stubbed_count),
        dropped_sha256s,
        bytes_before,
        bytes_after,
    }
}

/// Selective HTTP 400 `MediaBadRequest` recovery: stub older media while preserving up to
/// `keep_newest_full_frames` newest full-frame PNGs (passing `0` stubs all media parts).
pub fn stub_oldest_images_keeping_newest(
    messages: &mut [ChatMessage],
    keep_newest_full_frames: usize,
) -> PrunedMediaReport {
    let slots = collect_media_slots(messages);
    let bytes_before: usize = slots.iter().map(|s| s.bytes).fold(0usize, usize::saturating_add);
    if slots.is_empty() {
        return PrunedMediaReport::default();
    }

    let protected = mark_protected_slots(&slots, keep_newest_full_frames);

    let mut cur_bytes = bytes_before;
    let mut dropped_sha256s = Vec::new();
    let mut stubbed_count = 0usize;
    for (idx, slot) in slots.iter().enumerate() {
        if protected[idx] {
            continue;
        }
        if let ChatMessage::User { parts } = &mut messages[slot.msg_idx]
            && let Some(sha_opt) =
                stub_single_media_part(&mut parts[slot.part_idx], "HTTP 400 media rejection")
        {
            if let Some(sha) = sha_opt {
                dropped_sha256s.push(sha);
            }
            stubbed_count += 1;
            cur_bytes = cur_bytes.saturating_sub(slot.bytes);
        }
    }

    PrunedMediaReport {
        stubbed_count,
        kept_images: slots.len().saturating_sub(stubbed_count),
        dropped_sha256s,
        bytes_before,
        bytes_after: cur_bytes,
    }
}

/// Replace all inline media parts in `messages` with text stubs (P-V4 non-overflow HTTP 400 fallback).
pub fn stub_images_in_messages(messages: &mut [ChatMessage]) -> usize {
    stub_oldest_images_keeping_newest(messages, 0).stubbed_count
}

/// Estimate Qwen4VL vision tokens for an inline lossless PNG (`patch_size=16`, `merge_size=2` -> 32x32px stride).
pub fn estimate_image_tokens(width: u32, height: u32) -> u64 {
    let patches = ((width as u64).div_ceil(32) * (height as u64).div_ceil(32)).max(64);
    patches.clamp(64, 4_096)
}

/// Conservative fast token estimator for `messages` + `tools` (~3 bytes/token + Qwen4VL 32x32px stride).
pub fn estimate_messages_tokens(messages: &[ChatMessage], tools: &[ToolDef]) -> u64 {
    let mut bytes = 0u64;
    let mut fixed = 0u64;
    for m in messages {
        fixed += 8;
        match m {
            ChatMessage::System(s) => bytes += s.len() as u64,
            ChatMessage::User { parts } => {
                for p in parts {
                    match p {
                        ContentPart::Text(t) => bytes += t.len() as u64,
                        ContentPart::ImagePng { width, height, .. } => {
                            fixed += estimate_image_tokens(*width, *height);
                        }
                        ContentPart::ImageUrl { .. } => {
                            fixed += 1_024;
                        }
                        ContentPart::InputAudio { data_base64, .. } => {
                            // ~32 KB/s PCM/compressed audio -> ~25 tokens/sec conservative budget.
                            let raw_bytes = (data_base64.len() as u64 * 3) / 4;
                            fixed += (raw_bytes / 1_024).clamp(64, 8_192);
                        }
                        ContentPart::MediaFile { url_or_data, .. } => {
                            let raw_bytes = (url_or_data.len() as u64 * 3) / 4;
                            fixed += (raw_bytes / 1_024).clamp(128, 8_192);
                        }
                    }
                }
            }
            ChatMessage::Assistant { content, reasoning_content, tool_calls } => {
                if let Some(c) = content {
                    bytes += c.len() as u64;
                }
                if let Some(rc) = reasoning_content {
                    bytes += rc.len() as u64;
                }
                for tc in tool_calls {
                    fixed += 12;
                    bytes += (tc.name.len() + tc.arguments.len()) as u64;
                }
            }
            ChatMessage::Tool { name, content, .. } => {
                bytes += (name.len() + content.len()) as u64;
            }
        }
    }
    for td in tools {
        fixed += 16;
        bytes += (td.name.len() + td.description.len()) as u64;
        if let Ok(s) = serde_json::to_string(&td.parameters) {
            bytes += s.len() as u64;
        }
    }
    fixed + bytes.div_ceil(3)
}

/// Dynamically clamp `max_tokens` so `estimated_input_tokens + max_tokens + safety_margin <= context_window`.
pub fn clamp_max_tokens(configured_max_tokens: u32, context_window: u32, estimated_input_tokens: u64) -> u32 {
    let ctx = context_window as u64;
    let margin = CONTEXT_SAFETY_MARGIN.min(ctx / 8);
    let remaining = ctx.saturating_sub(estimated_input_tokens.saturating_add(margin));
    let floor = MIN_OUTPUT_TOKENS.min(configured_max_tokens).min((ctx / 4).max(256) as u32) as u64;
    if remaining == 0 {
        // Signal severe pressure by clamping to a small probe; caller compacts if needed.
        floor.min(1_024) as u32
    } else if remaining < floor {
        remaining.max(256) as u32
    } else {
        (configured_max_tokens as u64).min(remaining) as u32
    }
}

/// Parse SGLang / vLLM / OpenAI / llama.cpp HTTP 400 context-overflow messages to recover exact budgets.
pub fn parse_context_overflow(err_body: &str) -> Option<ContextOverflowInfo> {
    let lower = err_body.to_ascii_lowercase();
    let is_overflow = lower.contains("context length")
        || lower.contains("context size")
        || lower.contains("maximum context")
        || lower.contains("max_tokens") && lower.contains("exceed")
        || lower.contains("prompt is too long");
    if !is_overflow {
        return None;
    }

    let first_num_after = |haystack: &str, needle: &str| -> Option<u64> {
        let pos = haystack.find(needle)?;
        let rest = &haystack[pos + needle.len()..];
        let digits: String = rest
            .chars()
            .skip_while(|c| !c.is_ascii_digit())
            .take_while(|c| c.is_ascii_digit())
            .collect();
        digits.parse::<u64>().ok()
    };

    let last_num_before = |haystack: &str, needle: &str| -> Option<u64> {
        let pos = haystack.find(needle)?;
        let prefix = haystack[..pos].trim_end();
        let digits_rev: String = prefix
            .chars()
            .rev()
            .skip_while(|c| !c.is_ascii_digit())
            .take_while(|c| c.is_ascii_digit())
            .collect();
        let digits: String = digits_rev.chars().rev().collect();
        digits.parse::<u64>().ok()
    };

    let max_context = first_num_after(&lower, "max context length of")
        .or_else(|| first_num_after(&lower, "maximum context length is"))
        .or_else(|| first_num_after(&lower, "context size ("))
        .or_else(|| first_num_after(&lower, "context length is"))
        .or_else(|| first_num_after(&lower, "context length of"));

    let input_tokens = last_num_before(&lower, " input +")
        .or_else(|| last_num_before(&lower, " in the messages"))
        .or_else(|| first_num_after(&lower, "messages resulted in"))
        .or_else(|| first_num_after(&lower, "input tokens ("))
        .or_else(|| first_num_after(&lower, "your messages have"));

    Some(ContextOverflowInfo { max_context, input_tokens })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThinkingLevel {
    Off,
    Low,
    Medium,
    High,
    XHigh,
}

impl ThinkingLevel {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "false" | "0" => Ok(Self::Off),
            "minimal" | "low" => Ok(Self::Low),
            "medium" | "med" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "xhigh" | "max" => Ok(Self::XHigh),
            other => bail!("unknown thinking level {other:?} (expected off, low, medium, high, xhigh)"),
        }
    }

    pub fn is_thinking(self) -> bool {
        !matches!(self, Self::Off)
    }

    /// Maps Alex effort levels cleanly to Qwen4's native `{low, high, xhigh}`.
    pub fn qwen4_effort(self) -> Option<&'static str> {
        match self {
            Self::Off => None,
            Self::Low => Some("low"),
            Self::Medium | Self::High => Some("high"),
            Self::XHigh => Some("xhigh"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::XHigh => "xhigh",
        }
    }
}

/// Official Qwen4-35B-A3B sampling parameters (fail-closed typed contract).
#[derive(Debug, Clone, PartialEq)]
pub struct SamplingProfile {
    pub enable_thinking: bool,
    pub preserve_thinking: bool,
    pub reasoning_effort: Option<&'static str>,
    pub temperature: f64,
    pub top_p: f64,
    pub top_k: u32,
    pub presence_penalty: Option<f64>,
}

impl SamplingProfile {
    /// Construct the empirically verified official Qwen4 sampling profile for `thinking`.
    pub fn for_qwen4(thinking: ThinkingLevel) -> Self {
        match thinking {
            ThinkingLevel::Off => Self {
                enable_thinking: false,
                preserve_thinking: false,
                reasoning_effort: None,
                temperature: 0.7,
                top_p: 0.80,
                top_k: 20,
                presence_penalty: Some(1.5),
            },
            level => Self {
                enable_thinking: true,
                preserve_thinking: true,
                reasoning_effort: level.qwen4_effort(),
                temperature: 1.0,
                top_p: 0.95,
                top_k: 20,
                presence_penalty: None,
            },
        }
    }
}

#[derive(Debug, Clone)]
pub struct AlexLlmConfig {
    pub base_url: String,
    pub model: String,
    pub api_key: Option<String>,
    pub thinking: ThinkingLevel,
    pub sampling: SamplingProfile,
    pub max_tokens: u32,
    pub context_window: u32,
    /// Charter zero-retention default: `false`.
    pub store: bool,
    pub system_prompt: Option<String>,
    pub connect_timeout: Duration,
}

impl AlexLlmConfig {
    pub fn new(base_url: impl Into<String>, model: impl Into<String>, thinking: ThinkingLevel) -> Self {
        let model = model.into();
        let max_tokens = default_max_tokens_for_model(&model);
        let context_window = default_context_window_for_model(&model);
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            model,
            api_key: resolve_api_key(None, None),
            thinking,
            sampling: SamplingProfile::for_qwen4(thinking),
            max_tokens,
            context_window,
            store: false,
            system_prompt: None,
            connect_timeout: Duration::from_secs(30),
        }
    }

    pub fn from_env() -> Result<Self> {
        let base_url = crate::auth::resolve_base_url(None);
        let model = std::env::var("ALEX_MODEL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_MODEL.to_string());
        let thinking = match std::env::var("ALEX_THINKING").ok().filter(|s| !s.trim().is_empty()) {
            Some(v) => ThinkingLevel::parse(&v)?,
            None => ThinkingLevel::High,
        };
        let mut cfg = Self::new(base_url, model, thinking);
        if let Some(mt) = std::env::var("ALEX_MAX_TOKENS").ok().and_then(|s| s.parse::<u32>().ok()) {
            cfg.max_tokens = mt;
        }
        if let Some(cw) = std::env::var("ALEX_CONTEXT_WINDOW").ok().and_then(|s| s.parse::<u32>().ok()) {
            cfg.context_window = cw;
        }
        if let Some(sys) = std::env::var("ALEX_SYSTEM").ok().filter(|s| !s.trim().is_empty()) {
            cfg.system_prompt = Some(sys);
        }
        Ok(cfg)
    }

    pub fn with_thinking(mut self, thinking: ThinkingLevel) -> Self {
        self.thinking = thinking;
        self.sampling = SamplingProfile::for_qwen4(thinking);
        self
    }

    pub fn chat_completions_url(&self) -> String {
        format!("{}/chat/completions", self.base_url.trim_end_matches('/'))
    }

    pub fn models_url(&self) -> String {
        format!("{}/models", self.base_url.trim_end_matches('/'))
    }
}

/// Resolve the Alex / Automagik API key along with a human-readable source label.
pub fn resolve_api_key_with_source(explicit: Option<&str>, env_override: Option<&str>) -> Option<(String, String)> {
    if let Some(k) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Some((k.to_string(), "explicit".to_string()));
    }
    if let Some(var) = env_override
        && let Ok(v) = std::env::var(var)
        && !v.trim().is_empty()
    {
        return Some((v.trim().to_string(), format!("env:{var}")));
    }
    for var in ["AUTOMAGIK_LLM_API_KEY", "ALEX_API_KEY", "OPENAI_API_KEY"] {
        if let Ok(v) = std::env::var(var)
            && !v.trim().is_empty()
        {
            return Some((v.trim().to_string(), format!("env:{var}")));
        }
    }
    if let Some((secret, path)) =
        crate::auth::load_arca_secret(&["automagik_llm_api_key", "alex_api_key", "openai_api_key"])
    {
        return Some((secret, format!("arca-secret:{}", path.display())));
    }
    if let Some((creds, path)) = crate::auth::load_credentials_with_path(None)
        && let Some(k) = creds.trimmed_api_key()
    {
        return Some((k.to_string(), path.display().to_string()));
    }
    None
}

/// Resolve the Alex / Automagik API key from explicit value, env vars, Arca tmpfs secrets, or `~/.alex/credentials.json`.
pub fn resolve_api_key(explicit: Option<&str>, env_override: Option<&str>) -> Option<String> {
    resolve_api_key_with_source(explicit, env_override).map(|(k, _)| k)
}

pub fn load_alex_credentials_key() -> Option<String> {
    let creds = crate::auth::load_credentials(None)?;
    creds.trimmed_api_key().map(str::to_string)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContentPart {
    Text(String),
    /// Native inline raw PNG (`data:image/png;base64,...`) — NEVER WebP, NEVER sidecar!
    ImagePng {
        data_url: String,
        sha256: String,
        width: u32,
        height: u32,
    },
    /// General image URL or inline data URL (`image/png`, `image/jpeg`, `image/webp`, `image/gif`, `https://...`).
    ImageUrl {
        url: String,
        detail: Option<String>,
    },
    /// Native audio input (`wav`, `mp3`, `ogg`, `webm`, `flac`, `pcm16` base64 payload — OpenAI `input_audio` wire contract).
    InputAudio {
        data_base64: String,
        format: String,
    },
    /// Native video / document / binary media payload (`video/mp4`, `video/webm`, `application/pdf`, etc.).
    MediaFile {
        mime_type: String,
        filename: Option<String>,
        url_or_data: String,
    },
}

impl ContentPart {
    pub fn from_png(png: &StoredPng) -> Self {
        Self::ImagePng {
            data_url: png.to_data_url(),
            sha256: png.sha256.clone(),
            width: png.width,
            height: png.height,
        }
    }

    pub fn is_multimodal(&self) -> bool {
        !matches!(self, Self::Text(_))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub arguments: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChatMessage {
    System(String),
    User {
        parts: Vec<ContentPart>,
    },
    Assistant {
        content: Option<String>,
        /// Verbatim reasoning_content from the model — ALWAYS replayed on every assistant turn,
        /// including turns with `tool_calls`.
        reasoning_content: Option<String>,
        tool_calls: Vec<ToolCall>,
    },
    Tool {
        tool_call_id: String,
        name: String,
        content: String,
    },
}

impl ChatMessage {
    pub fn user_text(text: impl Into<String>) -> Self {
        Self::User { parts: vec![ContentPart::Text(text.into())] }
    }

    pub fn user_parts(parts: Vec<ContentPart>) -> Self {
        if parts.is_empty() {
            Self::user_text("")
        } else {
            Self::User { parts }
        }
    }

    pub fn user_png(caption: impl Into<String>, png: &StoredPng) -> Self {
        Self::User { parts: vec![ContentPart::Text(caption.into()), ContentPart::from_png(png)] }
    }

    /// Serialize to OpenAI Chat Completions wire JSON while strictly enforcing Full-Think replay
    /// and preserving native omnipresent multimodal parts (image, audio, video, file).
    pub fn to_wire_json(&self) -> Value {
        match self {
            ChatMessage::System(text) => json!({
                "role": "system",
                "content": text,
            }),
            ChatMessage::User { parts } => {
                if parts.len() == 1
                    && let ContentPart::Text(t) = &parts[0]
                {
                    return json!({ "role": "user", "content": t });
                }
                let arr: Vec<Value> = parts
                    .iter()
                    .map(|p| match p {
                        ContentPart::Text(t) => json!({ "type": "text", "text": t }),
                        ContentPart::ImagePng { data_url, .. } => json!({
                            "type": "image_url",
                            "image_url": { "url": data_url }
                        }),
                        ContentPart::ImageUrl { url, detail } => {
                            let mut img = serde_json::Map::new();
                            img.insert("url".into(), json!(url));
                            if let Some(d) = detail {
                                img.insert("detail".into(), json!(d));
                            }
                            json!({ "type": "image_url", "image_url": Value::Object(img) })
                        }
                        ContentPart::InputAudio { data_base64, format } => json!({
                            "type": "input_audio",
                            "input_audio": {
                                "data": data_base64,
                                "format": format,
                            }
                        }),
                        ContentPart::MediaFile { mime_type, filename, url_or_data } => {
                            if mime_type.starts_with("video/") {
                                json!({
                                    "type": "video_url",
                                    "video_url": { "url": url_or_data }
                                })
                            } else {
                                let mut f = serde_json::Map::new();
                                f.insert("file_data".into(), json!(url_or_data));
                                if let Some(name) = filename {
                                    f.insert("filename".into(), json!(name));
                                }
                                json!({ "type": "file", "file": Value::Object(f) })
                            }
                        }
                    })
                    .collect();
                json!({ "role": "user", "content": arr })
            }
            ChatMessage::Assistant { content, reasoning_content, tool_calls } => {
                let mut obj = serde_json::Map::new();
                obj.insert("role".into(), json!("assistant"));
                obj.insert("content".into(), json!(content.as_deref().unwrap_or("")));
                // CRITICAL INVARIANT: NEVER strip reasoning_content on tool-call or follow-up turns!
                if let Some(rc) = reasoning_content {
                    obj.insert("reasoning_content".into(), json!(rc));
                }
                if !tool_calls.is_empty() {
                    let calls: Vec<Value> = tool_calls
                        .iter()
                        .map(|tc| {
                            json!({
                                "id": tc.id,
                                "type": "function",
                                "function": {
                                    "name": tc.name,
                                    "arguments": tc.arguments,
                                }
                            })
                        })
                        .collect();
                    obj.insert("tool_calls".into(), Value::Array(calls));
                }
                Value::Object(obj)
            }
            ChatMessage::Tool { tool_call_id, name, content } => json!({
                "role": "tool",
                "tool_call_id": tool_call_id,
                "name": name,
                "content": content,
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolDef {
    pub name: String,
    pub description: String,
    pub parameters: Value,
}

impl ToolDef {
    pub fn to_wire_json(&self) -> Value {
        json!({
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            }
        })
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub cached_tokens: u64,
    pub reasoning_tokens: u64,
    /// True iff the upstream inference engine explicitly reported a numeric cached-token count
    /// (including `0`). When `false` (e.g. `prompt_tokens_details: null` or omitted), callers
    /// MUST NOT treat `cached_tokens == 0` as a confirmed 0% KV-cache hit or cache thrash.
    #[serde(default, skip_serializing_if = "is_false")]
    pub cached_tokens_reported: bool,
    /// Prompt tokens across turns where `cached_tokens_reported` was `true`.
    /// When `None` (single-turn structs), [`TokenUsage::measured_prompt_tokens`] uses
    /// `prompt_tokens` iff `cached_tokens_reported` is `true`, otherwise `0`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_reported_prompt_tokens: Option<u64>,
}

impl TokenUsage {
    /// Prompt tokens from turns where the backend actually reported `cached_tokens`.
    pub fn measured_prompt_tokens(&self) -> u64 {
        match self.cached_reported_prompt_tokens {
            Some(n) => n,
            None => {
                if self.cached_tokens_reported {
                    self.prompt_tokens
                } else {
                    0
                }
            }
        }
    }

    pub fn add(&mut self, other: &TokenUsage) {
        let self_measured = self.measured_prompt_tokens();
        let other_measured = other.measured_prompt_tokens();
        self.prompt_tokens += other.prompt_tokens;
        self.completion_tokens += other.completion_tokens;
        self.cached_tokens += other.cached_tokens;
        self.reasoning_tokens += other.reasoning_tokens;
        self.cached_tokens_reported |= other.cached_tokens_reported;
        self.cached_reported_prompt_tokens = Some(self_measured.saturating_add(other_measured));
    }

    /// Non-cached input tokens (matching `omp` / `realism-bench` accounting).
    pub fn uncached_input(&self) -> u64 {
        self.prompt_tokens.saturating_sub(self.cached_tokens)
    }
}

/// Structured incident record emitted on every transient LLM retry or outage exhaustion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryIncident {
    pub ts_utc_ms: u64,
    pub attempt: u32,
    pub max_attempts: u32,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    pub delay_ms: u64,
    pub elapsed_outage_ms: u64,
    pub outage_budget_ms: u64,
    pub endpoint: String,
    pub model: String,
    pub exhausted: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamEvent<'a> {
    ReasoningDelta(&'a str),
    ContentDelta(&'a str),
    RetryIncident(&'a RetryIncident),
}

/// Strictly allowlisted gateway/timing & closed-loop backpressure response headers (NEVER secrets).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GatewayHeaders {
    #[serde(rename = "x-litellm-gateway", skip_serializing_if = "Option::is_none")]
    pub x_litellm_gateway: Option<String>,
    #[serde(rename = "x-litellm-response-duration-ms", skip_serializing_if = "Option::is_none")]
    pub x_litellm_response_duration_ms: Option<f64>,
    #[serde(rename = "x-litellm-overhead-duration-ms", skip_serializing_if = "Option::is_none")]
    pub x_litellm_overhead_duration_ms: Option<f64>,
    #[serde(rename = "x-litellm-call-id", skip_serializing_if = "Option::is_none")]
    pub x_litellm_call_id: Option<String>,
    #[serde(rename = "server-timing", skip_serializing_if = "Option::is_none")]
    pub server_timing: Option<String>,
    #[serde(rename = "x-alex-pool-served", skip_serializing_if = "Option::is_none")]
    pub x_alex_pool_served: Option<String>,
    #[serde(rename = "x-alex-speed-applied", skip_serializing_if = "Option::is_none")]
    pub x_alex_speed_applied: Option<String>,
    #[serde(rename = "x-alex-context-window", skip_serializing_if = "Option::is_none")]
    pub x_alex_context_window: Option<u32>,
    #[serde(rename = "x-alex-max-output-tokens", skip_serializing_if = "Option::is_none")]
    pub x_alex_max_output_tokens: Option<u32>,
    #[serde(rename = "x-alex-kv-pressure", skip_serializing_if = "Option::is_none")]
    pub x_alex_kv_pressure: Option<f64>,
    #[serde(rename = "x-alex-recommended-workers", skip_serializing_if = "Option::is_none")]
    pub x_alex_recommended_workers: Option<usize>,
    #[serde(rename = "x-alex-energy-wh", skip_serializing_if = "Option::is_none")]
    pub x_alex_energy_wh: Option<f64>,
    #[serde(rename = "x-alex-cost-usd", skip_serializing_if = "Option::is_none")]
    pub x_alex_cost_usd: Option<f64>,
    /// Served checkpoint generation identifier (`x-alex-checkpoint-gen`, Lab Job 42).
    #[serde(rename = "x-alex-checkpoint-gen", skip_serializing_if = "Option::is_none")]
    pub x_alex_checkpoint_gen: Option<String>,
    /// Gateway KV-contract capability (`x-alex-kv-contract`, e.g. `"h0-frozen/1"`, Lab Job 38).
    #[serde(rename = "x-alex-kv-contract", skip_serializing_if = "Option::is_none")]
    pub x_alex_kv_contract: Option<String>,
    #[serde(rename = "x-alex-h0-sha", skip_serializing_if = "Option::is_none")]
    pub x_alex_h0_sha: Option<String>,
    #[serde(rename = "x-alex-replica", skip_serializing_if = "Option::is_none")]
    pub x_alex_replica: Option<String>,
    #[serde(rename = "x-alex-render", skip_serializing_if = "Option::is_none")]
    pub x_alex_render: Option<String>,
    #[serde(rename = "x-alex-effort-applied", skip_serializing_if = "Option::is_none")]
    pub x_alex_effort_applied: Option<String>,
    #[serde(rename = "x-alex-router-escalated", skip_serializing_if = "Option::is_none")]
    pub x_alex_router_escalated: Option<bool>,
    #[serde(rename = "x-alex-router-spin-cut", skip_serializing_if = "Option::is_none")]
    pub x_alex_router_spin_cut: Option<bool>,
}

impl GatewayHeaders {
    pub fn from_response_headers(headers: &HeaderMap) -> Self {
        let get_str = |name: &str| -> Option<String> {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        let get_ms = |name: &str| -> Option<f64> {
            let raw = get_str(name)?;
            let cleaned = raw.trim_end_matches("ms").trim();
            cleaned.parse::<f64>().ok().filter(|v| v.is_finite())
        };
        let get_u32 = |name: &str| -> Option<u32> { get_str(name)?.parse::<u32>().ok() };
        let get_usize = |name: &str| -> Option<usize> { get_str(name)?.parse::<usize>().ok() };
        let get_nonneg_f64 = |name: &str| -> Option<f64> {
            get_str(name)?.parse::<f64>().ok().filter(|v| v.is_finite() && *v >= 0.0)
        };
        let get_bool = |name: &str| -> Option<bool> {
            match get_str(name)?.to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" => Some(true),
                "0" | "false" | "no" => Some(false),
                _ => None,
            }
        };
        Self {
            x_litellm_gateway: get_str("x-litellm-gateway"),
            x_litellm_response_duration_ms: get_ms("x-litellm-response-duration-ms"),
            x_litellm_overhead_duration_ms: get_ms("x-litellm-overhead-duration-ms"),
            x_litellm_call_id: get_str("x-litellm-call-id"),
            server_timing: get_str("server-timing"),
            x_alex_pool_served: get_str("x-alex-pool-served"),
            x_alex_speed_applied: get_str("x-alex-speed-applied"),
            x_alex_context_window: get_u32("x-alex-context-window"),
            x_alex_max_output_tokens: get_u32("x-alex-max-output-tokens"),
            x_alex_kv_pressure: get_nonneg_f64("x-alex-kv-pressure"),
            x_alex_recommended_workers: get_usize("x-alex-recommended-workers"),
            x_alex_energy_wh: get_nonneg_f64("x-alex-energy-wh"),
            x_alex_cost_usd: get_nonneg_f64("x-alex-cost-usd"),
            x_alex_checkpoint_gen: get_str("x-alex-checkpoint-gen"),
            x_alex_kv_contract: get_str("x-alex-kv-contract"),
            x_alex_h0_sha: get_str("x-alex-h0-sha"),
            x_alex_replica: get_str("x-alex-replica"),
            x_alex_render: get_str("x-alex-render"),
            x_alex_effort_applied: get_str("x-alex-effort-applied")
                .or_else(|| get_str("x-alex-effort")),
            x_alex_router_escalated: get_bool("x-alex-router-escalated")
                .or_else(|| get_bool("x-alex-escalated")),
            x_alex_router_spin_cut: get_bool("x-alex-router-spin-cut")
                .or_else(|| get_bool("x-alex-spin-loop-cut")),
        }
    }

    /// True when the gateway advertises frozen-H0 KV-safe mid-session reasoning-effort switching.
    pub fn has_h0_frozen_contract(&self) -> bool {
        self.x_alex_kv_contract.as_deref() == Some("h0-frozen/1")
    }

    pub fn is_empty(&self) -> bool {
        self.x_litellm_gateway.is_none()
            && self.x_litellm_response_duration_ms.is_none()
            && self.x_litellm_overhead_duration_ms.is_none()
            && self.x_litellm_call_id.is_none()
            && self.server_timing.is_none()
            && self.x_alex_pool_served.is_none()
            && self.x_alex_speed_applied.is_none()
            && self.x_alex_context_window.is_none()
            && self.x_alex_max_output_tokens.is_none()
            && self.x_alex_kv_pressure.is_none()
            && self.x_alex_recommended_workers.is_none()
            && self.x_alex_energy_wh.is_none()
            && self.x_alex_cost_usd.is_none()
            && self.x_alex_checkpoint_gen.is_none()
            && self.x_alex_kv_contract.is_none()
            && self.x_alex_h0_sha.is_none()
            && self.x_alex_replica.is_none()
            && self.x_alex_render.is_none()
            && self.x_alex_effort_applied.is_none()
            && self.x_alex_router_escalated.is_none()
            && self.x_alex_router_spin_cut.is_none()
    }
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// First-class per-turn latency & throughput telemetry for profiling gateways vs direct GPUs.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TurnTiming {
    pub wall_ms: u64,
    pub http_headers_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttft_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_answer_ms: Option<u64>,
    pub decode_tok_s: f64,
    pub e2e_tok_s: f64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub transport_retries: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub retry_outage_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incidents: Vec<RetryIncident>,
    #[serde(default, skip_serializing_if = "GatewayHeaders::is_empty")]
    pub gateway_headers: GatewayHeaders,
}

pub fn compute_tok_s(tokens: u64, elapsed_ms: u64) -> f64 {
    if tokens == 0 || elapsed_ms == 0 {
        return 0.0;
    }
    let raw = (tokens as f64) / (elapsed_ms as f64 / 1000.0);
    (raw * 100.0).round() / 100.0
}

#[derive(Debug, Clone, PartialEq)]
pub struct TurnResult {
    pub content: String,
    pub reasoning_content: Option<String>,
    pub tool_calls: Vec<ToolCall>,
    pub finish_reason: Option<String>,
    pub usage: TokenUsage,
    pub timing: TurnTiming,
}

impl TurnResult {
    /// Convert this model response into an assistant message preserving `reasoning_content` verbatim.
    pub fn into_assistant_message(self) -> ChatMessage {
        ChatMessage::Assistant {
            content: (!self.content.is_empty()).then_some(self.content),
            reasoning_content: self.reasoning_content,
            tool_calls: self.tool_calls,
        }
    }
}

/// Build the exact OpenAI Chat Completions wire payload with Qwen4 sampling + Full-Think replay.
pub fn build_request_body(cfg: &AlexLlmConfig, messages: &[ChatMessage], tools: &[ToolDef], stream: bool) -> Value {
    build_request_body_with_overrides(cfg, messages, tools, stream, &RequestOverrides::default())
}

/// Build the OpenAI Chat Completions wire payload applying optional per-request `RequestOverrides`.
/// Guarantees `chat_template_kwargs.reasoning_effort` is ALWAYS explicitly set (`off|low|high|xhigh`).
pub fn build_request_body_with_overrides(
    cfg: &AlexLlmConfig,
    messages: &[ChatMessage],
    tools: &[ToolDef],
    stream: bool,
    overrides: &RequestOverrides,
) -> Value {
    let mut effective_cfg = cfg.clone();
    if let Some(level) = overrides.thinking_override {
        effective_cfg = effective_cfg.with_thinking(level);
    }
    if let Some(temp) = overrides.temperature_override {
        effective_cfg.sampling.temperature = temp;
    }
    if let Some(mt) = overrides.max_tokens_override {
        effective_cfg.max_tokens = mt;
    }
    let effective_tools: &[ToolDef] = if overrides.disable_tools { &[] } else { tools };

    let wire_msgs: Vec<Value> = messages.iter().map(ChatMessage::to_wire_json).collect();
    let mut obj = serde_json::Map::new();
    obj.insert("model".into(), json!(effective_cfg.model));
    obj.insert("messages".into(), Value::Array(wire_msgs));
    obj.insert("stream".into(), json!(stream));
    if stream {
        obj.insert("stream_options".into(), json!({ "include_usage": true }));
    }
    obj.insert("max_tokens".into(), json!(effective_cfg.max_tokens));
    obj.insert("store".into(), json!(effective_cfg.store));
    obj.insert("temperature".into(), json!(effective_cfg.sampling.temperature));
    obj.insert("top_p".into(), json!(effective_cfg.sampling.top_p));
    obj.insert("top_k".into(), json!(effective_cfg.sampling.top_k));
    if let Some(pp) = effective_cfg.sampling.presence_penalty {
        obj.insert("presence_penalty".into(), json!(pp));
    }
    if let Some(effort) = effective_cfg.sampling.reasoning_effort {
        obj.insert("reasoning_effort".into(), json!(effort));
    }
    let mut ctk = serde_json::Map::new();
    ctk.insert("enable_thinking".into(), json!(effective_cfg.sampling.enable_thinking));
    // Empirical SGLang Qwen4 Jinja contract (H2): `chat_template_kwargs.reasoning_effort`
    // is ALWAYS explicitly set to `off | low | high | xhigh` (never omitted, never `medium`).
    let ctk_effort = effective_cfg.sampling.reasoning_effort.unwrap_or("off");
    ctk.insert("reasoning_effort".into(), json!(ctk_effort));
    if effective_cfg.sampling.enable_thinking {
        ctk.insert("preserve_thinking".into(), json!(effective_cfg.sampling.preserve_thinking));
    }
    obj.insert("chat_template_kwargs".into(), Value::Object(ctk));
    if !effective_tools.is_empty() {
        obj.insert(
            "tools".into(),
            Value::Array(effective_tools.iter().map(ToolDef::to_wire_json).collect()),
        );
        obj.insert("tool_choice".into(), json!("auto"));
    }
    Value::Object(obj)
}

#[derive(Default)]
struct SseAccumulator {
    content: String,
    reasoning: String,
    saw_reasoning: bool,
    saw_done: bool,
    saw_any_delta: bool,
    tool_calls: BTreeMap<usize, ToolCall>,
    finish_reason: Option<String>,
    usage: TokenUsage,
    started: Option<Instant>,
    ttft_ms: Option<u64>,
    first_answer_ms: Option<u64>,
}

impl SseAccumulator {
    fn with_start(started: Instant) -> Self {
        Self { started: Some(started), ..Self::default() }
    }

    fn elapsed_ms(&self) -> Option<u64> {
        self.started.map(|s| s.elapsed().as_millis() as u64)
    }

    fn mark_first_token(&mut self) {
        if self.ttft_ms.is_none() {
            self.ttft_ms = self.elapsed_ms();
        }
    }

    fn mark_first_answer(&mut self) {
        self.mark_first_token();
        if self.first_answer_ms.is_none() {
            self.first_answer_ms = self.elapsed_ms();
        }
    }

    fn feed_json(&mut self, v: &Value, on_event: &mut impl FnMut(StreamEvent<'_>)) {
        if let Some(u) = v.get("usage").and_then(Value::as_object) {
            self.parse_usage(u);
        }
        let Some(choice) = v.get("choices").and_then(Value::as_array).and_then(|a| a.first()) else {
            return;
        };
        if let Some(fr) = choice.get("finish_reason").and_then(Value::as_str) {
            self.finish_reason = Some(fr.to_string());
        }
        // Handle streaming `delta` or non-streaming `message`.
        let delta = choice.get("delta").or_else(|| choice.get("message"));
        let Some(delta) = delta.and_then(Value::as_object) else {
            return;
        };
        // Prefer canonical `reasoning_content`, fallback to `reasoning` alias if present.
        if let Some(rc) = delta
            .get("reasoning_content")
            .and_then(Value::as_str)
            .or_else(|| delta.get("reasoning").and_then(Value::as_str))
        {
            self.saw_reasoning = true;
            if !rc.is_empty() {
                self.saw_any_delta = true;
                self.mark_first_token();
                self.reasoning.push_str(rc);
                on_event(StreamEvent::ReasoningDelta(rc));
            }
        }
        if let Some(c) = delta.get("content").and_then(Value::as_str)
            && !c.is_empty()
        {
            self.saw_any_delta = true;
            self.mark_first_answer();
            self.content.push_str(c);
            on_event(StreamEvent::ContentDelta(c));
        }
        if let Some(calls) = delta.get("tool_calls").and_then(Value::as_array) {
            let mut saw_tool_delta = false;
            for (pos, tc) in calls.iter().enumerate() {
                let idx = tc.get("index").and_then(Value::as_u64).map(|n| n as usize).unwrap_or(pos);
                let entry = self.tool_calls.entry(idx).or_insert_with(|| ToolCall {
                    id: String::new(),
                    name: String::new(),
                    arguments: String::new(),
                });
                if let Some(id) = tc.get("id").and_then(Value::as_str)
                    && !id.is_empty()
                {
                    entry.id = id.to_string();
                }
                if let Some(func) = tc.get("function").and_then(Value::as_object) {
                    if let Some(name) = func.get("name").and_then(Value::as_str)
                        && !name.is_empty()
                    {
                        saw_tool_delta = true;
                        // Append streaming name fragments ("ba"+"sh" -> "bash"),
                        // but do NOT duplicate a repeated full name ("bash"+"bash" -> "bash").
                        if entry.name != name {
                            entry.name.push_str(name);
                        }
                    }
                    if let Some(args) = func.get("arguments").and_then(Value::as_str) {
                        if !args.is_empty() {
                            saw_tool_delta = true;
                        }
                        entry.arguments.push_str(args);
                    }
                }
            }
            if saw_tool_delta {
                self.saw_any_delta = true;
                self.mark_first_token();
            }
        }
    }

    fn parse_usage(&mut self, u: &serde_json::Map<String, Value>) {
        if let Some(n) = u.get("prompt_tokens").and_then(Value::as_u64) {
            self.usage.prompt_tokens = n;
        }
        if let Some(n) = u.get("completion_tokens").and_then(Value::as_u64) {
            self.usage.completion_tokens = n;
        }
        if let Some(cached) = u
            .get("prompt_tokens_details")
            .and_then(|d| d.get("cached_tokens"))
            .and_then(Value::as_u64)
            .or_else(|| u.get("prompt_cache_hit_tokens").and_then(Value::as_u64))
            .or_else(|| u.get("cached_tokens").and_then(Value::as_u64))
            .or_else(|| u.get("cache_read_input_tokens").and_then(Value::as_u64))
            .or_else(|| {
                u.get("input_tokens_details")
                    .and_then(|d| d.get("cached_tokens"))
                    .and_then(Value::as_u64)
            })
        {
            self.usage.cached_tokens = cached;
            self.usage.cached_tokens_reported = true;
        }
        if let Some(rt) = u
            .get("completion_tokens_details")
            .and_then(|d| d.get("reasoning_tokens"))
            .and_then(Value::as_u64)
        {
            self.usage.reasoning_tokens = rt;
        }
    }

    #[cfg(test)]
    fn finish(self) -> TurnResult {
        self.finish_with_timing(0, 0, 0, Vec::new(), GatewayHeaders::default())
    }

    fn finish_with_timing(
        self,
        http_headers_ms: u64,
        transport_retries: u64,
        retry_outage_ms: u64,
        incidents: Vec<RetryIncident>,
        gateway_headers: GatewayHeaders,
    ) -> TurnResult {
        static FALLBACK_CALL_SEQ: AtomicU64 = AtomicU64::new(1);
        let wall_ms = self.started.map(|s| s.elapsed().as_millis() as u64).unwrap_or(0);
        let ttft_ms = self.ttft_ms;
        let first_answer_ms = self.first_answer_ms;
        let decode_ms = ttft_ms.map(|t| wall_ms.saturating_sub(t)).unwrap_or(0);
        let decode_tok_s = compute_tok_s(self.usage.completion_tokens, decode_ms);
        let e2e_tok_s = compute_tok_s(self.usage.completion_tokens, wall_ms);
        let mut calls: Vec<ToolCall> = self.tool_calls.into_values().collect();
        for c in &mut calls {
            if c.id.is_empty() {
                let seq = FALLBACK_CALL_SEQ.fetch_add(1, Ordering::Relaxed);
                c.id = format!("call_{seq}");
            }
        }
        TurnResult {
            content: self.content,
            reasoning_content: self.saw_reasoning.then_some(self.reasoning),
            tool_calls: calls,
            finish_reason: self.finish_reason,
            usage: self.usage,
            timing: TurnTiming {
                wall_ms,
                http_headers_ms,
                ttft_ms,
                first_answer_ms,
                decode_tok_s,
                e2e_tok_s,
                transport_retries,
                retry_outage_ms,
                incidents,
                gateway_headers,
            },
        }
    }
}

#[derive(Clone)]
pub struct AlexLlmClient {
    http: reqwest::Client,
    pub config: AlexLlmConfig,
}

impl AlexLlmClient {
    pub fn new(config: AlexLlmConfig) -> Result<Self> {
        let http = build_alex_http_client(config.connect_timeout, Duration::from_secs(300))?;
        Ok(Self { http, config })
    }

    fn auth_headers(&self) -> Result<HeaderMap> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(USER_AGENT, HeaderValue::from_static(ALEX_USER_AGENT));
        if let Some(key) = &self.config.api_key {
            let mut val = HeaderValue::from_str(&format!("Bearer {key}")).context("invalid API key header characters")?;
            val.set_sensitive(true);
            headers.insert(AUTHORIZATION, val);
        }
        Ok(headers)
    }

    /// Endpoints may echo the key in an error. Hide it where their text becomes ours and before that
    /// text is cut, so no log, report or session file can hold any part of it.
    fn hide_key(&self, text: &str) -> String {
        hide_key(text, self.config.api_key.as_deref())
    }

    /// Stream one completion turn with automatic Full-Think capture, dynamic `max_tokens` clamping,
    /// HTTP 400 context-overflow budget shrink, and bounded pre-first-token transient retries.
    pub async fn stream_turn(
        &self,
        messages: &[ChatMessage],
        tools: &[ToolDef],
        on_event: impl FnMut(StreamEvent<'_>),
    ) -> Result<TurnResult> {
        self.stream_turn_with_budget(messages, tools, None, None, on_event).await
    }

    /// Stream one completion turn using an optional ground-truth `known_input_tokens` (e.g. from the
    /// previous turn's usage) and optional `context_window_override` for precise dynamic `max_tokens` clamping.
    pub async fn stream_turn_with_budget(
        &self,
        messages: &[ChatMessage],
        tools: &[ToolDef],
        known_input_tokens: Option<u64>,
        context_window_override: Option<u32>,
        on_event: impl FnMut(StreamEvent<'_>),
    ) -> Result<TurnResult> {
        self.stream_turn_with_opts(
            messages,
            tools,
            StreamTurnOpts {
                known_input_tokens,
                context_window_override,
                ..StreamTurnOpts::default()
            },
            on_event,
        )
        .await
    }

    /// Stream one completion turn with typed `LlmError` classification, retry/replay on transient
    /// HTTP (`408`/`409`/`429`/`5xx`), mid-stream drops, and incomplete streams (no `finish_reason`
    /// and no `[DONE]`), respecting `opts.replay_after_deltas` and `opts.outage_budget`.
    pub async fn stream_turn_with_opts(
        &self,
        messages: &[ChatMessage],
        tools: &[ToolDef],
        opts: StreamTurnOpts,
        mut on_event: impl FnMut(StreamEvent<'_>),
    ) -> Result<TurnResult> {
        let url = self.config.chat_completions_url();
        let mut headers = self.auth_headers()?;
        if let Some(sid) = opts.session_id.as_deref().map(str::trim).filter(|s| !s.is_empty())
            && let Ok(val) = HeaderValue::from_str(sid)
        {
            headers.insert(reqwest::header::HeaderName::from_static("x-session-id"), val.clone());
            headers.insert(reqwest::header::HeaderName::from_static("x-alex-session-id"), val);
        }
        if let Some(psid) = opts.parent_session_id.as_deref().map(str::trim).filter(|s| !s.is_empty())
            && let Ok(val) = HeaderValue::from_str(psid)
        {
            headers.insert(reqwest::header::HeaderName::from_static("x-alex-parent-session-id"), val);
        }
        if let Some(role) = opts.alex_role
            && let Ok(val) = HeaderValue::from_str(role)
        {
            headers.insert(reqwest::header::HeaderName::from_static("x-alex-role"), val);
        }
        if let Some(speed) = opts.alex_speed
            && let Ok(val) = HeaderValue::from_str(speed)
        {
            headers.insert(reqwest::header::HeaderName::from_static("x-alex-speed"), val);
        }
        if let Some(budget) = opts.context_budget_hint
            && let Ok(val) = HeaderValue::from_str(&budget.to_string())
        {
            headers.insert(reqwest::header::HeaderName::from_static("x-alex-context-budget"), val);
        }
        headers.insert(
            reqwest::header::HeaderName::from_static("x-alex-lane"),
            HeaderValue::from_static(resolve_alex_lane(&self.config.model, opts.alex_lane)),
        );
        if let Some(turn) = opts.alex_turn
            && let Ok(val) = HeaderValue::from_str(&turn.to_string())
        {
            headers.insert(reqwest::header::HeaderName::from_static("x-alex-turn"), val);
        }
        if let Some(kind) = opts.alex_turn_kind
            && let Ok(val) = HeaderValue::from_str(kind)
        {
            headers.insert(reqwest::header::HeaderName::from_static("x-alex-turn-kind"), val);
        }
        headers.insert(
            reqwest::header::HeaderName::from_static("x-alex-capabilities"),
            HeaderValue::from_static(detect_required_capabilities(messages)),
        );
        let ctx_win = opts.context_window_override.unwrap_or(self.config.context_window);
        let effective_tools: &[ToolDef] = if opts.overrides.disable_tools { &[] } else { tools };
        let est_input = estimate_messages_tokens(messages, effective_tools).max(opts.known_input_tokens.unwrap_or(0));
        let configured_mt = opts.overrides.max_tokens_override.unwrap_or(self.config.max_tokens);
        let mut effective_max_tokens = clamp_max_tokens(configured_mt, ctx_win, est_input);
        let mut shrink_retries = 0usize;
        let mut transient_retries = 0u64;
        let mut retry_outage_ms = 0u64;
        let mut incidents: Vec<RetryIncident> = Vec::new();
        let has_images = messages_have_images(messages);
        let overall_started = Instant::now();
        let outage_budget_ms = opts.outage_budget.as_millis() as u64;
        let max_attempts_u32 = opts.max_transient_attempts as u32;
        let sanitized_endpoint = url.split('?').next().unwrap_or(&url).to_string();
        let model_name = self.config.model.clone();

        let make_incident = |attempt: u64,
                             kind: String,
                             http_status: Option<u16>,
                             delay_ms: u64,
                             elapsed_ms: u64,
                             exhausted: bool,
                             detail: &str|
         -> RetryIncident {
            RetryIncident {
                ts_utc_ms: utc_ms(),
                attempt: attempt as u32,
                max_attempts: max_attempts_u32,
                kind,
                http_status,
                delay_ms,
                elapsed_outage_ms: elapsed_ms,
                outage_budget_ms,
                endpoint: sanitized_endpoint.clone(),
                model: model_name.clone(),
                exhausted,
                detail: detail.chars().take(240).collect(),
            }
        };

        loop {
            let mut turn_overrides = opts.overrides.clone();
            turn_overrides.max_tokens_override = Some(effective_max_tokens);
            let body_bytes = serde_json::to_vec(&build_request_body_with_overrides(
                &self.config,
                messages,
                tools,
                true,
                &turn_overrides,
            ))?;
            let attempt_started = Instant::now();

            let mut resp = match self.http.post(&url).headers(headers.clone()).body(body_bytes).send().await {
                Ok(r) => {
                    let status = r.status();
                    if status.is_success() {
                        r
                    } else {
                        let code = status.as_u16();
                        let retry_after = parse_retry_after_secs(r.headers());
                        let err_body = self.hide_key(&r.text().await.unwrap_or_default());
                        let snippet: String = err_body.chars().take(400).collect();

                        // Auto-recover from HTTP 400 context-length overflows by clamping max_tokens
                        // in-place or signaling LlmError::ContextOverflow to trigger compaction.
                        if code == 400
                            && let Some(ov) = parse_context_overflow(&err_body)
                        {
                            let exact_avail = match (ov.max_context, ov.input_tokens) {
                                (Some(mc), Some(inp)) => Some(mc.saturating_sub(inp.saturating_add(512))),
                                _ => None,
                            };
                            if shrink_retries < MAX_OVERFLOW_SHRINK_RETRIES {
                                let next_budget = match exact_avail {
                                    Some(avail) if avail >= 1_024 && avail < effective_max_tokens as u64 => Some(avail as u32),
                                    None if effective_max_tokens > MIN_OUTPUT_TOKENS => Some((effective_max_tokens / 2).max(MIN_OUTPUT_TOKENS)),
                                    _ => None,
                                };
                                if let Some(new_mt) = next_budget {
                                    shrink_retries += 1;
                                    eprintln!(
                                        "[alex-llm] HTTP 400 context overflow (input={:?}, max_ctx={:?}): clamping max_tokens {} -> {} and retrying ({}/{MAX_OVERFLOW_SHRINK_RETRIES})",
                                        ov.input_tokens, ov.max_context, effective_max_tokens, new_mt, shrink_retries
                                    );
                                    effective_max_tokens = new_mt;
                                    continue;
                                }
                            }
                            return Err(anyhow::Error::new(LlmError::ContextOverflow(ContextOverflowError {
                                max_context: ov.max_context,
                                input_tokens: ov.input_tokens,
                                detail: snippet,
                            })));
                        }

                        // Non-overflow HTTP 400 (or deterministic upstream vision-preprocessor
                        // HTTP 500 shape/decode crash) when carrying inline media -> allow caller
                        // 1 degraded retry immediately instead of burning 20m on futile retries.
                        if should_treat_as_media_bad_request(code, has_images, &err_body) {
                            return Err(anyhow::Error::new(LlmError::MediaBadRequest {
                                status: code,
                                detail: snippet,
                            }));
                        }

                        if is_retryable_http_status(code)
                            && (transient_retries as usize) < opts.max_transient_attempts
                            && overall_started.elapsed() < opts.outage_budget
                        {
                            transient_retries += 1;
                            let elapsed = overall_started.elapsed();
                            let delay = compute_retry_delay(
                                transient_retries,
                                retry_after,
                                opts.retry_base_delay,
                                opts.retry_max_delay,
                                opts.outage_budget.saturating_sub(elapsed),
                            );
                            let delay_ms = delay.as_millis() as u64;
                            retry_outage_ms = retry_outage_ms.saturating_add(delay_ms);
                            let inc = make_incident(
                                transient_retries,
                                format!("http_{code}"),
                                Some(code),
                                delay_ms,
                                elapsed.as_millis() as u64,
                                false,
                                &snippet,
                            );
                            on_event(StreamEvent::RetryIncident(&inc));
                            incidents.push(inc);
                            eprintln!(
                                "[alex-llm] HTTP {code} from {url}: {snippet}; retrying ({transient_retries}/{}) in {}ms",
                                opts.max_transient_attempts,
                                delay_ms
                            );
                            if !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                            }
                            continue;
                        }
                        if is_retryable_http_status(code) {
                            let inc = make_incident(
                                transient_retries,
                                format!("http_{code}"),
                                Some(code),
                                0,
                                overall_started.elapsed().as_millis() as u64,
                                true,
                                &snippet,
                            );
                            on_event(StreamEvent::RetryIncident(&inc));
                            return Err(anyhow::Error::new(LlmError::Transient {
                                status: Some(code),
                                detail: format!("{url}: {snippet}"),
                            }));
                        }
                        return Err(anyhow::Error::new(LlmError::Fatal {
                            status: Some(code),
                            detail: format!("{url}: {snippet}"),
                        }));
                    }
                }
                Err(e) => {
                    let err_text = format!("HTTP send to {url}: {e}");
                    if (transient_retries as usize) < opts.max_transient_attempts
                        && overall_started.elapsed() < opts.outage_budget
                    {
                        transient_retries += 1;
                        let elapsed = overall_started.elapsed();
                        let delay = compute_retry_delay(
                            transient_retries,
                            None,
                            opts.retry_base_delay,
                            opts.retry_max_delay,
                            opts.outage_budget.saturating_sub(elapsed),
                        );
                        let delay_ms = delay.as_millis() as u64;
                        retry_outage_ms = retry_outage_ms.saturating_add(delay_ms);
                        let inc = make_incident(
                            transient_retries,
                            "transport".into(),
                            None,
                            delay_ms,
                            elapsed.as_millis() as u64,
                            false,
                            &err_text,
                        );
                        on_event(StreamEvent::RetryIncident(&inc));
                        incidents.push(inc);
                        eprintln!(
                            "[alex-llm] {err_text}; retrying ({transient_retries}/{}) in {}ms",
                            opts.max_transient_attempts,
                            delay_ms
                        );
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        continue;
                    }
                    let inc = make_incident(
                        transient_retries,
                        "transport".into(),
                        None,
                        0,
                        overall_started.elapsed().as_millis() as u64,
                        true,
                        &err_text,
                    );
                    on_event(StreamEvent::RetryIncident(&inc));
                    return Err(anyhow::Error::new(LlmError::Transient {
                        status: None,
                        detail: err_text,
                    }));
                }
            };

            let http_headers_ms = attempt_started.elapsed().as_millis() as u64;
            let gateway_headers = GatewayHeaders::from_response_headers(resp.headers());
            let content_type = resp
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_ascii_lowercase();

            // Graceful fallback if an upstream proxy returned a single JSON object instead of SSE.
            if content_type.contains("application/json") {
                match resp.bytes().await {
                    Ok(raw) => {
                        let v: Value = serde_json::from_slice(&raw)
                            .map_err(|e| anyhow::Error::new(LlmError::StreamIncomplete { detail: format!("parsing JSON body: {e}") }))?;
                        if let Some(err) = v.get("error") {
                            let detail = self.hide_key(&format!("JSON error payload: {err}"));
                            if (transient_retries as usize) < opts.max_transient_attempts
                                && overall_started.elapsed() < opts.outage_budget
                            {
                                transient_retries += 1;
                                let elapsed = overall_started.elapsed();
                                let delay = compute_retry_delay(
                                    transient_retries,
                                    None,
                                    opts.retry_base_delay,
                                    opts.retry_max_delay,
                                    opts.outage_budget.saturating_sub(elapsed),
                                );
                                let delay_ms = delay.as_millis() as u64;
                                retry_outage_ms = retry_outage_ms.saturating_add(delay_ms);
                                let inc = make_incident(
                                    transient_retries,
                                    "json_error".into(),
                                    None,
                                    delay_ms,
                                    elapsed.as_millis() as u64,
                                    false,
                                    &detail,
                                );
                                on_event(StreamEvent::RetryIncident(&inc));
                                incidents.push(inc);
                                if !delay.is_zero() {
                                    tokio::time::sleep(delay).await;
                                }
                                continue;
                            }
                            let inc = make_incident(
                                transient_retries,
                                "json_error".into(),
                                None,
                                0,
                                overall_started.elapsed().as_millis() as u64,
                                true,
                                &detail,
                            );
                            on_event(StreamEvent::RetryIncident(&inc));
                            return Err(anyhow::Error::new(LlmError::Transient { status: None, detail }));
                        }
                        let mut acc = SseAccumulator::with_start(attempt_started);
                        acc.feed_json(&v, &mut on_event);
                        return Ok(acc.finish_with_timing(
                            http_headers_ms,
                            transient_retries,
                            retry_outage_ms,
                            incidents,
                            gateway_headers,
                        ));
                    }
                    Err(e) => {
                        let detail = format!("reading JSON completion body: {e}");
                        if (transient_retries as usize) < opts.max_transient_attempts
                            && overall_started.elapsed() < opts.outage_budget
                        {
                            transient_retries += 1;
                            let elapsed = overall_started.elapsed();
                            let delay = compute_retry_delay(
                                transient_retries,
                                None,
                                opts.retry_base_delay,
                                opts.retry_max_delay,
                                opts.outage_budget.saturating_sub(elapsed),
                            );
                            let delay_ms = delay.as_millis() as u64;
                            retry_outage_ms = retry_outage_ms.saturating_add(delay_ms);
                            let inc = make_incident(
                                transient_retries,
                                "body_read".into(),
                                None,
                                delay_ms,
                                elapsed.as_millis() as u64,
                                false,
                                &detail,
                            );
                            on_event(StreamEvent::RetryIncident(&inc));
                            incidents.push(inc);
                            if !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                            }
                            continue;
                        }
                        let inc = make_incident(
                            transient_retries,
                            "body_read".into(),
                            None,
                            0,
                            overall_started.elapsed().as_millis() as u64,
                            true,
                            &detail,
                        );
                        on_event(StreamEvent::RetryIncident(&inc));
                        return Err(anyhow::Error::new(LlmError::Transient {
                            status: None,
                            detail,
                        }));
                    }
                }
            }

            let mut acc = SseAccumulator::with_start(attempt_started);
            let mut raw_buf: Vec<u8> = Vec::new();
            let mut stream_err: Option<String> = None;

            loop {
                match resp.chunk().await {
                    Ok(Some(chunk)) => {
                        raw_buf.extend_from_slice(&chunk);
                        while let Some(nl) = raw_buf.iter().position(|&b| b == b'\n') {
                            let line_bytes: Vec<u8> = raw_buf.drain(..=nl).collect();
                            let line = String::from_utf8_lossy(&line_bytes);
                            if let Err(e) = process_sse_line(line.trim(), self.config.api_key.as_deref(), &mut acc, &mut on_event) {
                                stream_err = Some(format!("{e:#}"));
                                break;
                            }
                        }
                        if stream_err.is_some() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        stream_err = Some(format!("reading SSE chunk: {e}"));
                        break;
                    }
                }
            }
            if stream_err.is_none() && !raw_buf.is_empty() {
                let line = String::from_utf8_lossy(&raw_buf);
                if let Err(e) = process_sse_line(line.trim(), self.config.api_key.as_deref(), &mut acc, &mut on_event) {
                    stream_err = Some(format!("{e:#}"));
                }
            }

            // B8: a stream that closes without `finish_reason` AND without `[DONE]` is truncated/incomplete.
            if stream_err.is_none() && acc.finish_reason.is_none() && !acc.saw_done {
                stream_err = Some("SSE stream ended without finish_reason or [DONE]".to_string());
            }

            if let Some(detail) = stream_err {
                let can_replay = !acc.saw_any_delta || opts.replay_after_deltas;
                if can_replay
                    && (transient_retries as usize) < opts.max_transient_attempts
                    && overall_started.elapsed() < opts.outage_budget
                {
                    transient_retries += 1;
                    let elapsed = overall_started.elapsed();
                    let delay = compute_retry_delay(
                        transient_retries,
                        None,
                        opts.retry_base_delay,
                        opts.retry_max_delay,
                        opts.outage_budget.saturating_sub(elapsed),
                    );
                    let delay_ms = delay.as_millis() as u64;
                    retry_outage_ms = retry_outage_ms.saturating_add(delay_ms);
                    let inc = make_incident(
                        transient_retries,
                        "stream_incomplete".into(),
                        None,
                        delay_ms,
                        elapsed.as_millis() as u64,
                        false,
                        &detail,
                    );
                    on_event(StreamEvent::RetryIncident(&inc));
                    incidents.push(inc);
                    eprintln!(
                        "[alex-llm] {detail}; replaying turn ({transient_retries}/{}) in {}ms",
                        opts.max_transient_attempts,
                        delay_ms
                    );
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    continue;
                }
                let inc = make_incident(
                    transient_retries,
                    "stream_incomplete".into(),
                    None,
                    0,
                    overall_started.elapsed().as_millis() as u64,
                    true,
                    &detail,
                );
                on_event(StreamEvent::RetryIncident(&inc));
                return Err(anyhow::Error::new(LlmError::StreamIncomplete { detail }));
            }

            return Ok(acc.finish_with_timing(
                http_headers_ms,
                transient_retries,
                retry_outage_ms,
                incidents,
                gateway_headers,
            ));
        }
    }

    /// Query `GET <base_url>/models` for live model discovery.
    pub async fn list_models(&self) -> Result<Vec<String>> {
        let url = self.config.models_url();
        let headers = self.auth_headers()?;
        let resp = self.http.get(&url).headers(headers).send().await.with_context(|| format!("GET {url}"))?;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            bail!("GET {url} failed ({status}): {}", self.hide_key(&body).chars().take(300).collect::<String>());
        }
        let v: Value = serde_json::from_str(&body).context("parsing /models response")?;
        let mut ids: Vec<String> = v
            .get("data")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|m| m.get("id").and_then(Value::as_str).map(str::to_string))
            .collect();
        ids.sort();
        Ok(ids)
    }
}

fn is_retryable_http_status(code: u16) -> bool {
    matches!(code, 408 | 409 | 429 | 500..=599)
}

fn parse_retry_after_secs(headers: &HeaderMap) -> Option<u64> {
    let raw = headers.get("retry-after")?.to_str().ok()?.trim();
    raw.parse::<u64>().ok()
}

pub fn compute_retry_delay(
    attempt: u64,
    retry_after_secs: Option<u64>,
    base: Duration,
    max: Duration,
    remaining_budget: Duration,
) -> Duration {
    if let Some(secs) = retry_after_secs {
        return Duration::from_secs(secs).min(max).min(remaining_budget);
    }
    let shift = attempt.saturating_sub(1).min(8);
    let exp_ms = (base.as_millis() as u64).saturating_mul(1u64 << shift);
    let capped_ms = exp_ms.min(max.as_millis() as u64);
    // Deterministic lightweight jitter (±15%) avoiding extra RNG dependencies on hot path.
    let jitter_div = ((attempt.wrapping_mul(37)) % 7) as i64 - 3;
    let jittered = ((capped_ms as i64) + ((capped_ms as i64) * jitter_div) / 20).max(0) as u64;
    Duration::from_millis(jittered).min(max).min(remaining_budget)
}

/// Replace `key` in `text`, also in its JSON-escaped forms. The marker uses square brackets because
/// the TUI's markdown drops `<..>`. Values under 8 characters are local placeholders such as `none`,
/// and hiding those would garble the message.
fn hide_key(text: &str, key: Option<&str>) -> String {
    let Some(key) = key.map(str::trim).filter(|k| k.len() >= 8) else {
        return text.to_string();
    };
    let quoted = Value::from(key).to_string();
    let escaped = &quoted[1..quoted.len() - 1];
    text.replace(key, "[key hidden]")
        .replace(escaped, "[key hidden]")
        .replace(&escaped.replace('/', "\\/"), "[key hidden]")
}

fn process_sse_line(
    line: &str,
    key: Option<&str>,
    acc: &mut SseAccumulator,
    on_event: &mut impl FnMut(StreamEvent<'_>),
) -> Result<()> {
    if line.is_empty() || line.starts_with(':') {
        return Ok(());
    }
    let Some(data) = line.strip_prefix("data:").map(str::trim) else {
        return Ok(());
    };
    if data.is_empty() {
        return Ok(());
    }
    if data == "[DONE]" {
        acc.saw_done = true;
        return Ok(());
    }
    let v: Value = serde_json::from_str(data).with_context(|| format!("malformed SSE data frame: {}", hide_key(data, key).chars().take(200).collect::<String>()))?;
    if let Some(err) = v.get("error") {
        bail!("LLM stream error: {}", hide_key(&err.to_string(), key));
    }
    acc.feed_json(&v, on_event);
    Ok(())
}

/// Wire `AlexLlmClient` behind `alex-agentd`'s `backend::Session` port.
/// Keeps an append-only conversation history with full `reasoning_content` preserved across turns.
pub fn connect(cfg: AlexLlmConfig) -> Result<Session> {
    let client = AlexLlmClient::new(cfg.clone())?;
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<Command>(64);
    let (out_tx, out_rx) = mpsc::channel::<Output>(1024);

    tokio::spawn(async move {
        let mut history: Vec<ChatMessage> = Vec::new();
        if let Some(sys) = &client.config.system_prompt {
            history.push(ChatMessage::System(sys.clone()));
        }
        let mut active: Option<(String, JoinHandle<()>)> = None;

        let _ = out_tx
            .send(Output::Log {
                level: "info",
                msg: format!(
                    "alex-llm ready · base_url={} model={} thinking={} temp={} top_p={} top_k={} preserve_thinking={} max_tokens={}",
                    client.config.base_url,
                    client.config.model,
                    client.config.thinking.as_str(),
                    client.config.sampling.temperature,
                    client.config.sampling.top_p,
                    client.config.sampling.top_k,
                    client.config.sampling.preserve_thinking,
                    client.config.max_tokens
                ),
            })
            .await;

        let (done_tx, mut done_rx) = mpsc::unbounded_channel::<(String, Result<TurnResult, String>)>();

        loop {
            tokio::select! {
                Some((rid, res)) = done_rx.recv() => {
                    let is_current = active.as_ref().is_some_and(|(a, _)| a == &rid);
                    if !is_current {
                        continue;
                    }
                    active = None;
                    match res {
                        Ok(turn) => {
                            let usage = turn.usage.clone();
                            let has_rc = turn.reasoning_content.is_some();
                            history.push(turn.into_assistant_message());
                            let _ = out_tx.send(Output::Log {
                                level: "info",
                                msg: format!(
                                    "alex-llm turn {rid} complete · prompt={} cached={} completion={} reasoning={} full_think_saved={has_rc}",
                                    usage.prompt_tokens, usage.cached_tokens, usage.completion_tokens, usage.reasoning_tokens
                                ),
                            }).await;
                            let _ = out_tx.send(Output::Done { response_id: rid, status: ResponseStatus::Completed }).await;
                        }
                        Err(why) => {
                            let _ = out_tx.send(Output::Diagnostic {
                                response_id: rid.clone(),
                                session_generation: 1,
                                provider_status: None,
                                provider_reason: Some(why.clone()),
                                outcome_source: "provider",
                                local_reason: None,
                            }).await;
                            let _ = out_tx.send(Output::Done { response_id: rid, status: ResponseStatus::Failed }).await;
                        }
                    }
                }
                cmd = cmd_rx.recv() => match cmd {
                    None => break,
                    Some(Command::Restore { turns }) => {
                        let (restored, bytes) = restore_turns(&mut history, &turns);
                        if restored > 0 {
                            let _ = out_tx.send(Output::ContextInjected { turns: restored, bytes, omitted: 0, truncated: 0 }).await;
                        }
                    }
                    Some(Command::UserText { request_id, response_id, text, .. }) => {
                        if let Some((old_rid, handle)) = active.take() {
                            handle.abort();
                            let _ = out_tx.send(Output::Done { response_id: old_rid, status: ResponseStatus::Cancelled }).await;
                        }
                        history.push(ChatMessage::user_text(text));
                        let req_msgs = history.clone();
                        let c = client.clone();
                        let out = out_tx.clone();
                        let dtx = done_tx.clone();
                        let rid = response_id.clone();
                        let task = tokio::spawn(async move {
                            let _ = out.send(Output::Started { response_id: rid.clone(), request_id }).await;
                            // Lossless unbounded per-turn delta queue drained in FIFO order into
                            // `out` BEFORE signaling `done_tx`, preventing silent delta drops under
                            // bounded-channel backpressure while preserving exact event ordering.
                            let (delta_tx, mut delta_rx) = mpsc::unbounded_channel::<Output>();
                            let rid_stream = rid.clone();
                            let stream_fut = async move {
                                let res = c.stream_turn_with_opts(
                                    &req_msgs,
                                    &[],
                                    StreamTurnOpts {
                                        replay_after_deltas: false,
                                        ..StreamTurnOpts::default()
                                    },
                                    |ev| {
                                        if let StreamEvent::ContentDelta(delta) = ev {
                                            let _ = delta_tx.send(Output::Delta {
                                                response_id: rid_stream.clone(),
                                                text: delta.to_string(),
                                            });
                                        }
                                    },
                                ).await.map_err(|e| e.to_string());
                                drop(delta_tx);
                                res
                            };
                            let out_fwd = out.clone();
                            let drain_fut = async move {
                                let mut delivered_all = true;
                                while let Some(ev) = delta_rx.recv().await {
                                    if out_fwd.send(ev).await.is_err() {
                                        delivered_all = false;
                                        break;
                                    }
                                }
                                delivered_all
                            };
                            let (res, delivered_all) = tokio::join!(stream_fut, drain_fut);
                            let final_res = match (res, delivered_all) {
                                (Ok(turn), true) => Ok(turn),
                                (Ok(_), false) => Err(
                                    "output receiver closed before all streamed deltas were delivered"
                                        .to_string(),
                                ),
                                (Err(e), _) => Err(e),
                            };
                            let _ = dtx.send((rid, final_res));
                        });
                        active = Some((response_id, task));
                    }
                    Some(Command::Cancel { response_id }) => {
                        if let Some((cur_rid, handle)) = active.take() {
                            if cur_rid == response_id {
                                handle.abort();
                                let _ = out_tx.send(Output::Done { response_id, status: ResponseStatus::Cancelled }).await;
                            } else {
                                active = Some((cur_rid, handle));
                            }
                        }
                    }
                    Some(Command::Audio { .. } | Command::AudioEnd { .. }) => {}
                    Some(Command::Respond { response_id, .. }) => {
                        let _ = out_tx.send(Output::Done { response_id, status: ResponseStatus::Failed }).await;
                    }
                }
            }
        }
    });

    Ok(Session {
        caps: Capabilities {
            name: "alex-llm@v1",
            cancel: true,
            audio_in: false,
            audio_out: false,
            opened_policy: "provider:alex-llm@v1",
            restore: crate::context::BackendKind::AlexLlm,
            flags: Flags {
                explicit_replies: Cap::Yes(Evidence::Documented),
                dynamic_tools: Cap::Yes(Evidence::Documented),
                ..Flags::UNKNOWN
            },
        },
        commands: cmd_tx,
        outputs: out_rx,
    })
}

fn restore_turns(history: &mut Vec<ChatMessage>, turns: &[Turn]) -> (u64, u64) {
    let mut count = 0u64;
    let mut bytes = 0u64;
    for t in turns {
        if t.role == "user" {
            if t.kind == "speech" && (t.finished != Some(true) || t.boundary.as_deref() == Some("provider_turn")) {
                continue;
            }
            bytes += t.text.len() as u64;
            count += 1;
            history.push(ChatMessage::user_text(t.text.clone()));
        } else if t.role == "model" && t.status.as_deref() == Some("completed") {
            bytes += t.text.len() as u64;
            count += 1;
            history.push(ChatMessage::Assistant {
                content: Some(t.text.clone()),
                reasoning_content: None,
                tool_calls: vec![],
            });
        }
    }
    (count, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn sample_png() -> StoredPng {
        let mut raw = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        raw.extend_from_slice(&13u32.to_be_bytes());
        raw.extend_from_slice(b"IHDR");
        raw.extend_from_slice(&1280u32.to_be_bytes());
        raw.extend_from_slice(&720u32.to_be_bytes());
        raw.extend_from_slice(&[8, 2, 0, 0, 0]);
        raw.extend_from_slice(&0u32.to_be_bytes());
        StoredPng::from_bytes(raw).unwrap()
    }

    #[test]
    fn qwen4_sampling_profiles_match_official_spec_exactly() {
        // Thinking mode (high)
        let cfg_t = AlexLlmConfig::new(DEFAULT_BASE_URL, "alex-swarm", ThinkingLevel::High);
        let body_t = build_request_body(&cfg_t, &[ChatMessage::user_text("solve")], &[], true);
        assert_eq!(body_t["temperature"], 1.0);
        assert_eq!(body_t["top_p"], 0.95);
        assert_eq!(body_t["top_k"], 20);
        assert!(body_t.get("presence_penalty").is_none(), "no presence_penalty in thinking mode");
        assert_eq!(body_t["reasoning_effort"], "high");
        assert_eq!(body_t["chat_template_kwargs"]["enable_thinking"], true);
        assert_eq!(body_t["chat_template_kwargs"]["reasoning_effort"], "high");
        assert_eq!(body_t["chat_template_kwargs"]["preserve_thinking"], true);
        assert_eq!(body_t["max_tokens"], DEFAULT_MAX_TOKENS);
        assert_eq!(body_t["store"], false);
        assert_eq!(body_t["stream_options"]["include_usage"], true);

        // Medium maps to Qwen4 native "high" (NEVER sends "medium" which raises SGLang Jinja error).
        let cfg_med = AlexLlmConfig::new(DEFAULT_BASE_URL, "alex-swarm", ThinkingLevel::Medium);
        let body_med = build_request_body(&cfg_med, &[ChatMessage::user_text("solve")], &[], true);
        assert_eq!(body_med["chat_template_kwargs"]["reasoning_effort"], "high");

        // Non-thinking mode (off)
        let cfg_nt = AlexLlmConfig::new(DEFAULT_BASE_URL, "alex-voice", ThinkingLevel::Off);
        let body_nt = build_request_body(&cfg_nt, &[ChatMessage::user_text("oi")], &[], true);
        assert_eq!(body_nt["temperature"], 0.7);
        assert_eq!(body_nt["top_p"], 0.80);
        assert_eq!(body_nt["top_k"], 20);
        assert_eq!(body_nt["presence_penalty"], 1.5);
        assert!(body_nt.get("reasoning_effort").is_none());
        assert_eq!(body_nt["chat_template_kwargs"]["enable_thinking"], false);
        assert_eq!(body_nt["chat_template_kwargs"]["reasoning_effort"], "off");
        assert!(body_nt["chat_template_kwargs"].get("preserve_thinking").is_none());
    }

    #[test]
    fn full_think_replay_preserves_reasoning_content_on_every_tool_call_turn() {
        let msgs = vec![
            ChatMessage::System("Be precise.".into()),
            ChatMessage::user_text("Fix shader.glsl"),
            ChatMessage::Assistant {
                content: None,
                reasoning_content: Some("Step 1: inspect shader.glsl before editing.".into()),
                tool_calls: vec![ToolCall {
                    id: "call_1".into(),
                    name: "read".into(),
                    arguments: r#"{"path":"src/shader.glsl"}"#.into(),
                }],
            },
            ChatMessage::Tool {
                tool_call_id: "call_1".into(),
                name: "read".into(),
                content: "void main() {}".into(),
            },
            ChatMessage::Assistant {
                content: Some("Let me verify the shot.".into()),
                reasoning_content: Some("Step 2: render PNG and visually inspect.".into()),
                tool_calls: vec![ToolCall {
                    id: "call_2".into(),
                    name: "view_image".into(),
                    arguments: r#"{"path":"shot.png"}"#.into(),
                }],
            },
            ChatMessage::Tool {
                tool_call_id: "call_2".into(),
                name: "view_image".into(),
                content: r#"{"status":"loaded_png","width":1280,"height":720}"#.into(),
            },
            ChatMessage::user_png("Inspect this rendered PNG checkpoint.", &sample_png()),
        ];

        let cfg = AlexLlmConfig::new(DEFAULT_BASE_URL, "alex-swarm", ThinkingLevel::High);
        let body = build_request_body(&cfg, &msgs, &[], true);
        let wire = body["messages"].as_array().unwrap();

        // Both tool-calling assistant turns MUST preserve verbatim `reasoning_content`!
        assert_eq!(wire[2]["role"], "assistant");
        assert_eq!(wire[2]["reasoning_content"], "Step 1: inspect shader.glsl before editing.");
        assert_eq!(wire[2]["tool_calls"][0]["function"]["name"], "read");

        assert_eq!(wire[4]["role"], "assistant");
        assert_eq!(wire[4]["reasoning_content"], "Step 2: render PNG and visually inspect.");
        assert_eq!(wire[4]["tool_calls"][0]["function"]["name"], "view_image");

        // Native inline PNG image block must use lossless image/png data URI, never WebP.
        let img_url = wire[6]["content"][1]["image_url"]["url"].as_str().unwrap();
        assert!(img_url.starts_with("data:image/png;base64,"), "{img_url}");
        assert!(!img_url.contains("webp"));
    }

    #[test]
    fn sse_parser_reassembles_reasoning_content_tool_calls_and_usage() {
        let lines = [
            r#"data: {"choices":[{"delta":{"reasoning_content":"First, "}}]}"#,
            r#"data: {"choices":[{"delta":{"reasoning_content":"check file."}}]}"#,
            r#"data: {"choices":[{"delta":{"content":"Reading "}}]}"#,
            r#"data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"re","arguments":"{\"pa"}}]}}]}"#,
            r#"data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"name":"ad","arguments":"th\":\"a.rs\"}"}}]}}]}"#,
            r#"data: {"choices":[{"delta":{},"finish_reason":"tool_calls"}]}"#,
            r#"data: {"choices":[],"usage":{"prompt_tokens":1000,"completion_tokens":120,"prompt_tokens_details":{"cached_tokens":900},"completion_tokens_details":{"reasoning_tokens":80}}}"#,
            "data: [DONE]",
        ];
        let mut acc = SseAccumulator::default();
        let mut seen_r = String::new();
        let mut seen_c = String::new();
        for l in lines {
            process_sse_line(l, None, &mut acc, &mut |ev| match ev {
                StreamEvent::ReasoningDelta(s) => seen_r.push_str(s),
                StreamEvent::ContentDelta(s) => seen_c.push_str(s),
                StreamEvent::RetryIncident(_) => {}
            })
            .unwrap();
        }
        let res = acc.finish();
        assert_eq!(seen_r, "First, check file.");
        assert_eq!(seen_c, "Reading ");
        assert_eq!(res.reasoning_content.as_deref(), Some("First, check file."));
        assert_eq!(res.content, "Reading ");
        assert_eq!(res.finish_reason.as_deref(), Some("tool_calls"));
        assert_eq!(res.tool_calls.len(), 1);
        assert_eq!(res.tool_calls[0], ToolCall { id: "c1".into(), name: "read".into(), arguments: r#"{"path":"a.rs"}"#.into() });
        assert_eq!(res.usage, TokenUsage { prompt_tokens: 1000, completion_tokens: 120, cached_tokens: 900, reasoning_tokens: 80, cached_tokens_reported: true, cached_reported_prompt_tokens: None });

        // Verify unreported/null prompt_tokens_details does NOT set cached_tokens_reported,
        // while alternative cache_read_input_tokens / top-level cached_tokens DO.
        let mut acc_null = SseAccumulator::default();
        acc_null.feed_json(&json!({"choices":[],"usage":{"prompt_tokens":500,"completion_tokens":20,"prompt_tokens_details":null}}), &mut |_| {});
        assert!(!acc_null.usage.cached_tokens_reported);
        assert_eq!(acc_null.usage.cached_tokens, 0);

        let mut acc_alt = SseAccumulator::default();
        acc_alt.feed_json(&json!({"choices":[],"usage":{"prompt_tokens":500,"completion_tokens":20,"cache_read_input_tokens":420}}), &mut |_| {});
        assert!(acc_alt.usage.cached_tokens_reported);
        assert_eq!(acc_alt.usage.cached_tokens, 420);
    }

    async fn read_http_request_body(stream: &mut tokio::net::TcpStream) -> String {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            let n = stream.read(&mut tmp).await.unwrap();
            if n == 0 {
                panic!("eof before headers");
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let headers = String::from_utf8_lossy(&buf[..header_end]).to_string();
        let cl = headers
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok()).flatten()
            })
            .unwrap_or(0);
        while buf.len() < header_end + cl {
            let n = stream.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        String::from_utf8_lossy(&buf[header_end..header_end + cl]).to_string()
    }

    #[tokio::test]
    async fn end_to_end_mock_sse_server_verifies_full_think_replay_across_tool_turns() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // Turn 1: model thinks + emits a tool call
            let (mut s1, _) = listener.accept().await.unwrap();
            let req1: Value = serde_json::from_str(&read_http_request_body(&mut s1).await).unwrap();
            assert_eq!(req1["chat_template_kwargs"]["preserve_thinking"], true);
            assert_eq!(req1["temperature"], 1.0);
            let sse1 = concat!(
                "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"Deep thought turn 1.\"}}]}\n\n",
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_abc\",\"type\":\"function\",\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"path\\\":\\\"a.txt\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":50,\"completion_tokens\":20,\"prompt_tokens_details\":{\"cached_tokens\":0},\"completion_tokens_details\":{\"reasoning_tokens\":12}}}\n\n",
                "data: [DONE]\n\n"
            );
            let resp1 = format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", sse1.len(), sse1);
            s1.write_all(resp1.as_bytes()).await.unwrap();
            drop(s1);

            // Turn 2: assert Turn 1's reasoning_content is replayed verbatim alongside tool_calls!
            let (mut s2, _) = listener.accept().await.unwrap();
            let req2: Value = serde_json::from_str(&read_http_request_body(&mut s2).await).unwrap();
            let msgs = req2["messages"].as_array().unwrap();
            assert_eq!(msgs[1]["role"], "assistant");
            assert_eq!(msgs[1]["reasoning_content"], "Deep thought turn 1.");
            assert_eq!(msgs[1]["tool_calls"][0]["id"], "call_abc");
            assert_eq!(msgs[2]["role"], "tool");
            let sse2 = concat!(
                "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"Verified file.\"}}]}\n\n",
                "data: {\"choices\":[{\"delta\":{\"content\":\"All done.\"},\"finish_reason\":\"stop\"}]}\n\n",
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":90,\"completion_tokens\":15,\"prompt_tokens_details\":{\"cached_tokens\":60},\"completion_tokens_details\":{\"reasoning_tokens\":8}}}\n\n",
                "data: [DONE]\n\n"
            );
            let resp2 = format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", sse2.len(), sse2);
            s2.write_all(resp2.as_bytes()).await.unwrap();
        });

        let mut cfg = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
        cfg.api_key = Some("test-key".into());
        let client = AlexLlmClient::new(cfg).unwrap();

        let mut msgs = vec![ChatMessage::user_text("Read a.txt")];
        let t1 = client.stream_turn(&msgs, &[], |_| {}).await.unwrap();
        assert_eq!(t1.reasoning_content.as_deref(), Some("Deep thought turn 1."));
        assert_eq!(t1.tool_calls.len(), 1);
        msgs.push(t1.into_assistant_message());
        msgs.push(ChatMessage::Tool { tool_call_id: "call_abc".into(), name: "read".into(), content: "hello".into() });

        let t2 = client.stream_turn(&msgs, &[], |_| {}).await.unwrap();
        assert_eq!(t2.content, "All done.");
        assert_eq!(t2.usage.cached_tokens, 60);
        server.await.unwrap();
    }

    #[test]
    fn model_aware_max_tokens_and_explicit_user_agent() {
        assert_eq!(default_max_tokens_for_model("alex-swarm"), DEFAULT_MAX_TOKENS);
        assert_eq!(default_max_tokens_for_model("alex-fast"), DEFAULT_MAX_TOKENS);
        assert_eq!(default_max_tokens_for_model("alex-vision"), VISION_DEFAULT_MAX_TOKENS);
        assert_eq!(default_max_tokens_for_model("alex-voice"), VOICE_DEFAULT_MAX_TOKENS);
        let cfg = AlexLlmConfig::new(DEFAULT_BASE_URL, "alex-vision", ThinkingLevel::High);
        assert_eq!(cfg.max_tokens, VISION_DEFAULT_MAX_TOKENS);
        let client = AlexLlmClient::new(cfg).unwrap();
        let headers = client.auth_headers().unwrap();
        assert_eq!(headers.get(USER_AGENT).and_then(|v| v.to_str().ok()), Some(ALEX_USER_AGENT));
    }

    #[test]
    fn clamps_max_tokens_and_parses_real_context_overflow_errors() {
        // Exact Showdown #1 Turn 38 scenario: 82320 input + 49152 max_tokens > 131072!
        let clamped = clamp_max_tokens(49_152, 131_072, 82_320);
        assert_eq!(clamped, 131_072 - 82_320 - CONTEXT_SAFETY_MARGIN as u32);
        assert!(82_320 + clamped as u64 <= 131_072);

        // Exact verbatim SGLang/vLLM error string from BF16 TP=2 Showdown #1
        let sglang_err = "Requested token count exceeds model max context length of 131072 tokens. Requested 131472 = 82320 input + 49152 max_tokens";
        let ov = parse_context_overflow(sglang_err).expect("must parse SGLang overflow");
        assert_eq!(ov.max_context, Some(131_072));
        assert_eq!(ov.input_tokens, Some(82_320));

        // OpenAI / vLLM variant
        let vllm_err = "This model's maximum context length is 65536 tokens. However, your messages resulted in 61000 tokens.";
        let ov2 = parse_context_overflow(vllm_err).expect("must parse vLLM overflow");
        assert_eq!(ov2.max_context, Some(65_536));
        assert_eq!(ov2.input_tokens, Some(61_000));

        // Unrelated HTTP 400 should not match
        assert!(parse_context_overflow("invalid JSON in request body").is_none());
    }

    #[tokio::test]
    async fn http_400_context_overflow_auto_shrinks_max_tokens_and_recovers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // Attempt 1: simulate Showdown #1 Turn 38 HTTP 400 (max_tokens too large for remaining window)
            let (mut s1, _) = listener.accept().await.unwrap();
            let req1: Value = serde_json::from_str(&read_http_request_body(&mut s1).await).unwrap();
            assert_eq!(req1["max_tokens"], 49_152);
            let err_json = r#"{"error":{"message":"Requested token count exceeds model max context length of 131072 tokens. Requested 131472 = 82320 input + 49152 max_tokens"}}"#;
            let resp1 = format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                err_json.len(),
                err_json
            );
            s1.write_all(resp1.as_bytes()).await.unwrap();
            drop(s1);

            // Attempt 2: client must have clamped max_tokens <= (131072 - 82320 - 512) = 48240 and preserved all messages!
            let (mut s2, _) = listener.accept().await.unwrap();
            let req2: Value = serde_json::from_str(&read_http_request_body(&mut s2).await).unwrap();
            let mt2 = req2["max_tokens"].as_u64().unwrap();
            assert!((40_000..=48_240).contains(&mt2), "unexpected clamped max_tokens: {mt2}");
            assert_eq!(req2["messages"], req1["messages"]);
            let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"Recovered!\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
            let resp2 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                sse.len(),
                sse
            );
            s2.write_all(resp2.as_bytes()).await.unwrap();
        });

        let mut cfg = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
        cfg.api_key = Some("test-key".into());
        let client = AlexLlmClient::new(cfg).unwrap();
        let msgs = vec![ChatMessage::user_text("Continue debugging shader")];
        let turn = client.stream_turn(&msgs, &[], |_| {}).await.unwrap();
        assert_eq!(turn.content, "Recovered!");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn captures_ttft_first_answer_tok_s_and_allowlisted_litellm_headers_only() {
        assert_eq!(ThinkingLevel::parse("minimal").unwrap(), ThinkingLevel::Low);
        assert_eq!(ThinkingLevel::Low.qwen4_effort(), Some("low"));
        assert_eq!(compute_tok_s(100, 1_000), 100.0);
        assert_eq!(compute_tok_s(50, 250), 200.0);
        assert_eq!(compute_tok_s(50, 0), 0.0);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let req: Value = serde_json::from_str(&read_http_request_body(&mut s).await).unwrap();
            assert_eq!(req["reasoning_effort"], "low");

            tokio::time::sleep(Duration::from_millis(20)).await;
            let head = concat!(
                "HTTP/1.1 200 OK\r\n",
                "Content-Type: text/event-stream\r\n",
                "x-litellm-gateway: automagik-edge-1\r\n",
                "x-litellm-response-duration-ms: 142.5\r\n",
                "x-litellm-overhead-duration-ms: 11.25ms\r\n",
                "x-litellm-call-id: call-xyz-999\r\n",
                "server-timing: litellm;dur=11.2, upstream;dur=131.3\r\n",
                "authorization: Bearer sk-secret-must-never-capture\r\n",
                "set-cookie: session=secret-cookie\r\n",
                "Connection: close\r\n\r\n"
            );
            s.write_all(head.as_bytes()).await.unwrap();
            s.flush().await.unwrap();

            // Reasoning token arrives first (sets ttft_ms, NOT first_answer_ms)
            s.write_all(b"data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"thinking...\"}}]}\n\n").await.unwrap();
            s.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(35)).await;

            // First answer token arrives later (sets first_answer_ms > ttft_ms)
            s.write_all(b"data: {\"choices\":[{\"delta\":{\"content\":\"Hello \"}}]}\n\n").await.unwrap();
            s.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(35)).await;

            s.write_all(
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"content\":\"world!\"},\"finish_reason\":\"stop\"}]}\n\n",
                    "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":50,\"completion_tokens\":40,\"prompt_tokens_details\":{\"cached_tokens\":30},\"completion_tokens_details\":{\"reasoning_tokens\":15}}}\n\n",
                    "data: [DONE]\n\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        });

        let mut cfg = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-eco", ThinkingLevel::parse("minimal").unwrap());
        cfg.api_key = Some("test-key".into());
        let client = AlexLlmClient::new(cfg).unwrap();
        let turn = client.stream_turn(&[ChatMessage::user_text("Hi")], &[], |_| {}).await.unwrap();
        server.await.unwrap();

        let ttft = turn.timing.ttft_ms.expect("ttft_ms must be recorded");
        let ans = turn.timing.first_answer_ms.expect("first_answer_ms must be recorded");
        assert!(ttft >= 10, "ttft={ttft}");
        assert!(ans >= ttft + 10, "expected first_answer_ms ({ans}) > ttft_ms ({ttft})");
        assert!(turn.timing.wall_ms >= ans + 10, "wall_ms={}", turn.timing.wall_ms);
        assert!(turn.timing.decode_tok_s > 0.0 && turn.timing.e2e_tok_s > 0.0);
        assert!(turn.timing.decode_tok_s > turn.timing.e2e_tok_s, "decode={} e2e={}", turn.timing.decode_tok_s, turn.timing.e2e_tok_s);

        let gw = &turn.timing.gateway_headers;
        assert_eq!(gw.x_litellm_gateway.as_deref(), Some("automagik-edge-1"));
        assert_eq!(gw.x_litellm_response_duration_ms, Some(142.5));
        assert_eq!(gw.x_litellm_overhead_duration_ms, Some(11.25));
        assert_eq!(gw.x_litellm_call_id.as_deref(), Some("call-xyz-999"));
        assert_eq!(gw.server_timing.as_deref(), Some("litellm;dur=11.2, upstream;dur=131.3"));

        let dumped = serde_json::to_string(&turn.timing).unwrap();
        assert!(!dumped.contains("sk-secret"));
        assert!(!dumped.contains("secret-cookie"));
        assert!(dumped.contains("\"x-litellm-overhead-duration-ms\":11.25"));
    }

    #[test]
    fn sse_tool_name_concatenates_fragments_without_duplicating_repeated_full_name() {
        let mut acc = SseAccumulator::default();
        // Fragmented name "ba" + "sh" -> "bash", followed by repeated full name "bash" -> stays "bash".
        for l in [
            r#"data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c1","function":{"name":"ba","arguments":"{"}}]}}]}"#,
            r#"data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"name":"sh","arguments":"\"cmd\":\"ls\"}"}}]}}]}"#,
            r#"data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"name":"bash","arguments":""}}]}}]}"#,
            r#"data: {"choices":[{"delta":{},"finish_reason":"tool_calls"}]}"#,
            "data: [DONE]",
        ] {
            process_sse_line(l, None, &mut acc, &mut |_| {}).unwrap();
        }
        let res = acc.finish();
        assert_eq!(res.tool_calls[0].name, "bash");
        assert_eq!(res.tool_calls[0].arguments, r#"{"cmd":"ls"}"#);
    }

    #[test]
    fn qwen4_vl_32px_stride_estimates_1280x720_near_920_tokens() {
        let msg = ChatMessage::user_png("", &sample_png());
        // 1280/32=40, ceil(720/32)=23 -> 920 image tokens + 8 fixed message overhead = 928.
        assert_eq!(estimate_messages_tokens(&[msg], &[]), 928);
    }

    #[tokio::test]
    async fn retries_http_500_and_incomplete_stream_and_respects_replay_after_deltas() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // Attempt 1: HTTP 500 (B7)
            let (mut s1, _) = listener.accept().await.unwrap();
            let _ = read_http_request_body(&mut s1).await;
            s1.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nboom")
                .await
                .unwrap();

            // Attempt 2: SSE stream closes mid-flight with NO finish_reason and NO [DONE] (B8)
            let (mut s2, _) = listener.accept().await.unwrap();
            let _ = read_http_request_body(&mut s2).await;
            let partial = "data: {\"choices\":[{\"delta\":{\"content\":\"half\"}}]}\n\n";
            let resp2 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{partial}",
                partial.len()
            );
            s2.write_all(resp2.as_bytes()).await.unwrap();

            // Attempt 3: clean complete turn
            let (mut s3, _) = listener.accept().await.unwrap();
            let _ = read_http_request_body(&mut s3).await;
            let ok_body = "data: {\"choices\":[{\"delta\":{\"content\":\"complete!\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
            let resp3 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ok_body}",
                ok_body.len()
            );
            s3.write_all(resp3.as_bytes()).await.unwrap();

            // Attempt 4 (separate call with replay_after_deltas=false): truncated stream must NOT replay
            let (mut s4, _) = listener.accept().await.unwrap();
            let _ = read_http_request_body(&mut s4).await;
            s4.write_all(resp2.as_bytes()).await.unwrap();
        });

        let mut cfg = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
        cfg.api_key = Some("test-key".into());
        let client = AlexLlmClient::new(cfg).unwrap();

        let fast_opts = StreamTurnOpts {
            replay_after_deltas: true,
            retry_base_delay: Duration::from_millis(5),
            retry_max_delay: Duration::from_millis(20),
            ..StreamTurnOpts::default()
        };
        let mut seen_incidents = Vec::new();
        let turn = client
            .stream_turn_with_opts(&[ChatMessage::user_text("hi")], &[], fast_opts.clone(), |ev| {
                if let StreamEvent::RetryIncident(inc) = ev {
                    seen_incidents.push(inc.clone());
                }
            })
            .await
            .unwrap();
        assert_eq!(turn.content, "complete!");
        assert_eq!(turn.timing.transport_retries, 2);
        assert_eq!(turn.timing.incidents.len(), 2);
        assert_eq!(seen_incidents.len(), 2);
        assert_eq!(seen_incidents[0].kind, "http_500");
        assert_eq!(seen_incidents[0].http_status, Some(500));
        assert!(!seen_incidents[0].exhausted);
        assert_eq!(seen_incidents[1].kind, "stream_incomplete");
        assert!(turn.timing.retry_outage_ms > 0);

        let no_replay_opts = StreamTurnOpts {
            replay_after_deltas: false,
            ..fast_opts
        };
        let err = client
            .stream_turn_with_opts(&[ChatMessage::user_text("hi")], &[], no_replay_opts, |_| {})
            .await
            .expect_err("must not replay after deltas when replay_after_deltas=false");
        assert!(matches!(err.downcast_ref::<LlmError>(), Some(LlmError::StreamIncomplete { .. })));

        server.await.unwrap();
    }

    #[tokio::test]
    async fn no_error_or_retry_record_contains_a_key_echoed_by_the_endpoint() {
        const KEY: &str = "echoed/secret-key-0123456789";
        // The long prefixes put the key across the limits where error text is cut.
        let long = |n: usize| format!("{} {KEY}", "x".repeat(n));
        let escaped = KEY.replace('/', "\\/");
        for (name, status, kind, body) in [
            ("fatal", 401, "application/json", format!("{{\"error\":\"bad {KEY}\"}}")),
            ("escaped slash", 401, "application/json", format!("{{\"error\":\"bad {escaped}\"}}")),
            ("cut", 401, "text/plain", long(390)),
            ("overflow", 400, "text/plain", format!("maximum context length is 1000 tokens {KEY}")),
            ("retryable", 500, "text/plain", KEY.to_string()),
            ("json error", 200, "application/json", format!("{{\"error\":\"bad {KEY}\"}}")),
            ("stream error", 200, "text/event-stream", format!("data: {{\"error\":\"bad {KEY}\"}}\n\n")),
            ("malformed frame", 200, "text/event-stream", format!("data: {}\n\n", long(190))),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                loop {
                    let (mut s, _) = listener.accept().await.unwrap();
                    let _ = read_http_request_body(&mut s).await;
                    let resp = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                }
            });
            let mut cfg = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
            cfg.api_key = Some(KEY.into());
            let client = AlexLlmClient::new(cfg).unwrap();
            let opts = StreamTurnOpts {
                max_transient_attempts: 1,
                retry_base_delay: Duration::from_millis(1),
                ..StreamTurnOpts::default()
            };
            let mut records = String::new();
            let err = client
                .stream_turn_with_opts(&[ChatMessage::user_text("hi")], &[], opts, |ev| {
                    if let StreamEvent::RetryIncident(inc) = ev {
                        records.push_str(&inc.detail);
                    }
                })
                .await
                .unwrap_err();
            let text = format!("{err:#} {err:?} {records}");
            assert!(!text.contains("echoed"), "{name}: {text}");
            assert!(text.contains("[key"), "{name}: the test must reach the echoed key: {text}");
            server.abort();
        }
    }

    #[tokio::test]
    async fn non_overflow_http_400_with_images_emits_media_bad_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_http_request_body(&mut s).await;
            let body = r#"{"error":{"message":"invalid image payload"}}"#;
            let resp = format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            s.write_all(resp.as_bytes()).await.unwrap();
        });

        let mut cfg = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-vision", ThinkingLevel::High);
        cfg.api_key = Some("test-key".into());
        let client = AlexLlmClient::new(cfg).unwrap();
        let mut msgs = vec![ChatMessage::user_png("inspect", &sample_png())];
        let err = client.stream_turn(&msgs, &[], |_| {}).await.unwrap_err();
        assert!(matches!(err.downcast_ref::<LlmError>(), Some(LlmError::MediaBadRequest { status: 400, .. })));
        assert_eq!(stub_images_in_messages(&mut msgs), 1);
        assert!(!messages_have_images(&msgs));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn deterministic_vision_http_500_with_images_emits_media_bad_request_without_retrying() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            // Only ONE connection is accepted; if the client retries, the test fails!
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_http_request_body(&mut s).await;
            let body = r#"{"error":{"message":"Internal server error: output with shape [1, 1, 128, 608] doesn't match the broadcast shape [1, 3, 128, 608]"}}"#;
            let resp = format!(
                "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            s.write_all(resp.as_bytes()).await.unwrap();
        });

        let mut cfg = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-vision", ThinkingLevel::High);
        cfg.api_key = Some("test-key".into());
        let client = AlexLlmClient::new(cfg).unwrap();
        let msgs = vec![ChatMessage::user_png("inspect", &sample_png())];
        let opts = StreamTurnOpts {
            max_transient_attempts: 5,
            retry_base_delay: Duration::from_millis(5),
            retry_max_delay: Duration::from_millis(10),
            ..StreamTurnOpts::default()
        };
        let err = client.stream_turn_with_opts(&msgs, &[], opts, |_| {}).await.unwrap_err();
        assert!(
            matches!(err.downcast_ref::<LlmError>(), Some(LlmError::MediaBadRequest { status: 500, .. })),
            "expected MediaBadRequest(500), got {err:#}"
        );
        // Generic transient 500s are NOT classified as deterministic media errors.
        assert!(!is_deterministic_media_server_error("upstream gateway timeout"));
        assert!(is_deterministic_media_server_error("output with shape [1, 1, 128, 608] doesn't match the broadcast shape [1, 3, 128, 608]"));
        server.await.unwrap();
    }

    #[test]
    fn dynamic_retry_defaults_reach_10_attempts_and_30m_budget() {
        let opts = StreamTurnOpts::default();
        assert_eq!(opts.max_transient_attempts, 10);
        assert_eq!(opts.outage_budget, Duration::from_secs(1_800));

        // Simulate 10 consecutive transient failures with full 30-minute outage budget.
        let mut remaining = opts.outage_budget;
        let mut total_wait = Duration::ZERO;
        for attempt in 1..=10u64 {
            let d = compute_retry_delay(attempt, None, opts.retry_base_delay, opts.retry_max_delay, remaining);
            assert!(d > Duration::ZERO, "attempt {attempt} must sleep >0");
            assert!(d <= opts.retry_max_delay);
            total_wait += d;
            remaining = remaining.saturating_sub(d);
        }
        // 10 dynamic retries span ~15-25 min, staying strictly under the 30-min total outage budget.
        assert!(total_wait >= Duration::from_secs(900), "expected >=15m total backoff, got {total_wait:?}");
        assert!(total_wait <= Duration::from_secs(1_800), "must never exceed 30m budget, got {total_wait:?}");

        // Tight remaining budget always clamps both exponential and Retry-After delays.
        let clamped = compute_retry_delay(9, Some(300), opts.retry_base_delay, opts.retry_max_delay, Duration::from_secs(12));
        assert_eq!(clamped, Duration::from_secs(12));
    }

    #[test]
    fn embedded_webpki_roots_build_http_client_without_system_ca_certs() {
        let roots = build_root_cert_store();
        assert!(roots.len() >= 100, "expected >=100 bundled Mozilla WebPKI roots, got {}", roots.len());
        let client = build_alex_http_client(Duration::from_secs(5), Duration::from_secs(10));
        assert!(client.is_ok(), "Alex HTTP client must build even in ca-certificates-free containers: {client:?}");
    }

    #[test]
    fn three_tier_contract_worker_mapping_and_fast_guard() {
        assert_eq!(DEFAULT_MODEL, "alex");
        assert_eq!(default_max_tokens_for_model("alex"), DEFAULT_MAX_TOKENS);
        assert_eq!(default_max_tokens_for_model("alex-eco"), DEFAULT_MAX_TOKENS);
        assert_eq!(default_max_tokens_for_model("alex-free"), FREE_DEFAULT_MAX_TOKENS);

        // Strict tier-honest worker model mapping
        assert_eq!(resolve_worker_model("alex"), ALEX_SWARM_MODEL);
        assert_eq!(resolve_worker_model("auto"), ALEX_SWARM_MODEL);
        assert_eq!(resolve_worker_model("alex-eco"), "alex-eco");
        assert_eq!(resolve_worker_model("alex-free"), "alex-free");
        assert_eq!(resolve_worker_model("alex-bench-nvfp4"), "alex-bench-nvfp4");

        // Silicon-derived optimal concurrency X
        assert_eq!(default_max_parallel_for_model("alex", false), 6);
        assert_eq!(default_max_parallel_for_model("alex", true), 6);
        assert_eq!(default_max_parallel_for_model("alex-eco", false), 4);
        assert_eq!(default_max_parallel_for_model("alex-free", false), 2);
        assert_eq!(default_max_parallel_for_model("alex-free", true), 2);

        // Charter honesty guard for --fast
        assert!(validate_fast_mode_for_model("alex", true).is_ok());
        assert!(validate_fast_mode_for_model("alex-bench-nvfp4", true).is_ok());
        assert!(validate_fast_mode_for_model("alex-free", false).is_ok());
        assert!(validate_fast_mode_for_model("alex-eco", false).is_ok());
        assert!(validate_fast_mode_for_model("alex-free", true).is_err());
        assert!(validate_fast_mode_for_model("alex-eco", true).is_err());
    }

    #[tokio::test]
    async fn closed_loop_x_alex_request_and_response_headers_round_trip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut raw = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = s.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&chunk[..n]);
                if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let head = String::from_utf8_lossy(&raw).to_ascii_lowercase();
            assert!(head.contains("x-alex-session-id: child-1"), "missing session header:\n{head}");
            assert!(head.contains("x-alex-parent-session-id: parent-0"), "missing parent header:\n{head}");
            assert!(head.contains("x-alex-role: subagent"), "missing role header:\n{head}");
            assert!(head.contains("x-alex-speed: fast"), "missing speed header:\n{head}");
            assert!(head.contains("x-alex-context-budget: 65536"), "missing budget header:\n{head}");
            assert!(head.contains("x-alex-capabilities: text\r\n"), "missing capabilities header:\n{head}");

            let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":1,\"total_tokens\":11}}\n\ndata: [DONE]\n\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nX-Alex-Pool-Served: alex-swarm\r\nX-Alex-Speed-Applied: fast-tasks-only\r\nX-Alex-Context-Window: 65536\r\nX-Alex-Max-Output-Tokens: 16384\r\nX-Alex-KV-Pressure: 0.42\r\nX-Alex-Recommended-Workers: 3\r\nX-Alex-Energy-Wh: 0.0125\r\nX-Alex-Cost-USD: 0.00045\r\nConnection: close\r\n\r\n{sse}"
            );
            s.write_all(resp.as_bytes()).await.unwrap();
        });

        let mut cfg = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
        cfg.api_key = Some("test-key".into());
        let client = AlexLlmClient::new(cfg).unwrap();
        let opts = StreamTurnOpts {
            session_id: Some("child-1".into()),
            parent_session_id: Some("parent-0".into()),
            alex_role: Some("subagent"),
            alex_speed: Some("fast"),
            context_budget_hint: Some(WORKER_HARD_CONTEXT_WINDOW as u64),
            ..StreamTurnOpts::default()
        };
        let res = client
            .stream_turn_with_opts(&[ChatMessage::user_text("hi")], &[], opts, |_| {})
            .await
            .unwrap();
        let gh = &res.timing.gateway_headers;
        assert_eq!(gh.x_alex_pool_served.as_deref(), Some("alex-swarm"));
        assert_eq!(gh.x_alex_speed_applied.as_deref(), Some("fast-tasks-only"));
        assert_eq!(gh.x_alex_context_window, Some(65_536));
        assert_eq!(gh.x_alex_max_output_tokens, Some(16_384));
        assert_eq!(gh.x_alex_kv_pressure, Some(0.42));
        assert_eq!(gh.x_alex_recommended_workers, Some(3));
        assert_eq!(gh.x_alex_energy_wh, Some(0.0125));
        assert_eq!(gh.x_alex_cost_usd, Some(0.00045));
        server.await.unwrap();
    }

    #[test]
    fn canonical_model_catalog_defaults_to_three_tiers_and_enriches_live_models() {
        let base = canonical_model_catalog(&[], None, ThinkingLevel::High);
        let base_ids: Vec<&str> = base.iter().map(|m| m.id.as_str()).collect();
        assert_eq!(base_ids, vec!["alex", "alex-eco", "alex-free"]);

        let enriched = canonical_model_catalog(
            &["alex".into(), "alex-voice".into(), "alex-bench-nvfp4".into(), "flint-v1.1".into()],
            Some("custom-local"),
            ThinkingLevel::Low,
        );
        let ids: Vec<&str> = enriched.iter().map(|m| m.id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["custom-local", "alex", "alex-eco", "alex-free", "alex-voice", "alex-bench-nvfp4", "flint-v1.1"]
        );
        assert_eq!(enriched[0].default_effort, ThinkingLevel::Low);
        // Core 3 tiers keep their curated descriptions instead of being overwritten by dynamic stubs.
        assert!(enriched[1].description.contains("auto-routes"));
        // Dynamic models always normalize default_effort inside their supported efforts (e.g. alex-voice -> Off).
        let voice = enriched.iter().find(|m| m.id == "alex-voice").unwrap();
        assert!(voice.efforts.contains(&voice.default_effort));
        assert_eq!(voice.default_effort, ThinkingLevel::Off);
    }

    #[test]
    fn detect_required_capabilities_covers_text_vision_audio_and_degraded_stubs() {
        let text_only = vec![
            ChatMessage::System("sys".into()),
            ChatMessage::user_text("solve equation"),
        ];
        assert_eq!(detect_required_capabilities(&text_only), "text");

        let with_png = vec![ChatMessage::User {
            parts: vec![
                ContentPart::Text("inspect".into()),
                ContentPart::ImagePng {
                    data_url: "data:image/png;base64,AA==".into(),
                    sha256: "a".repeat(64),
                    width: 64,
                    height: 64,
                },
            ],
        }];
        assert_eq!(detect_required_capabilities(&with_png), "text,vision");

        let with_img_url = vec![ChatMessage::user_parts(vec![ContentPart::ImageUrl {
            url: "https://example.invalid/pic.png".into(),
            detail: Some("high".into()),
        }])];
        assert_eq!(detect_required_capabilities(&with_img_url), "text,vision");

        let with_audio = vec![ChatMessage::user_parts(vec![ContentPart::InputAudio {
            data_base64: "AAAA".into(),
            format: "wav".into(),
        }])];
        assert_eq!(detect_required_capabilities(&with_audio), "text,audio");

        let with_audio_media_file = vec![ChatMessage::user_parts(vec![ContentPart::MediaFile {
            mime_type: "Audio/MPEG".into(),
            filename: Some("clip.mp3".into()),
            url_or_data: "data:audio/mpeg;base64,AA==".into(),
        }])];
        assert_eq!(detect_required_capabilities(&with_audio_media_file), "text,audio");

        let with_video_or_pdf = vec![ChatMessage::user_parts(vec![ContentPart::MediaFile {
            mime_type: "application/pdf".into(),
            filename: Some("paper.pdf".into()),
            url_or_data: "data:application/pdf;base64,AA==".into(),
        }])];
        assert_eq!(detect_required_capabilities(&with_video_or_pdf), "text,vision");

        let mut both = vec![
            ChatMessage::user_parts(vec![ContentPart::ImageUrl {
                url: "data:image/png;base64,AA==".into(),
                detail: None,
            }]),
            ChatMessage::user_parts(vec![ContentPart::InputAudio {
                data_base64: "AAAA".into(),
                format: "mp3".into(),
            }]),
        ];
        assert_eq!(detect_required_capabilities(&both), "text,vision,audio");

        // After folding/stubbing media parts into text, capability returns cleanly to "text".
        assert_eq!(stub_images_in_messages(&mut both), 2);
        assert_eq!(detect_required_capabilities(&both), "text");
    }

    #[tokio::test]
    async fn stream_turn_emits_x_alex_capabilities_header_for_text_vision_and_audio_turns() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let expected = ["text", "text,vision", "text,audio", "text,vision,audio"];
        let server = tokio::spawn(async move {
            for want in expected {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut raw = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let n = s.read(&mut chunk).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&chunk[..n]);
                    if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&raw).to_ascii_lowercase();
                let needle = format!("x-alex-capabilities: {want}\r\n");
                assert!(head.contains(&needle), "expected `{needle}` in request headers:\n{head}");
                let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                    sse.len()
                );
                s.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let mut cfg = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex", ThinkingLevel::High);
        cfg.api_key = Some("test-key".into());
        let client = AlexLlmClient::new(cfg).unwrap();

        let cases: Vec<Vec<ChatMessage>> = vec![
            vec![ChatMessage::user_text("pure text turn")],
            vec![ChatMessage::user_parts(vec![
                ContentPart::Text("look".into()),
                ContentPart::ImageUrl { url: "data:image/png;base64,AA==".into(), detail: None },
            ])],
            vec![ChatMessage::user_parts(vec![ContentPart::InputAudio {
                data_base64: "AAAA".into(),
                format: "wav".into(),
            }])],
            vec![ChatMessage::user_parts(vec![
                ContentPart::ImageUrl { url: "data:image/png;base64,AA==".into(), detail: None },
                ContentPart::InputAudio { data_base64: "AAAA".into(), format: "wav".into() },
            ])],
        ];
        for msgs in cases {
            let res = client.stream_turn(&msgs, &[], |_| {}).await.unwrap();
            assert_eq!(res.content, "ok");
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn stream_turn_emits_lane_and_turn_headers_and_parses_checkpoint_and_kv_contract() {
        assert_eq!(resolve_alex_lane("alex", Some("coding")), "coding");
        assert_eq!(resolve_alex_lane("alex-voice", Some("coding")), "speak");
        assert_eq!(resolve_alex_lane("alex-speak", Some("coding")), "speak");
        assert_eq!(resolve_alex_lane("alex-talk", Some("coding")), "talk");
        assert_eq!(resolve_alex_lane("alex", Some("voice")), "speak");
        assert_eq!(resolve_alex_lane("alex", Some("speak")), "speak");
        assert_eq!(resolve_alex_lane("alex", Some("talk")), "talk");
        assert_eq!(resolve_alex_lane("alex", Some("reasoning")), "reasoning");
        assert_eq!(resolve_alex_lane("alex", None), "coding");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut raw = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = s.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&chunk[..n]);
                if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let head = String::from_utf8_lossy(&raw).to_ascii_lowercase();
            assert!(head.contains("x-alex-lane: coding\r\n"), "missing x-alex-lane:\n{head}");
            assert!(head.contains("x-alex-turn: 7\r\n"), "missing x-alex-turn:\n{head}");
            assert!(head.contains("x-alex-turn-kind: main\r\n"), "missing x-alex-turn-kind:\n{head}");
            assert!(head.contains("x-session-id: sess-42\r\n"), "missing x-session-id:\n{head}");
            assert!(head.contains("x-alex-session-id: sess-42\r\n"), "missing x-alex-session-id:\n{head}");
            let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: text/event-stream\r\n\
                 x-alex-checkpoint-gen: alex-qwen4-gen03-sha256:9a4f\r\n\
                 x-alex-kv-contract: h0-frozen/1\r\n\
                 x-alex-h0-sha: deadbeef1234\r\n\
                 x-alex-replica: pro6000-br1\r\n\
                 x-alex-render: messages-custom\r\n\
                 x-alex-effort-applied: high\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\r\n{sse}",
                sse.len()
            );
            s.write_all(resp.as_bytes()).await.unwrap();
        });

        let mut cfg = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex", ThinkingLevel::High);
        cfg.api_key = Some("test-key".into());
        let client = AlexLlmClient::new(cfg).unwrap();
        let res = client
            .stream_turn_with_opts(
                &[ChatMessage::user_text("hi")],
                &[],
                StreamTurnOpts {
                    session_id: Some("sess-42".into()),
                    alex_lane: Some("coding"),
                    alex_turn: Some(7),
                    alex_turn_kind: Some("main"),
                    ..StreamTurnOpts::default()
                },
                |_| {},
            )
            .await
            .unwrap();
        server.await.unwrap();
        let gh = &res.timing.gateway_headers;
        assert_eq!(gh.x_alex_checkpoint_gen.as_deref(), Some("alex-qwen4-gen03-sha256:9a4f"));
        assert!(gh.has_h0_frozen_contract());
        assert_eq!(gh.x_alex_h0_sha.as_deref(), Some("deadbeef1234"));
        assert_eq!(gh.x_alex_replica.as_deref(), Some("pro6000-br1"));
        assert_eq!(gh.x_alex_render.as_deref(), Some("messages-custom"));
        assert_eq!(gh.x_alex_effort_applied.as_deref(), Some("high"));
    }

    #[test]
    fn pq_provider_prioritizes_x25519mlkem768_and_pq_only_forbids_classical_fallback() {
        install_pq_provider();
        let default = rustls::crypto::CryptoProvider::get_default().expect("default installed");
        assert_eq!(
            default.kx_groups.first().map(|g| g.name()),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
        assert!(is_pq_kx_group(rustls::NamedGroup::X25519MLKEM768));
        assert!(is_pq_kx_group(rustls::NamedGroup::MLKEM1024));
        assert!(!is_pq_kx_group(rustls::NamedGroup::X25519));

        let pq_only = pq_only_crypto_provider();
        assert_eq!(pq_only.kx_groups.len(), 1);
        assert_eq!(pq_only.kx_groups[0].name(), rustls::NamedGroup::X25519MLKEM768);
    }

    #[tokio::test]
    async fn connect_delivers_all_deltas_past_bounded_channel_capacity_without_drops() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        const TOTAL_DELTAS: usize = 1_500;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let _ = s.read(&mut buf).await;

            let mut sse = String::with_capacity(TOTAL_DELTAS * 64);
            for i in 0..TOTAL_DELTAS {
                sse.push_str(&format!(
                    "data: {{\"choices\":[{{\"delta\":{{\"content\":\"d{i};\"}}}}]}}\n\n"
                ));
            }
            sse.push_str(
                "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":1500}}\n\ndata: [DONE]\n\n",
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                sse.len()
            );
            s.write_all(resp.as_bytes()).await.unwrap();
        });

        let mut cfg = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex", ThinkingLevel::Off);
        cfg.api_key = Some("test-key".into());
        let mut sess = connect(cfg).unwrap();

        sess.commands
            .send(Command::UserText {
                request_id: "req-1".into(),
                response_id: "resp-1".into(),
                text: "stream 1500 deltas".into(),
                context: Vec::new(),
            })
            .await
            .unwrap();

        // Simulate a slow consumer so the bounded 1024-slot `Session.outputs` fills up completely
        // while the SSE stream finishes sending all 1,500 deltas.
        tokio::time::sleep(Duration::from_millis(150)).await;

        let mut received = String::new();
        let mut delta_count = 0usize;
        let mut saw_completed = false;
        while let Some(ev) = tokio::time::timeout(Duration::from_secs(5), sess.outputs.recv())
            .await
            .expect("timed out waiting for alex_llm output")
        {
            match ev {
                Output::Delta { text, .. } => {
                    delta_count += 1;
                    received.push_str(&text);
                }
                Output::Done { status, .. } => {
                    assert_eq!(status, ResponseStatus::Completed);
                    saw_completed = true;
                    break;
                }
                _ => {}
            }
        }
        server.await.unwrap();
        assert!(saw_completed, "expected ResponseStatus::Completed");
        assert_eq!(
            delta_count, TOTAL_DELTAS,
            "zero deltas may be dropped under bounded-channel backpressure"
        );
        let expected: String = (0..TOTAL_DELTAS).map(|i| format!("d{i};")).collect();
        assert_eq!(received, expected, "deltas must arrive in exact FIFO order");
    }

    #[test]
    fn proactive_media_budget_and_selective_400_preserve_newest_full_frames() {
        let mk_png_msg = |label: &str, sha: &str, payload_len: usize| ChatMessage::User {
            parts: vec![
                ContentPart::Text(format!("Lossless native PNG checkpoint `{label}`:")),
                ContentPart::ImagePng {
                    data_url: format!("data:image/png;base64,{}", "A".repeat(payload_len)),
                    sha256: sha.to_string(),
                    width: 640,
                    height: 360,
                },
            ],
        };

        // 5 full frames + 1 zoom crop = 6 media attachments (~6 KB each).
        let mut msgs = vec![
            ChatMessage::System("sys".into()),
            mk_png_msg("cp_1.png", "sha0001_aaaaaaaaaaaa", 1_000),
            mk_png_msg("cp_2.png", "sha0002_bbbbbbbbbbbb", 1_000),
            mk_png_msg("cp_2.png#zoom(0,0,64,64)", "sha000z_zzzzzzzzzzzz", 1_000),
            mk_png_msg("cp_3.png", "sha0003_cccccccccccc", 1_000),
            mk_png_msg("cp_4.png", "sha0004_dddddddddddd", 1_000),
            mk_png_msg("cp_5.png", "sha0005_eeeeeeeeeeee", 1_000),
        ];

        // Below cap: strictly zero mutation.
        let noop = prune_oldest_media_for_budget(&mut msgs, 100_000, 4, "budget");
        assert_eq!(noop.stubbed_count, 0);
        assert_eq!(noop.kept_images, 6);

        // Above cap (~4.5 KB): drops oldest full frame (cp_1) + zoom crop (cp_2#zoom) while
        // preserving newest 4 full frames (cp_2, cp_3, cp_4, cp_5).
        let pruned = prune_oldest_media_for_budget(&mut msgs, 4_500, 4, "budget");
        assert_eq!(pruned.stubbed_count, 2);
        assert_eq!(pruned.kept_images, 4);
        assert_eq!(
            pruned.dropped_sha256s,
            vec!["sha0001_aaaaaaaaaaaa".to_string(), "sha000z_zzzzzzzzzzzz".to_string()]
        );
        assert!(pruned.bytes_after <= 4_500);

        // Progressive 400 recovery: keep newest 3 -> drops cp_2, keeps cp_3/4/5.
        let r1 = stub_oldest_images_keeping_newest(&mut msgs, 3);
        assert_eq!(r1.stubbed_count, 1);
        assert_eq!(r1.kept_images, 3);
        assert_eq!(r1.dropped_sha256s, vec!["sha0002_bbbbbbbbbbbb".to_string()]);

        // Next 400 step: keep newest 1 -> drops cp_3 and cp_4, keeps cp_5.
        let r2 = stub_oldest_images_keeping_newest(&mut msgs, 1);
        assert_eq!(r2.stubbed_count, 2);
        assert_eq!(r2.kept_images, 1);
        assert_eq!(
            r2.dropped_sha256s,
            vec!["sha0003_cccccccccccc".to_string(), "sha0004_dddddddddddd".to_string()]
        );

        // Final 400 fallback: keep 0 -> drops cp_5.
        let r3 = stub_oldest_images_keeping_newest(&mut msgs, 0);
        assert_eq!(r3.stubbed_count, 1);
        assert_eq!(r3.kept_images, 0);
        assert!(!messages_have_images(&msgs));

        // Single oversized attachment (e.g. 11 KB against 10 KB cap) MUST be pruned to honor the cap.
        let mut single_over = vec![ChatMessage::User {
            parts: vec![ContentPart::ImageUrl {
                url: format!("data:image/png;base64,{}", "Z".repeat(11_000)),
                detail: None,
            }],
        }];
        let rep_single = prune_oldest_media_for_budget(&mut single_over, 10_000, 4, "budget");
        assert_eq!(rep_single.stubbed_count, 1);
        assert_eq!(rep_single.kept_images, 0);
        assert!(rep_single.bytes_after <= 10_000);

        // Multiple protected frames whose combined size exceeds budget: drops oldest protected frames
        // until strictly within cap while keeping newest fitting frame(s).
        let mut two_big = vec![
            mk_png_msg("big1.png", "sha_big_1", 6_000),
            mk_png_msg("big2.png", "sha_big_2", 6_000),
        ];
        let rep_two = prune_oldest_media_for_budget(&mut two_big, 7_000, 4, "budget");
        assert_eq!(rep_two.stubbed_count, 1);
        assert_eq!(rep_two.kept_images, 1);
        assert_eq!(rep_two.dropped_sha256s, vec!["sha_big_1".to_string()]);
        assert!(rep_two.bytes_after <= 7_000);

        // Non-PNG MediaFile overflow is strictly capped too.
        let mut pdf_over = vec![ChatMessage::User {
            parts: vec![ContentPart::MediaFile {
                mime_type: "application/pdf".into(),
                filename: Some("big.pdf".into()),
                url_or_data: "B".repeat(12_000),
            }],
        }];
        let rep_pdf = prune_oldest_media_for_budget(&mut pdf_over, 10_000, 4, "budget");
        assert_eq!(rep_pdf.stubbed_count, 1);
        assert!(rep_pdf.bytes_after <= 10_000);

        // Duplicate SHAs must NOT consume multiple protection slots or evict unique frames:
        // [A, B, C, D(old), D(new)] with keep=4 keeps {A, B, C, D(new)} and drops only D(old).
        let mut dup_msgs = vec![
            mk_png_msg("a.png", "sha_a", 1_000),
            mk_png_msg("b.png", "sha_b", 1_000),
            mk_png_msg("c.png", "sha_c", 1_000),
            mk_png_msg("d_old.png", "sha_d", 1_000),
            mk_png_msg("d_new.png", "sha_d", 1_000),
        ];
        let rep_dup = prune_oldest_media_for_budget(&mut dup_msgs, 4_500, 4, "budget");
        assert_eq!(rep_dup.stubbed_count, 1);
        assert_eq!(rep_dup.kept_images, 4);
        assert_eq!(rep_dup.dropped_sha256s, vec!["sha_d".to_string()]);
        let surviving_dup: Vec<String> = dup_msgs
            .iter()
            .filter_map(|m| match m {
                ChatMessage::User { parts } => parts.iter().find_map(|p| match p {
                    ContentPart::ImagePng { sha256, .. } => Some(sha256.clone()),
                    _ => None,
                }),
                _ => None,
            })
            .collect();
        assert_eq!(
            surviving_dup,
            vec!["sha_a", "sha_b", "sha_c", "sha_d"],
            "duplicate D must not evict unique frame A"
        );

        // [A(old), B, C, D, E, A(new)] with keep=4 keeps {C, D, E, A(new)} and drops A(old) + B.
        let mut reattach_msgs = vec![
            mk_png_msg("a_old.png", "sha_a", 1_000),
            mk_png_msg("b.png", "sha_b", 1_000),
            mk_png_msg("c.png", "sha_c", 1_000),
            mk_png_msg("d.png", "sha_d", 1_000),
            mk_png_msg("e.png", "sha_e", 1_000),
            mk_png_msg("a_new.png", "sha_a", 1_000),
        ];
        let rep_re = prune_oldest_media_for_budget(&mut reattach_msgs, 4_500, 4, "budget");
        assert_eq!(rep_re.stubbed_count, 2);
        assert_eq!(rep_re.kept_images, 4);
        assert_eq!(rep_re.dropped_sha256s, vec!["sha_a".to_string(), "sha_b".to_string()]);
        let surviving_re: Vec<String> = reattach_msgs
            .iter()
            .filter_map(|m| match m {
                ChatMessage::User { parts } => parts.iter().find_map(|p| match p {
                    ContentPart::ImagePng { sha256, .. } => Some(sha256.clone()),
                    _ => None,
                }),
                _ => None,
            })
            .collect();
        assert_eq!(surviving_re, vec!["sha_c", "sha_d", "sha_e", "sha_a"]);

        // HTTP 413 Payload Too Large with inline media classifies as MediaBadRequest.
        assert!(should_treat_as_media_bad_request(413, true, "Payload Too Large"));
        assert!(!should_treat_as_media_bad_request(413, false, "Payload Too Large"));
    }
}
