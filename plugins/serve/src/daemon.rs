//! `alex app-server` (serverless-first) & `alex daemon` (optional persistent mode):
//! single-process, silicon-speed Rust runtime for Arca sandboxes, Automagik, and OpenAI SDKs.
//!
//! Combines:
//! 1. Native OpenAI-compatible HTTP/JSON/SSE endpoints over BOTH an authenticated 0600 UDS
//!    (`--socket`) AND an optional loopback TCP listener (`--listen 127.0.0.1:<port>`):
//!    - `GET  /v1/models`           — all 12 canonical Alex models (standard OpenAI list)
//!    - `POST /v1/chat/completions` — standard OpenAI Chat Completions (SSE streaming + JSON)
//!    - `POST /v1/responses`        — standard OpenAI Responses API (SSE streaming + JSON)
//!    - `GET  /v1/status`           — effective runtime, masked auth, TTFT/tok_s/KV-cache telemetry
//!    - `GET  /v1/answer-with`      — live Alex model & thinking menu (`/answer-with` alias)
//!    - `POST /v1/answer-with`      — switch active model / thinking live (`/answer-with` alias)
//!    - `POST /v1/cancel`           — live cancellation of in-flight LLM stream & tools (`/cancel` alias)
//!    - `POST /submit`              — async turn admission for DSH SessionBridge
//!    - `GET  /health`              — liveness, boot_id, session_id, runtime_mode, observer_addr
//! 2. An `alex-protocol` v2 NDJSON TCP observer server (`127.0.0.1:0`, published atomically to
//!    `--observer-file` mode 0600) feeding Automagik's Events, Presence, Mind, Trajectory & Settings.
//!
//! Zero inner VM/hypervisor bloat: Arca owns container sandboxing ("one Alex, one sandbox").

use std::fs::OpenOptions;
use std::io::Write as _;
use std::net::SocketAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use alex_agentd::alex_llm::{
    AlexLlmClient, AlexLlmConfig, CanonicalModelSpec, ChatMessage, DEFAULT_BASE_URL, DEFAULT_MODEL,
    ThinkingLevel, TokenUsage, canonical_model_catalog, default_context_window_for_model,
    default_max_tokens_for_model, estimate_messages_tokens, fetch_enriched_model_catalog,
    resolve_api_key_with_source,
};
use alex_agentd::media::Store as MediaStore;
use alex_protocol::deploy::{CONTEXT_NONE, InstanceIdentity};
use alex_protocol::evolution::{
    DOCTOR_BUNDLE_SCHEMA_V1, DoctorBundle, EvolutionActive, EvolutionGeneration,
    EvolutionTransition, FailureTaxonomyCode, HEALTHZ_SCHEMA_V1, HealthStatus, HealthzReport,
    MAX_DOCTOR_BUNDLE_BYTES, ResourceSnapshot,
};
use alex_protocol::io::read_frame;
use alex_protocol::{
    CommandStatus, Envelope, Event, MonotonicClock, PROTOCOL_VERSION, ResponseStatus, Role, Source,
    Stamper, producer_name, utc_ms,
};
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio::sync::{Mutex, broadcast, mpsc, watch};

use alex_harness::agent_loop::{
    DEFAULT_MAX_PARALLEL, DEFAULT_MAX_TURNS, ExistingLoopOpts, LoopStreamEvent, ToolExecutorHook,
    discover_owner_capabilities_index, run_existing_messages_loop,
};
use alex_harness::prompt::{PromptProfile, resolve_system_prompt_with_alex_dir};
use crate::anthropic_bridge::{
    AnthropicBridgeConfig, handle_anthropic_messages, handle_count_tokens,
};
use crate::codex_rpc::{CodexRpcConfig, CodexRpcServer, serve_upgraded_websocket};
use crate::coding_agents::{
    CodingAgentId, CodingAgentManager, CompleteOAuthRelayRequest, DelegateTaskRequest,
    RegisterOAuthRelayRequest,
};
use crate::canonical_session::{CanonicalChildMeta, CanonicalSessionStore};
use crate::cards_repo::{CardsRepo, MAX_CARD_BYTES, PutCardRequest};
use crate::diagnose::{
    ApproveJobRequest, DiagnoseManager, DiagnosePolicy, DiagnoseTriggerOutcome,
    DiagnoseTriggerRequest, HcDiagnoseWorkerRunner, LiveGitHubIssueTransport,
};
use crate::escape_velocity::{
    EscapeVelocityRuntime, matches_any_topic, parse_topic_filters,
};
use crate::fractal_cx::{FractalCxConfig, FractalCxDispatcher};
use crate::hc_bridge::{HcRuntime, serve_job_terminal_websocket};
use crate::identity_repo::{
    AlexVolumeLayout, IdentityRepo, IdentityUpdateRequest, RepoCommitMeta, VolumeLock,
};
use crate::inspection::{InspectTokenMintRequest, handle_inspect_request};
use crate::jobs::{CreateJobRequest, JobKind, JobStatus, JobStore};
use crate::plugin_ingress::{IngressCaller, PluginHttpRequest, PluginHttpResponse};
use crate::settings_repo::{PatchSettingValueRequest, SettingsRepo, UpsertSettingRequest};
use crate::flight_recorder::{
    CallerRole, FlightRecorder, LlmTurnRecord, ProbeExecutor, ProbeTargetResult, SessionScope,
    SpanProvenance, WorkflowTriggerExecutor, self_diagnose_tool_def,
};
use crate::supervision::{AuthMeResponse, SupervisionStore};
use crate::ui_connect::{SaveUiSessionOutcome, UiConnectStore};
use crate::live_voice::{
    LiveVoiceConfig, VoiceBrainEvent, VoiceBrainStarter, VoiceTelemetrySink,
    serve_live_voice_websocket_with_brain_and_recorder,
};
use crate::oidc_auth::{
    DEFAULT_OIDC_CLIENT_ID, DEFAULT_OIDC_ISSUER, OIDC_CALLBACK_PATH, OIDC_FLOW_COOKIE_NAME,
    OIDC_START_PATH, OidcClient, OidcConfig, OidcError, accept_prefers_json,
    build_flow_clear_cookie_header, build_flow_set_cookie_header, compute_redirect_uri,
};
use crate::web_auth::{
    OwnerSessionStore, SESSION_COOKIE_NAME, SpaAssetOutcome, build_clear_cookie_header,
    build_set_cookie_header, check_safe_read_same_site, check_same_origin, extract_cookie,
    has_query_token_param, is_api_path, is_secure_request, open_spa_asset, open_vendor_asset,
};
use alex_harness::runtime_token::load_or_create_token;
use alex_harness::multimodal::parse_openai_content_parts;
use crate::owner_tools::{
    MAX_ROLLING_VISION_IMAGES, OwnerSubagentRuntime, compute_post_tool_separator,
    execute_mcp_tool, execute_spawn_agent, is_privileged_only_tool, is_subagent_tool,
    prune_rolling_vision_images,
};
use alex_harness::tools::ToolContext;
#[cfg(not(feature = "mounts"))]
use alex_harness::tools::tool_definitions_with_capabilities;

const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 32 * 1024 * 1024;
const MAX_SUBMIT_CHARS: usize = 32_768;
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerMode {
    /// Ephemeral serverless-first runtime (default for Automagik, Arca containers, CI).
    AppServer,
    /// Optional persistent local multi-client daemon mode.
    Daemon,
}

impl ServerMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AppServer => "app-server",
            Self::Daemon => "daemon",
        }
    }
}

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub mode: ServerMode,
    pub socket_path: PathBuf,
    pub listen_addr: Option<SocketAddr>,
    pub token_file: PathBuf,
    pub observer_file: PathBuf,
    pub data_dir: PathBuf,
    /// Persistent `/alex` volume root containing `repo/` (Git identity) and `runtime/` (RFC 0007).
    pub alex_dir: PathBuf,
    /// Optional built single-origin SPA directory (`apps/web/dist`) served on non-API `GET`/`HEAD`.
    pub web_dir: Option<PathBuf>,
    pub cwd: PathBuf,
    pub base_url: String,
    pub model: String,
    pub thinking: ThinkingLevel,
    pub api_key_env: Option<String>,
    pub max_tokens: Option<u32>,
    pub context_window: Option<u32>,
    pub max_turns: u64,
    pub enable_tools: bool,
    /// When `false` (`--no-journal`), do not open or write `journal.jsonl` on disk (RAM-only ephemeral mode).
    pub enable_journal: bool,
    pub lifeline_stdin: bool,
    pub allow_unauthenticated: bool,
    /// Explicitly permit binding non-loopback TCP (e.g. `0.0.0.0:7700` inside Arca).
    /// Strictly requires a pre-provisioned `--token-file` and enforces Bearer auth on HTTP & WS.
    pub allow_non_loopback: bool,
    /// Optional Living Box evolution directory (`active.json`, `gen-NNNN.json`, `transition.json`).
    pub evolution_dir: Option<PathBuf>,
    /// Optional live per-person `FractalCx` Firecracker microVM dispatcher config.
    pub fractal_cx: Option<FractalCxConfig>,
    /// When `Some`, require WebSocket connections (`codex --remote`) to present this exact Bearer token.
    /// When `None`, local loopback/UDS WebSocket connections are accepted directly without extra token plumbing.
    pub ws_auth_token: Option<String>,
    /// Optional outbound channel webhook URL (`ALEX_SUPERVISION_DELIVERY_URL`) for delivering
    /// leased human supervisor replies via `HttpSupervisionDeliveryBridge` (RFC 0009).
    pub supervision_delivery_url: Option<String>,
    /// Optional Bearer token (`ALEX_SUPERVISION_DELIVERY_TOKEN`) for outbound supervision delivery.
    pub supervision_delivery_token: Option<String>,
    /// Optional Automagik ID OIDC configuration (`ALEX_OIDC_*` / `--oidc-*`).
    /// When `None`, OIDC login is disabled.
    pub oidc: Option<OidcConfig>,
    /// Whether `POST /_alex/auth/login` (owner-token browser login) is enabled (default `true`).
    /// Disabling requires `oidc` to be configured; Bearer / `X-Api-Key` API auth remains intact.
    pub owner_token_login_enabled: bool,
    /// Optional hot-mountable Rust plugin registry (`alex.mount.v1`, enabled via `--features mounts`).
    #[cfg(feature = "mounts")]
    pub mount_registry: Option<Arc<crate::mount::MountRegistry>>,
}

impl DaemonConfig {
    pub fn from_defaults(runtime_dir: PathBuf, cwd: PathBuf) -> Self {
        let base_url = std::env::var("ALEX_BASE_URL")
            .or_else(|_| std::env::var("AUTOMAGIK_LLM_BASE_URL"))
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_BASE_URL.to_string());
        let model = std::env::var("ALEX_MODEL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_MODEL.to_string());
        let thinking = std::env::var("ALEX_THINKING")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .and_then(|s| ThinkingLevel::parse(&s).ok())
            .map(normalize_thinking)
            .unwrap_or(ThinkingLevel::High);
        let max_tokens = std::env::var("ALEX_MAX_TOKENS").ok().and_then(|s| s.trim().parse().ok());
        let context_window = std::env::var("ALEX_CONTEXT_WINDOW").ok().and_then(|s| s.trim().parse().ok());
        let evolution_dir = std::env::var_os("ALEX_EVOLUTION_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let alex_dir = std::env::var_os("ALEX_DIR")
            .filter(|v| !v.is_empty())
            .or_else(|| std::env::var_os("ALEX_HOME").filter(|v| !v.is_empty()))
            .map(PathBuf::from)
            .unwrap_or_else(|| runtime_dir.join("alex"));
        let web_dir = std::env::var_os("ALEX_WEB_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let supervision_delivery_url = std::env::var("ALEX_SUPERVISION_DELIVERY_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let supervision_delivery_token = std::env::var("ALEX_SUPERVISION_DELIVERY_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let (oidc, owner_token_login_enabled) = OidcConfig::from_env();
        Self {
            mode: ServerMode::AppServer,
            socket_path: runtime_dir.join("control.sock"),
            listen_addr: None,
            token_file: runtime_dir.join("token"),
            observer_file: runtime_dir.join("observer.addr"),
            data_dir: runtime_dir,
            alex_dir,
            web_dir,
            cwd,
            base_url,
            model,
            thinking,
            api_key_env: None,
            max_tokens,
            context_window,
            max_turns: DEFAULT_MAX_TURNS,
            enable_tools: true,
            enable_journal: true,
            lifeline_stdin: false,
            allow_unauthenticated: false,
            allow_non_loopback: false,
            evolution_dir,
            fractal_cx: None,
            ws_auth_token: None,
            supervision_delivery_url,
            supervision_delivery_token,
            oidc,
            owner_token_login_enabled,
            #[cfg(feature = "mounts")]
            mount_registry: None,
        }
    }
}

fn alex_model_catalog(initial_model: &str, initial_thinking: ThinkingLevel) -> Vec<CanonicalModelSpec> {
    canonical_model_catalog(&[], Some(initial_model), normalize_thinking(initial_thinking))
}

fn detect_sandbox_boundary() -> &'static str {
    if std::env::var_os("ARCA_SANDBOX").is_some()
        || std::env::var_os("ARCA_SANDBOX_ID").is_some()
        || std::env::var_os("AUTOMAGIK_GATE_CLOUD_WORKSPACE").is_some()
        || std::path::Path::new("/.dockerenv").exists()
        || std::path::Path::new("/run/.containerenv").exists()
    {
        "arca-container"
    } else {
        "host-workspace"
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct LiveChildMeta {
    pub(crate) child_id: String,
    pub(crate) label: String,
    pub(crate) kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) slot: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) task_preview: Option<String>,
}

pub(crate) enum LiveTurnEvent {
    ReasoningDelta(String),
    ContentDelta(String),
    ToolStarted {
        call_id: String,
        name: String,
        args_preview: String,
        child: Option<LiveChildMeta>,
    },
    ToolFinished {
        call_id: String,
        name: String,
        ok: bool,
        duration_ms: u64,
        output_preview: String,
        child: Option<LiveChildMeta>,
    },
    ChildStarted {
        child_id: String,
        label: String,
        kind: String,
        task: String,
        slot_id: Option<String>,
    },
    ChildDelta {
        child_id: String,
        text_delta: Option<String>,
        reasoning_delta: Option<String>,
    },
    ChildToolStarted {
        child_id: String,
        call_id: String,
        tool: String,
        args_preview: String,
        slot_id: Option<String>,
    },
    ChildToolFinished {
        child_id: String,
        call_id: String,
        tool: String,
        ok: bool,
        duration_ms: u64,
        output_preview: String,
        slot_id: Option<String>,
    },
    ChildFinished {
        child_id: String,
        status: String,
        ok: bool,
        summary: String,
        duration_ms: u64,
        slot_id: Option<String>,
    },
    Finished {
        status: ResponseStatus,
        content: String,
        reasoning: String,
        usage: TokenUsage,
        error: Option<String>,
    },
}

impl LiveTurnEvent {
    fn to_alex_event(&self) -> Option<(&'static str, Value)> {
        match self {
            Self::ToolStarted {
                call_id,
                name,
                args_preview,
                child,
            } => Some((
                "alex.tool_started",
                json!({
                    "type": "tool_started",
                    "call_id": call_id,
                    "tool": name,
                    "args_preview": args_preview,
                    "child": child,
                }),
            )),
            Self::ToolFinished {
                call_id,
                name,
                ok,
                duration_ms,
                output_preview,
                child,
            } => Some((
                "alex.tool_finished",
                json!({
                    "type": "tool_finished",
                    "call_id": call_id,
                    "tool": name,
                    "ok": ok,
                    "duration_ms": duration_ms,
                    "output_preview": output_preview,
                    "child": child,
                }),
            )),
            Self::ChildStarted {
                child_id,
                label,
                kind,
                task,
                slot_id,
            } => Some((
                "alex.child_started",
                json!({
                    "type": "child_started",
                    "child_id": child_id,
                    "label": label,
                    "kind": kind,
                    "task": task,
                    "slot_id": slot_id,
                }),
            )),
            Self::ChildDelta {
                child_id,
                text_delta,
                reasoning_delta,
            } => Some((
                "alex.child_delta",
                json!({
                    "type": "child_delta",
                    "child_id": child_id,
                    "text_delta": text_delta,
                    "reasoning_delta": reasoning_delta,
                }),
            )),
            Self::ChildToolStarted {
                child_id,
                call_id,
                tool,
                args_preview,
                slot_id,
            } => Some((
                "alex.child_tool_started",
                json!({
                    "type": "child_tool_started",
                    "child_id": child_id,
                    "call_id": call_id,
                    "tool": tool,
                    "args_preview": args_preview,
                    "slot_id": slot_id,
                }),
            )),
            Self::ChildToolFinished {
                child_id,
                call_id,
                tool,
                ok,
                duration_ms,
                output_preview,
                slot_id,
            } => Some((
                "alex.child_tool_finished",
                json!({
                    "type": "child_tool_finished",
                    "child_id": child_id,
                    "call_id": call_id,
                    "tool": tool,
                    "ok": ok,
                    "duration_ms": duration_ms,
                    "output_preview": output_preview,
                    "slot_id": slot_id,
                }),
            )),
            Self::ChildFinished {
                child_id,
                status,
                ok,
                summary,
                duration_ms,
                slot_id,
            } => Some((
                "alex.child_finished",
                json!({
                    "type": "child_finished",
                    "child_id": child_id,
                    "status": status,
                    "ok": ok,
                    "summary": summary,
                    "duration_ms": duration_ms,
                    "slot_id": slot_id,
                }),
            )),
            Self::ReasoningDelta(_) | Self::ContentDelta(_) | Self::Finished { .. } => None,
        }
    }
}

fn normalize_thinking(level: ThinkingLevel) -> ThinkingLevel {
    match level {
        ThinkingLevel::Medium => ThinkingLevel::High,
        other => other,
    }
}

#[derive(Debug, Clone, Default)]
struct TelemetryState {
    turns: u64,
    last_ttft_ms: Option<u64>,
    last_decode_tok_s: f64,
    usage: TokenUsage,
    estimated_context_tokens: u64,
    context_window: u32,
}

struct SessionState {
    model: String,
    thinking: ThinkingLevel,
    answer_rev: u64,
    catalog: Vec<CanonicalModelSpec>,
    messages: Vec<ChatMessage>,
    busy: bool,
    active_turn_id: Option<String>,
    active_response_id: Option<String>,
    telemetry: TelemetryState,
}

struct Daemon {
    cfg: DaemonConfig,
    token: String,
    boot_id: String,
    binary_sha256: String,
    evolution_dir: PathBuf,
    instance_id: String,
    session_id: String,
    utc_ms_at_origin: u64,
    started: Instant,
    observer_addr: SocketAddr,
    listen_addr: Option<SocketAddr>,
    journal_path: PathBuf,
    journal_last_seq: AtomicU64,
    journal_file: std::sync::Mutex<Option<std::fs::File>>,
    stamper: std::sync::Mutex<Stamper>,
    bus: broadcast::Sender<Arc<Envelope>>,
    attachments: AtomicU64,
    command_gen: AtomicU64,
    turn_seq: AtomicU64,
    session: Mutex<SessionState>,
    cancel_tx: Mutex<Option<watch::Sender<bool>>>,
    tool_ctx: Arc<ToolContext>,
    codex_rpc: Arc<CodexRpcServer>,
    fractal_cx: Option<Arc<FractalCxDispatcher>>,
    #[cfg(feature = "mounts")]
    mount_registry: Arc<crate::mount::MountRegistry>,
    #[cfg(feature = "mounts")]
    mount_dispatcher: crate::mount::DualToolDispatcher,
    _volume_lock: VolumeLock,
    identity_repo: Arc<IdentityRepo>,
    cards_repo: Arc<CardsRepo>,
    settings_repo: Arc<SettingsRepo>,
    jobs: Arc<JobStore>,
    coding_agents: Arc<CodingAgentManager>,
    sessions: Arc<OwnerSessionStore>,
    oidc: Option<Arc<OidcClient>>,
    flight_recorder: Arc<FlightRecorder>,
    diagnose: Arc<DiagnoseManager>,
    supervision: Arc<SupervisionStore>,
    ui_connect: Arc<UiConnectStore>,
    canonical_session: Arc<CanonicalSessionStore>,
    shutdown_rx: watch::Receiver<bool>,
    escape_velocity: Arc<EscapeVelocityRuntime>,
    #[cfg(test)]
    pre_nonstream_finish_barrier: Arc<Mutex<Option<(watch::Sender<bool>, watch::Receiver<bool>)>>>,
    #[cfg(test)]
    pre_stream_header_barrier: Arc<Mutex<Option<(watch::Sender<bool>, watch::Receiver<bool>)>>>,
}

/// Commit turn messages and clear active-turn ownership ONLY when `persist_messages` is true
/// AND `turn_id` still matches `s.active_turn_id`.
///
/// Prevents a cancelled or stale turn from overwriting a newer active turn's `s.messages` or
/// clearing the newer turn's `busy` / `cancel_tx` slot. Returns `true` when the caller should
/// clear `self.cancel_tx`.
fn commit_turn_session_state(
    s: &mut SessionState,
    turn_id: &str,
    messages: Vec<ChatMessage>,
    persist_messages: bool,
) -> bool {
    if !persist_messages {
        return false;
    }
    if s.active_turn_id.as_deref() == Some(turn_id) {
        s.messages = messages;
        s.busy = false;
        s.active_turn_id = None;
        s.active_response_id = None;
        true
    } else {
        false
    }
}

/// Write and flush one journal line BEFORE advancing `journal_last_seq`.
/// Returns `Err(detail)` on write/flush/poison failure without advancing `journal_last_seq`.
fn record_journal_line(
    journal_file: &std::sync::Mutex<Option<std::fs::File>>,
    journal_last_seq: &AtomicU64,
    seq: u64,
    line: &str,
) -> std::result::Result<(), String> {
    match journal_file.lock() {
        Ok(mut guard) => {
            if let Some(file) = guard.as_mut()
                && let Err(err) = file.write_all(line.as_bytes()).and_then(|()| file.flush())
            {
                return Err(format!("journal write failed at seq {seq}: {err}"));
            }
        }
        Err(_) => {
            return Err(format!("journal file mutex poisoned at seq {seq}"));
        }
    }
    journal_last_seq.store(seq, Ordering::Release);
    Ok(())
}

impl Daemon {
    fn stamp_and_publish(&self, event: Event, cause: Option<String>) -> Envelope {
        let env = self.stamper.lock().expect("stamper").stamp(event, cause);
        let line = env.to_line();
        if let Err(detail) =
            record_journal_line(&self.journal_file, &self.journal_last_seq, env.seq, &line)
        {
            eprintln!("alex-serve journal fault: {detail}");
            let fault_env = self.ephemeral_envelope(Event::JournalFault { detail });
            let _ = self.bus.send(Arc::new(fault_env));
        }

        let _ = self.bus.send(Arc::new(env.clone()));
        env
    }

    fn ephemeral_envelope(&self, event: Event) -> Envelope {
        let s = self.stamper.lock().expect("stamper");
        s.ephemeral(event)
    }

    fn hello_event(&self) -> Event {
        let model = self
            .session
            .try_lock()
            .map(|s| s.model.clone())
            .unwrap_or_else(|_| self.cfg.model.clone());
        let journal_bytes = std::fs::metadata(&self.journal_path).map(|m| m.len()).unwrap_or(0);
        Event::Hello {
            protocol: PROTOCOL_VERSION,
            agent: "alex".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            boot_id: self.boot_id.clone(),
            utc_ms_at_origin: self.utc_ms_at_origin,
            journal: self.journal_path.display().to_string(),
            backend: Some(format!("alex-llm:{model}")),
            deployment: None,
            instance: Some(InstanceIdentity {
                instance_id: self.instance_id.clone(),
                session_id: self.session_id.clone(),
                state_schema: 1,
                journal_bytes_at_boot: journal_bytes,
                context: CONTEXT_NONE.into(),
                context_restore: None,
            }),
            command_generation: Some(self.command_gen.load(Ordering::Relaxed)),
        }
    }

    fn resolve_caller_scope_and_name(
        &self,
        verified_cookie: Option<&crate::web_auth::SessionInfo>,
        req: &ParsedHttpRequest,
    ) -> (SessionScope, String) {
        // Bind session identity strictly from server-verified authentication credentials
        // (NEVER trust caller-supplied `X-Alex-Session-Id` or `X-Alex-Caller-Role` for
        // privilege escalation or cross-session redirection).
        let (base_role, display_name, bound_principal, bound_sid) = match verified_cookie {
            Some(info) => (
                info.role.clone(),
                info.display_name.clone(),
                format!(
                    "cookie:{}",
                    &info.session_digest[..16.min(info.session_digest.len())]
                ),
                info.session_digest.clone(),
            ),
            None => (
                CallerRole::Owner,
                "Owner".to_string(),
                "owner".to_string(),
                self.session_id.clone(),
            ),
        };
        let role_rank = |r: &CallerRole| -> u8 {
            match r {
                CallerRole::Owner => 4,
                CallerRole::Operator { .. } => 3,
                CallerRole::Trainer { .. } => 2,
                CallerRole::Curator => 1,
                CallerRole::EndUser => 0,
            }
        };
        let requested_role = req
            .x_alex_caller_role
            .as_deref()
            .map(str::trim)
            .unwrap_or("");
        let effective_role = if requested_role.is_empty() {
            base_role
        } else if requested_role.eq_ignore_ascii_case("owner") {
            // Only preserve Owner when the server-verified credential is already Owner;
            // any escalation attempt fails closed to EndUser.
            if matches!(base_role, CallerRole::Owner) {
                CallerRole::Owner
            } else {
                CallerRole::EndUser
            }
        } else if requested_role.eq_ignore_ascii_case("curator") {
            // Header narrowing to `curator` is allowed only when base role >= Curator.
            if role_rank(&CallerRole::Curator) <= role_rank(&base_role) {
                CallerRole::Curator
            } else {
                CallerRole::EndUser
            }
        } else {
            // Never allow header-minted wildcard `operator`/`trainer` or unknown roles;
            // those MUST come strictly from server-verified session credentials.
            CallerRole::EndUser
        };
        let scope = SessionScope {
            principal_id: if matches!(effective_role, CallerRole::EndUser) {
                "end_user".to_string()
            } else {
                bound_principal
            },
            session_id: bound_sid,
            role: effective_role,
        };
        (scope, display_name)
    }

    fn resolve_caller_scope(
        &self,
        verified_cookie: Option<&crate::web_auth::SessionInfo>,
        req: &ParsedHttpRequest,
    ) -> SessionScope {
        self.resolve_caller_scope_and_name(verified_cookie, req).0
    }

    fn resolved_tool_definitions_for_scope(
        &self,
        scope: &SessionScope,
    ) -> Vec<alex_agentd::alex_llm::ToolDef> {
        if !self.cfg.enable_tools {
            return vec![];
        }
        let privileged = scope.is_privileged();
        #[cfg(feature = "mounts")]
        let mut defs = self
            .mount_dispatcher
            .tool_definitions_with_capabilities(privileged, privileged);
        #[cfg(not(feature = "mounts"))]
        let mut defs = tool_definitions_with_capabilities(privileged, privileged);

        if privileged && !defs.iter().any(|d| d.name == "self_diagnose") {
            defs.push(self_diagnose_tool_def());
        }
        defs
    }

    fn build_probe_executor(&self) -> ProbeExecutor {
        let base_url_c = self.cfg.base_url.clone();
        let api_key_env_c = self.cfg.api_key_env.clone();
        let allow_unauth_c = self.cfg.allow_unauthenticated;
        let cwd_c = self.cfg.cwd.clone();
        let alex_dir_c = self.cfg.alex_dir.clone();
        let (api_key, _) = self.resolve_auth();
        Arc::new(move || {
            let mut cfg_c = LiveVoiceConfig::from_env_with_base(
                &base_url_c,
                api_key_env_c.clone(),
                allow_unauth_c,
            );
            if let Some(vp) =
                crate::live_voice::load_confined_voice_profile(&cwd_c, Some(&alex_dir_c))
            {
                cfg_c.apply_confined_voice_profile(vp);
            }
            let api_key_c = api_key.clone();
            Box::pin(async move {
                let Ok(http) = reqwest::Client::builder()
                    .timeout(Duration::from_secs(3))
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                else {
                    return Vec::new();
                };
                let probe_one = |name: &'static str,
                                 url_opt: Option<String>,
                                 use_get: bool,
                                 bearer: Option<String>| {
                    let http = http.clone();
                    async move {
                        let Some(url) = url_opt else {
                            return ProbeTargetResult {
                                target: name.to_string(),
                                configured: false,
                                ok: false,
                                latency_ms: None,
                                http_status: None,
                                code: "unconfigured".to_string(),
                            };
                        };
                        let t0 = Instant::now();
                        let mut req = if use_get {
                            http.get(&url)
                        } else {
                            http.head(&url)
                        };
                        if let Some(k) = bearer.as_deref() {
                            req = req.bearer_auth(k);
                        }
                        match req.send().await {
                            Ok(resp) => {
                                let status = resp.status().as_u16();
                                let (ok, code) = match status {
                                    200..=299 => (true, "ok"),
                                    // POST-only audio endpoints may return 405 to HEAD while healthy.
                                    405 if !use_get => (true, "ok"),
                                    300..=399 => (false, "unexpected_redirect"),
                                    401 | 403 => (false, "auth_error"),
                                    404 => (false, "not_found"),
                                    400..=499 => (false, "http_4xx"),
                                    _ => (false, "http_5xx"),
                                };
                                ProbeTargetResult {
                                    target: name.to_string(),
                                    configured: true,
                                    ok,
                                    latency_ms: Some(t0.elapsed().as_millis() as u64),
                                    http_status: Some(status),
                                    code: code.to_string(),
                                }
                            }
                            Err(_) => ProbeTargetResult {
                                target: name.to_string(),
                                configured: true,
                                ok: false,
                                latency_ms: Some(t0.elapsed().as_millis() as u64),
                                http_status: None,
                                code: "unreachable".to_string(),
                            },
                        }
                    }
                };
                let voice_url = Some(format!("{}/models", cfg_c.llm_base_url.trim_end_matches('/')));
                let (r1, r2, r3) = tokio::join!(
                    probe_one("alex-voice", voice_url, true, api_key_c.clone()),
                    probe_one("alex-stt", cfg_c.stt_url.clone(), false, api_key_c.clone()),
                    probe_one("alex-tts", cfg_c.tts_url.clone(), false, api_key_c),
                );
                vec![r1, r2, r3]
            })
        })
    }

    async fn execute_tool_call_for_scope(
        &self,
        name: &str,
        args: &str,
        turn_id: &str,
        scope: &SessionScope,
    ) -> alex_harness::tools::ToolOutcome {
        if !scope.is_privileged() && is_privileged_only_tool(name) {
            return alex_harness::tools::ToolOutcome::err(format!(
                "tool `{name}` requires privileged Owner/Operator/Trainer scope"
            ));
        }
        if matches!(name, "tool_search" | "tool_call") {
            return execute_mcp_tool(
                &self.tool_ctx,
                &self.cfg.data_dir,
                &self.cfg.alex_dir,
                name,
                args,
            )
            .await;
        }
        if name == "self_diagnose" {
            let probe = self.build_probe_executor();
            let diag = Arc::clone(&self.diagnose);
            let wf_exec: WorkflowTriggerExecutor = Arc::new(move |wf_scope, inc| {
                let diag_c = Arc::clone(&diag);
                Box::pin(async move {
                    match diag_c
                        .trigger_diagnose(DiagnoseTriggerRequest {
                            incident: inc,
                            provenance: SpanProvenance::UserTurn,
                            scope: wf_scope,
                        })
                        .await
                    {
                        Ok(outcome) => serde_json::to_value(&outcome)
                            .map_err(|e| format!("serializing workflow outcome: {e}")),
                        Err(e) => Err(e.to_string()),
                    }
                })
            });
            return match self
                .flight_recorder
                .execute_self_diagnose_with_workflow(scope, args, Some(&probe), Some(&wf_exec))
                .await
            {
                Ok(val) => alex_harness::tools::ToolOutcome::ok(
                    serde_json::to_string(&val).unwrap_or_else(|_| "{}".to_string()),
                ),
                Err(err) => alex_harness::tools::ToolOutcome::err(err),
            };
        }
        #[cfg(feature = "mounts")]
        {
            let identity = alex_mount_abi::HostIdentity {
                session_id: Some(scope.session_id.clone()),
                ..Default::default()
            };
            self.mount_dispatcher
                .execute(&self.tool_ctx, name, args, &identity, Some(turn_id))
                .await
        }
        #[cfg(not(feature = "mounts"))]
        {
            let _ = turn_id;
            self.tool_ctx.execute(name, args).await
        }
    }

    fn resolve_auth(&self) -> (Option<String>, String) {
        match resolve_api_key_with_source(None, self.cfg.api_key_env.as_deref()) {
            Some((k, src)) => (Some(k), src),
            None => (None, "none".into()),
        }
    }

    fn auth_ok_or_loopback(&self) -> bool {
        let (key, _) = self.resolve_auth();
        key.is_some() || self.cfg.allow_unauthenticated || is_loopback_url(&self.cfg.base_url)
    }

    async fn answer_with_json(&self) -> Value {
        let s = self.session.lock().await;
        let current = s.catalog.iter().find(|m| m.id == s.model).unwrap_or(&s.catalog[0]);
        let levels: Vec<&str> = current.efforts.iter().map(|e| e.as_str()).collect();
        let chosen_effort = if current.efforts.contains(&s.thinking) {
            s.thinking.as_str()
        } else {
            current.default_effort.as_str()
        };
        let options: Vec<Value> = s
            .catalog
            .iter()
            .map(|m| {
                let opt_levels: Vec<&str> = m.efforts.iter().map(|e| e.as_str()).collect();
                json!({
                    "id": m.id,
                    "name": m.display_name,
                    "where": "direct",
                    "provider": "Automagik Cloud",
                    "memories": false,
                    "confirm": false,
                    "efforts": !m.efforts.is_empty(),
                    "levels": opt_levels,
                })
            })
            .collect();
        let why = if self.auth_ok_or_loopback() {
            Value::Null
        } else {
            json!("Not signed in: run `alex login` in a terminal")
        };
        json!({
            "rev": s.answer_rev,
            "chosen": s.model,
            "answering": s.model,
            "why": why,
            "effort": {
                "chosen": chosen_effort,
                "levels": levels,
            },
            "options": options,
        })
    }

    async fn pick_answer_with(&self, body: &Value) -> std::result::Result<Value, (u16, &'static str)> {
        let choice = body.get("choice").and_then(Value::as_str);
        let effort = body.get("effort").and_then(Value::as_str);
        if choice.is_none() && effort.is_none() {
            return Err((400, "body"));
        }

        let mut s = self.session.lock().await;
        if let Some(model_id) = choice {
            let Some(spec) = s.catalog.iter().find(|m| m.id == model_id).cloned() else {
                return Err((409, "not_offered"));
            };
            s.model = spec.id;
            if !spec.efforts.contains(&s.thinking) {
                s.thinking = spec.default_effort;
            }
        }
        if let Some(raw_effort) = effort {
            let Ok(parsed) = ThinkingLevel::parse(raw_effort).map(normalize_thinking) else {
                return Err((409, "not_offered"));
            };
            let current = s.catalog.iter().find(|m| m.id == s.model).unwrap_or(&s.catalog[0]);
            if !current.efforts.contains(&parsed) {
                return Err((409, "not_offered"));
            }
            s.thinking = parsed;
        }
        s.answer_rev += 1;
        let rev = s.answer_rev;
        let after_reply = s.busy;
        let model = s.model.clone();
        let thinking = s.thinking.as_str().to_string();
        drop(s);

        self.stamp_and_publish(
            Event::Log {
                level: "info".into(),
                msg: format!("alex model switched · model={model} thinking={thinking} rev={rev}"),
            },
            None,
        );
        Ok(json!({ "rev": rev, "after_reply": after_reply }))
    }

    async fn status_json(&self) -> Value {
        let (key, auth_source) = self.resolve_auth();
        let authenticated = key.is_some();
        let s = self.session.lock().await;
        let ctx_window = s.telemetry.context_window.max(
            self.cfg
                .context_window
                .unwrap_or_else(|| default_context_window_for_model(&s.model)),
        );
        json!({
            "ok": true,
            "agent": {
                "boot_id": self.boot_id,
                "session_id": self.session_id,
                "runtime_mode": self.cfg.mode.as_str(),
                "backend": format!("alex-llm:{}", s.model),
                "model": s.model,
                "thinking": s.thinking.as_str(),
                "base_url": self.cfg.base_url,
                "authenticated": authenticated,
                "auth_source": auth_source,
                "workspace": self.cfg.cwd.display().to_string(),
                "tools_enabled": self.cfg.enable_tools,
                "sandbox": detect_sandbox_boundary(),
                "version": env!("CARGO_PKG_VERSION"),
            },
            "telemetry": {
                "turns": s.telemetry.turns,
                "last_ttft_ms": s.telemetry.last_ttft_ms,
                "last_decode_tok_s": s.telemetry.last_decode_tok_s,
                "prompt_tokens": s.telemetry.usage.prompt_tokens,
                "cached_tokens": s.telemetry.usage.cached_tokens,
                "completion_tokens": s.telemetry.usage.completion_tokens,
                "reasoning_tokens": s.telemetry.usage.reasoning_tokens,
                "total_tokens": s.telemetry.usage.prompt_tokens.saturating_add(s.telemetry.usage.completion_tokens),
                "context_window": ctx_window,
                "estimated_context_tokens": s.telemetry.estimated_context_tokens,
            },
            "host": {
                "pid": std::process::id(),
                "uptime_ms": self.started.elapsed().as_millis() as u64,
                "runtime_mode": self.cfg.mode.as_str(),
                "observer_addr": self.observer_addr.to_string(),
                "listen_addr": self.listen_addr.map(|a| a.to_string()),
                "active_turn": s.active_turn_id,
                "active_response": s.active_response_id,
                "command_generation": self.command_gen.load(Ordering::Relaxed),
                "attachments": self.attachments.load(Ordering::Relaxed),
            },
        })
    }

    async fn models_json(&self) -> Value {
        let (cur_model, cur_thinking) = {
            let s = self.session.lock().await;
            (s.model.clone(), s.thinking)
        };
        let (api_key, _) = self.resolve_auth();
        let fetched = fetch_enriched_model_catalog(
            &self.cfg.base_url,
            api_key,
            Some(&cur_model),
            cur_thinking,
        )
        .await;
        let s = {
            let mut s = self.session.lock().await;
            // Re-merge the live active model under the lock so a concurrent /answer-with switch is never dropped.
            let live_ids: Vec<String> = fetched.into_iter().map(|m| m.id).collect();
            s.catalog = canonical_model_catalog(&live_ids, Some(&s.model), normalize_thinking(s.thinking));
            s
        };
        let created = self.utc_ms_at_origin / 1000;
        let data: Vec<Value> = s
            .catalog
            .iter()
            .map(|m| {
                let levels: Vec<&str> = m.efforts.iter().map(|e| e.as_str()).collect();
                json!({
                    "id": m.id,
                    "object": "model",
                    "created": created,
                    "owned_by": "automagik",
                    "name": m.display_name,
                    "context_window": m.context_window,
                    "max_output_tokens": m.max_output_tokens,
                    "store_default": m.store_default,
                    "thinking_levels": levels,
                    "default_thinking": m.default_effort.as_str(),
                })
            })
            .collect();
        json!({ "object": "list", "data": data })
    }

    async fn submit_turn(
        self: &Arc<Self>,
        body: &Value,
        scope: SessionScope,
    ) -> std::result::Result<Value, (u16, &'static str)> {
        let Some(text) = body.get("text").and_then(Value::as_str) else {
            return Err((400, "body"));
        };
        let trimmed = text.trim();
        if trimmed.is_empty() || text.chars().count() > MAX_SUBMIT_CHARS {
            return Err((400, "body"));
        }
        if let Some(sess) = body.get("session").and_then(Value::as_str)
            && !sess.is_empty()
            && sess != self.session_id
            && sess != "alex-root"
            && sess != "default"
        {
            return Err((404, "session"));
        }

        let (api_key, _) = self.resolve_auth();
        if api_key.is_none() && !self.cfg.allow_unauthenticated && !is_loopback_url(&self.cfg.base_url) {
            return Err((503, "unauthenticated"));
        }

        let seq = self.turn_seq.fetch_add(1, Ordering::Relaxed);
        let cmd_gen = self.command_gen.fetch_add(1, Ordering::Relaxed) + 1;
        let turn_id = format!("alex-cmd-{}-{seq}", self.boot_id);
        let response_id = format!("{}-r{seq}", self.boot_id);
        let decision_id = format!("{}-d{seq}", self.boot_id);
        // Never allow EndUser turns to read or mutate the Owner's persisted session history.
        let persist = scope.is_privileged();

        // Cancel any previous in-flight turn before starting a new one (Owner session only).
        if persist
            && let Some(prev_tx) = self.cancel_tx.lock().await.take()
        {
            let _ = prev_tx.send(true);
        }

        let (model, thinking, mut messages_snapshot) = {
            let mut s = self.session.lock().await;
            if persist {
                s.busy = true;
                s.active_turn_id = Some(turn_id.clone());
                s.active_response_id = Some(response_id.clone());
                s.messages.push(ChatMessage::user_text(text.to_string()));
                (s.model.clone(), s.thinking, s.messages.clone())
            } else {
                let mut out = Vec::with_capacity(2);
                let sys = resolve_system_prompt_with_alex_dir(
                    &self.cfg.cwd,
                    Some(&self.cfg.alex_dir),
                    None,
                    PromptProfile {
                        enable_tools: self.cfg.enable_tools,
                        enable_subagents: false,
                        visual_qc: false,
                        has_completion_gate: false,
                    },
                );
                if !sys.trim().is_empty() {
                    out.push(ChatMessage::System(sys));
                }
                out.push(ChatMessage::user_text(text.to_string()));
                (s.model.clone(), s.thinking, out)
            }
        };

        if let Some(notice) = self.flight_recorder.take_pending_turn_notice(&scope).await {
            if let Some(ChatMessage::User { parts }) = messages_snapshot.last_mut() {
                parts.insert(0, alex_agentd::alex_llm::ContentPart::Text(notice));
            } else {
                messages_snapshot.push(ChatMessage::user_text(notice));
            }
        }

        if persist {
            self.canonical_session
                .begin_turn(&turn_id, &response_id, text, &model, "tui");
        }

        let (cancel_tx, cancel_rx) = watch::channel(false);
        let keep_cancel_alive = if persist {
            *self.cancel_tx.lock().await = Some(cancel_tx);
            None
        } else {
            // Keep sender alive inside the spawned turn task so non-persistent EndUser turns
            // do NOT self-cancel via channel closure when `submit_turn` returns!
            Some(cancel_tx)
        };

        // Publish canonical protocol v2 admission + decision + response_started frames.
        let admitted_env = self.stamp_and_publish(
            Event::CommandAdmitted {
                command_id: turn_id.clone(),
                generation: cmd_gen,
                status: CommandStatus::Admitted,
                duplicate: false,
                decision_id: Some(decision_id.clone()),
                response_id: Some(response_id.clone()),
                result_text: None,
                detail: None,
            },
            None,
        );
        let decision_env = self.stamp_and_publish(
            Event::Decision {
                decision_id: decision_id.clone(),
                episode_id: turn_id.clone(),
                trigger_event: admitted_env.id.clone(),
                context_rev: cmd_gen,
                candidate_schema: "alex.turn/v1".into(),
                candidates: vec!["respond".into()],
                selected: "respond".into(),
                policy: format!("alex-harness:{model}"),
                latency_ns: 0,
                training_eligibility: "eligible".into(),
                utterance_id: None,
            },
            Some(admitted_env.id),
        );
        self.stamp_and_publish(
            Event::ResponseStarted {
                response_id: response_id.clone(),
                request_id: turn_id.clone(),
                utterance_id: None,
            },
            Some(decision_env.id.clone()),
        );

        let daemon = Arc::clone(self);
        let tid = turn_id.clone();
        let rid = response_id.clone();
        let dec_id = decision_env.id;
        tokio::spawn(async move {
            let _keep_cancel_alive = keep_cancel_alive;
            daemon
                .run_turn_loop(
                    tid,
                    rid,
                    dec_id,
                    model,
                    thinking,
                    api_key,
                    messages_snapshot,
                    persist,
                    None,
                    cancel_rx,
                    None,
                    scope,
                )
                .await;
        });

        Ok(json!({ "accepted": true, "turn_id": turn_id, "response_id": response_id }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_openai_turn(
        self: &Arc<Self>,
        model_override: Option<&str>,
        effort_override: Option<&str>,
        max_tokens_override: Option<u32>,
        messages_override: Vec<ChatMessage>,
        persist_to_session: bool,
        scope: SessionScope,
        external_cancel: Option<(watch::Sender<bool>, watch::Receiver<bool>)>,
    ) -> std::result::Result<(String, String, mpsc::UnboundedReceiver<LiveTurnEvent>, watch::Sender<bool>), (u16, &'static str)> {
        let (api_key, _) = self.resolve_auth();
        if api_key.is_none() && !self.cfg.allow_unauthenticated && !is_loopback_url(&self.cfg.base_url) {
            return Err((503, "unauthenticated"));
        }

        let seq = self.turn_seq.fetch_add(1, Ordering::Relaxed);
        let cmd_gen = self.command_gen.fetch_add(1, Ordering::Relaxed) + 1;
        let turn_id = format!("alex-cmd-{}-{seq}", self.boot_id);
        let response_id = format!("{}-r{seq}", self.boot_id);
        let decision_id = format!("{}-d{seq}", self.boot_id);

        // Never allow EndUser turns to read or mutate the Owner's persisted session history.
        let persist_to_session = persist_to_session && scope.is_privileged();

        if persist_to_session
            && let Some(prev_tx) = self.cancel_tx.lock().await.take()
        {
            let _ = prev_tx.send(true);
        }

        let canonical_user_text = if persist_to_session {
            extract_last_user_text(&messages_override)
        } else {
            None
        };

        let (model, thinking, final_messages) = {
            let mut s = self.session.lock().await;
            let chosen_model = model_override
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| s.model.clone());
            let chosen_thinking = effort_override
                .and_then(|e| ThinkingLevel::parse(e).ok())
                .map(normalize_thinking)
                .unwrap_or(s.thinking);
            if persist_to_session {
                s.busy = true;
                s.active_turn_id = Some(turn_id.clone());
                s.active_response_id = Some(response_id.clone());
            }
            let msgs = if persist_to_session {
                for m in messages_override {
                    s.messages.push(m);
                }
                s.messages.clone()
            } else {
                let has_sys = messages_override.iter().any(|m| matches!(m, ChatMessage::System(_)));
                let mut out = Vec::with_capacity(messages_override.len() + usize::from(!has_sys));
                if !has_sys {
                    let sys = resolve_system_prompt_with_alex_dir(
                        &self.cfg.cwd,
                        Some(&self.cfg.alex_dir),
                        None,
                        PromptProfile {
                            enable_tools: self.cfg.enable_tools,
                            enable_subagents: self.cfg.enable_tools && scope.is_privileged(),
                            visual_qc: false,
                            has_completion_gate: false,
                        },
                    );
                    if !sys.trim().is_empty() {
                        out.push(ChatMessage::System(sys));
                    }
                }
                out.extend(messages_override);
                out
            };
            (chosen_model, chosen_thinking, msgs)
        };

        let mut final_messages = final_messages;
        // Proactive 1-line `[runtime_fault]` turn notice (RFC 0008 §4.2):
        // Strictly `0 B` when healthy, NEVER injected into system prompt (zero KV-cache penalty),
        // and strictly suppressed for `EndUser` or cross-session callers.
        if let Some(notice) = self.flight_recorder.take_pending_turn_notice(&scope).await {
            if let Some(ChatMessage::User { parts }) = final_messages.last_mut() {
                parts.insert(0, alex_agentd::alex_llm::ContentPart::Text(notice));
            } else {
                final_messages.push(ChatMessage::user_text(notice));
            }
        }

        if let Some(ref user_text) = canonical_user_text {
            self.canonical_session
                .begin_turn(&turn_id, &response_id, user_text, &model, "api");
        }

        let (cancel_tx, cancel_rx) = external_cancel.unwrap_or_else(|| watch::channel(false));
        if persist_to_session {
            *self.cancel_tx.lock().await = Some(cancel_tx.clone());
        }
        let (live_tx, live_rx) = mpsc::unbounded_channel();

        let admitted_env = self.stamp_and_publish(
            Event::CommandAdmitted {
                command_id: turn_id.clone(),
                generation: cmd_gen,
                status: CommandStatus::Admitted,
                duplicate: false,
                decision_id: Some(decision_id.clone()),
                response_id: Some(response_id.clone()),
                result_text: None,
                detail: None,
            },
            None,
        );
        let decision_env = self.stamp_and_publish(
            Event::Decision {
                decision_id: decision_id.clone(),
                episode_id: turn_id.clone(),
                trigger_event: admitted_env.id.clone(),
                context_rev: cmd_gen,
                candidate_schema: "alex.turn/v1".into(),
                candidates: vec!["respond".into()],
                selected: "respond".into(),
                policy: format!("alex-harness:{model}"),
                latency_ns: 0,
                training_eligibility: "eligible".into(),
                utterance_id: None,
            },
            Some(admitted_env.id),
        );
        self.stamp_and_publish(
            Event::ResponseStarted {
                response_id: response_id.clone(),
                request_id: turn_id.clone(),
                utterance_id: None,
            },
            Some(decision_env.id.clone()),
        );

        let daemon = Arc::clone(self);
        let tid = turn_id.clone();
        let rid = response_id.clone();
        let m_clone = model.clone();
        let dec_id = decision_env.id;
        tokio::spawn(async move {
            daemon
                .run_turn_loop(
                    tid,
                    rid,
                    dec_id,
                    m_clone,
                    thinking,
                    api_key,
                    final_messages,
                    persist_to_session,
                    max_tokens_override,
                    cancel_rx,
                    Some(live_tx),
                    scope,
                )
                .await;
        });

        Ok((response_id, model, live_rx, cancel_tx))
    }

    async fn cancel_active(&self) -> Value {
        let had = if let Some(tx) = self.cancel_tx.lock().await.as_ref() {
            let _ = tx.send(true);
            true
        } else {
            false
        };
        json!({ "cancelled": had })
    }

    async fn submit_canonical_message(
        self: &Arc<Self>,
        message: &str,
        model_override: Option<&str>,
        thinking_override: Option<&str>,
        system_context: Option<&str>,
        source_override: Option<&str>,
        scope: SessionScope,
    ) -> std::result::Result<(String, String, String), (u16, &'static str)> {
        let trimmed = message.trim();
        if trimmed.is_empty() || message.chars().count() > MAX_SUBMIT_CHARS {
            return Err((400, "body"));
        }
        let (api_key, _) = self.resolve_auth();
        if api_key.is_none() && !self.cfg.allow_unauthenticated && !is_loopback_url(&self.cfg.base_url) {
            return Err((503, "unauthenticated"));
        }

        let seq = self.turn_seq.fetch_add(1, Ordering::Relaxed);
        let cmd_gen = self.command_gen.fetch_add(1, Ordering::Relaxed) + 1;
        let turn_id = format!("alex-cmd-{}-{seq}", self.boot_id);
        let response_id = format!("{}-r{seq}", self.boot_id);
        let decision_id = format!("{}-d{seq}", self.boot_id);

        if let Some(prev_tx) = self.cancel_tx.lock().await.take() {
            let _ = prev_tx.send(true);
        }

        let (model, thinking, mut final_messages) = {
            let mut s = self.session.lock().await;
            let chosen_model = model_override
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| s.model.clone());
            let chosen_thinking = thinking_override
                .and_then(|e| ThinkingLevel::parse(e).ok())
                .map(normalize_thinking)
                .unwrap_or(s.thinking);
            s.busy = true;
            s.active_turn_id = Some(turn_id.clone());
            s.active_response_id = Some(response_id.clone());
            s.messages.push(ChatMessage::user_text(message.to_string()));
            let mut msgs = s.messages.clone();
            if let Some(ctx) = system_context.map(str::trim).filter(|c| !c.is_empty()) {
                if let Some(ChatMessage::System(base)) = msgs.first_mut() {
                    if !base.contains(ctx) {
                        base.push_str("\n\n");
                        base.push_str(ctx);
                    }
                } else {
                    msgs.insert(0, ChatMessage::System(ctx.to_string()));
                }
            }
            (chosen_model, chosen_thinking, msgs)
        };

        if let Some(notice) = self.flight_recorder.take_pending_turn_notice(&scope).await {
            if let Some(ChatMessage::User { parts }) = final_messages.last_mut() {
                parts.insert(0, alex_agentd::alex_llm::ContentPart::Text(notice));
            } else {
                final_messages.push(ChatMessage::user_text(notice));
            }
        }

        let source = source_override
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 32)
            .unwrap_or("web");
        self.canonical_session
            .begin_turn(&turn_id, &response_id, message, &model, source);
        let canonical_sid = self.canonical_session.snapshot().session_id;

        let (cancel_tx, cancel_rx) = watch::channel(false);
        *self.cancel_tx.lock().await = Some(cancel_tx);

        let admitted_env = self.stamp_and_publish(
            Event::CommandAdmitted {
                command_id: turn_id.clone(),
                generation: cmd_gen,
                status: CommandStatus::Admitted,
                duplicate: false,
                decision_id: Some(decision_id.clone()),
                response_id: Some(response_id.clone()),
                result_text: None,
                detail: None,
            },
            None,
        );
        let decision_env = self.stamp_and_publish(
            Event::Decision {
                decision_id: decision_id.clone(),
                episode_id: turn_id.clone(),
                trigger_event: admitted_env.id.clone(),
                context_rev: cmd_gen,
                candidate_schema: "alex.turn/v1".into(),
                candidates: vec!["respond".into()],
                selected: "respond".into(),
                policy: format!("alex-harness:{model}"),
                latency_ns: 0,
                training_eligibility: "eligible".into(),
                utterance_id: None,
            },
            Some(admitted_env.id),
        );
        self.stamp_and_publish(
            Event::ResponseStarted {
                response_id: response_id.clone(),
                request_id: turn_id.clone(),
                utterance_id: None,
            },
            Some(decision_env.id.clone()),
        );

        let daemon = Arc::clone(self);
        let tid = turn_id.clone();
        let rid = response_id.clone();
        let m_clone = model.clone();
        let dec_id = decision_env.id;
        tokio::spawn(async move {
            daemon
                .run_turn_loop(
                    tid,
                    rid,
                    dec_id,
                    m_clone,
                    thinking,
                    api_key,
                    final_messages,
                    true,
                    None,
                    cancel_rx,
                    None,
                    scope,
                )
                .await;
        });

        Ok((canonical_sid, turn_id, response_id))
    }

    async fn reset_canonical_session(&self) -> Result<crate::canonical_session::CanonicalSessionSnapshot> {
        // Persist and commit canonical session reset BEFORE mutating in-memory daemon state
        // so a disk write failure leaves the active session intact (fail-closed).
        let snap = self.canonical_session.reset()?;
        let _ = self.cancel_active().await;
        let fresh_sys = resolve_system_prompt_with_alex_dir(
            &self.cfg.cwd,
            Some(&self.cfg.alex_dir),
            None,
            PromptProfile {
                enable_tools: self.cfg.enable_tools,
                enable_subagents: self.cfg.enable_tools,
                visual_qc: false,
                has_completion_gate: false,
            },
        );
        {
            let mut s = self.session.lock().await;
            s.messages.clear();
            if !fresh_sys.trim().is_empty() {
                s.messages.push(ChatMessage::System(fresh_sys));
            }
            s.busy = false;
            s.active_turn_id = None;
            s.active_response_id = None;
        }
        *self.cancel_tx.lock().await = None;
        self.ui_connect.reset_session();
        Ok(snap)
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_turn_loop(
        self: Arc<Self>,
        turn_id: String,
        response_id: String,
        decision_env_id: String,
        model: String,
        thinking: ThinkingLevel,
        api_key: Option<String>,
        mut messages: Vec<ChatMessage>,
        persist_messages: bool,
        max_tokens_override: Option<u32>,
        cancel_rx: watch::Receiver<bool>,
        live_tx: Option<mpsc::UnboundedSender<LiveTurnEvent>>,
        scope: SessionScope,
    ) {
        let turn_started = Instant::now();
        let mut llm_cfg = AlexLlmConfig::new(&self.cfg.base_url, &model, thinking);
        llm_cfg.api_key = api_key;
        llm_cfg.max_tokens = max_tokens_override
            .or(self.cfg.max_tokens)
            .unwrap_or_else(|| default_max_tokens_for_model(&model));
        llm_cfg.context_window = self
            .cfg
            .context_window
            .unwrap_or_else(|| default_context_window_for_model(&model));

        let client = match AlexLlmClient::new(llm_cfg) {
            Ok(c) => c,
            Err(e) => {
                let err_msg = format!("client init failed: {e}");
                if let Some(tx) = &live_tx {
                    let _ = tx.send(LiveTurnEvent::Finished {
                        status: ResponseStatus::Failed,
                        content: String::new(),
                        reasoning: String::new(),
                        usage: TokenUsage::default(),
                        error: Some(err_msg.clone()),
                    });
                }
                if persist_messages {
                    self.canonical_session.finish_turn_done(
                        &turn_id,
                        &response_id,
                        "",
                        "",
                        &model,
                        Some(&err_msg),
                    );
                }
                self.finish_turn_error(&turn_id, &response_id, &decision_env_id, err_msg, messages, persist_messages)
                    .await;
                return;
            }
        };

        let tools = self.resolved_tool_definitions_for_scope(&scope);
        let (task_types, workflows, include_capabilities) = if scope.is_privileged() {
            let (tt, wf, cap_idx, inc_caps) = discover_owner_capabilities_index(
                &self.cfg.cwd,
                self.cfg.enable_tools,
                self.cfg.enable_tools,
            );
            if let Some(idx) = cap_idx {
                let already_present = messages.iter().any(|m| match m {
                    ChatMessage::User { parts } => parts.iter().any(|p| match p {
                        alex_agentd::alex_llm::ContentPart::Text(t) => {
                            t.contains("<available_skills>")
                                || t.contains("<available_task_types>")
                                || t.contains("<available_workflows>")
                        }
                        _ => false,
                    }),
                    _ => false,
                });
                if !already_present
                    && let Some(ChatMessage::User { parts }) = messages.last_mut()
                {
                    parts.insert(
                        0,
                        alex_agentd::alex_llm::ContentPart::Text(format!("{idx}\n\n")),
                    );
                }
            }
            (Some(tt), Some(wf), inc_caps)
        } else {
            (None, None, false)
        };

        struct TurnStreamBridgeState {
            final_content: String,
            final_reasoning: String,
            needs_turn_separator: bool,
            emitted_step_separator_for_turn: u64,
            tool_start_children: std::collections::HashMap<String, LiveChildMeta>,
            failed_tools: Vec<String>,
        }

        let bridge_state = Arc::new(std::sync::Mutex::new(TurnStreamBridgeState {
            final_content: String::new(),
            final_reasoning: String::new(),
            needs_turn_separator: false,
            emitted_step_separator_for_turn: 0,
            tool_start_children: std::collections::HashMap::new(),
            failed_tools: Vec::new(),
        }));

        let daemon_ev = Arc::clone(&self);
        let bridge_ev = Arc::clone(&bridge_state);
        let live_tx_ev = live_tx.clone();
        let tid_ev = turn_id.clone();
        let rid_ev = response_id.clone();
        let dec_ev = decision_env_id.clone();
        let model_ev = model.clone();
        let thinking_ev = thinking;

        let on_event: Arc<dyn Fn(LoopStreamEvent) + Send + Sync> = Arc::new(move |ev| match ev {
            LoopStreamEvent::ReasoningDelta { delta, .. } if !delta.is_empty() => {
                if persist_messages {
                    daemon_ev
                        .canonical_session
                        .append_reasoning(&tid_ev, &rid_ev, &delta);
                }
                if let Some(tx) = &live_tx_ev {
                    let _ = tx.send(LiveTurnEvent::ReasoningDelta(delta));
                }
            }
            LoopStreamEvent::ContentDelta { turn, delta } if !delta.is_empty() => {
                let sep_to_emit = {
                    let mut st = bridge_ev.lock().unwrap_or_else(|e| e.into_inner());
                    if st.needs_turn_separator && st.emitted_step_separator_for_turn != turn {
                        st.emitted_step_separator_for_turn = turn;
                        compute_post_tool_separator(&st.final_content, &delta)
                    } else {
                        None
                    }
                };
                if let Some(sep) = sep_to_emit {
                    if let Some(tx) = &live_tx_ev {
                        let _ = tx.send(LiveTurnEvent::ContentDelta(sep.to_string()));
                    }
                    if persist_messages {
                        daemon_ev.canonical_session.append_delta(&tid_ev, &rid_ev, sep);
                        daemon_ev.stamp_and_publish(
                            Event::AgentDelta {
                                response_id: rid_ev.clone(),
                                text: sep.to_string(),
                            },
                            Some(dec_ev.clone()),
                        );
                    } else {
                        let env = daemon_ev.ephemeral_envelope(Event::AgentDelta {
                            response_id: rid_ev.clone(),
                            text: sep.to_string(),
                        });
                        let _ = daemon_ev.bus.send(Arc::new(env));
                    }
                }
                if let Some(tx) = &live_tx_ev {
                    let _ = tx.send(LiveTurnEvent::ContentDelta(delta.clone()));
                }
                if persist_messages {
                    daemon_ev
                        .canonical_session
                        .append_delta(&tid_ev, &rid_ev, &delta);
                    daemon_ev.stamp_and_publish(
                        Event::AgentDelta {
                            response_id: rid_ev.clone(),
                            text: delta,
                        },
                        Some(dec_ev.clone()),
                    );
                } else {
                    // Stateless HTTP turns stay strictly RAM-only: never write visitor reply text to journal.jsonl.
                    let env = daemon_ev.ephemeral_envelope(Event::AgentDelta {
                        response_id: rid_ev.clone(),
                        text: delta,
                    });
                    let _ = daemon_ev.bus.send(Arc::new(env));
                }
            }
            LoopStreamEvent::Compaction {
                zone,
                stage,
                before_tokens,
                after_tokens,
                ..
            } => {
                daemon_ev.stamp_and_publish(
                    Event::Log {
                        level: if zone == "http_400_overflow" { "warn" } else { "info" }.into(),
                        msg: format!(
                            "alex compacted context ({stage}, {zone}) · ~{before_tokens} -> ~{after_tokens} tokens"
                        ),
                    },
                    Some(dec_ev.clone()),
                );
            }
            LoopStreamEvent::TurnCompleted {
                turn,
                ttft_ms,
                decode_tok_s,
                usage,
                content,
                reasoning,
                tool_call_count,
                ..
            } => {
                {
                    let mut st = bridge_ev.lock().unwrap_or_else(|e| e.into_inner());
                    if !content.is_empty() {
                        if st.needs_turn_separator {
                            if let Some(sep) = compute_post_tool_separator(&st.final_content, &content) {
                                st.final_content.push_str(sep);
                            }
                            st.needs_turn_separator = false;
                        }
                        st.final_content.push_str(&content);
                    }
                    if let Some(rc) = reasoning
                        && !rc.is_empty()
                    {
                        st.final_reasoning.push_str(&rc);
                    }
                    if tool_call_count > 0 && !st.final_content.is_empty() {
                        st.needs_turn_separator = true;
                    }
                }
                if usage.prompt_tokens > 0 || usage.completion_tokens > 0 {
                    // Backends that omit cached-token usage are reported as `n/a`, never as a 0% KV hit.
                    let cached_s = if usage.cached_tokens_reported {
                        usage.cached_tokens.to_string()
                    } else {
                        "n/a".to_string()
                    };
                    daemon_ev.stamp_and_publish(
                        Event::Log {
                            level: "info".into(),
                            msg: format!(
                                "alex turn {rid_ev} step {turn} · model={model_ev} thinking={} ttft_ms={} decode_tok_s={:.1} prompt={} cached={} completion={} reasoning={}",
                                thinking_ev.as_str(),
                                ttft_ms.unwrap_or(0),
                                decode_tok_s,
                                usage.prompt_tokens,
                                cached_s,
                                usage.completion_tokens,
                                usage.reasoning_tokens,
                            ),
                        },
                        Some(dec_ev.clone()),
                    );
                }
            }
            LoopStreamEvent::ToolStarted {
                call_id,
                name,
                arguments,
                ..
            } => {
                let args_preview = redact_tool_preview(&arguments, 240);
                let start_child = if is_subagent_tool(&name) {
                    None
                } else {
                    extract_child_meta(&name, &arguments, None, &call_id)
                };
                if let Some(ref child) = start_child {
                    let mut st = bridge_ev.lock().unwrap_or_else(|e| e.into_inner());
                    st.tool_start_children.insert(call_id.clone(), child.clone());
                }
                daemon_ev.stamp_and_publish(
                    Event::Log {
                        level: "info".into(),
                        msg: format!("alex tool start · {name} ({args_preview})"),
                    },
                    Some(dec_ev.clone()),
                );
                if persist_messages {
                    daemon_ev.canonical_session.record_tool_started_rich(
                        &tid_ev,
                        &rid_ev,
                        &call_id,
                        &name,
                        &args_preview,
                        start_child.as_ref().map(|c| CanonicalChildMeta {
                            child_id: c.child_id.clone(),
                            label: c.label.clone(),
                            kind: c.kind.clone(),
                            slot: c.slot.clone(),
                            task_preview: c.task_preview.clone(),
                        }),
                    );
                }
                if let Some(tx) = &live_tx_ev {
                    let _ = tx.send(LiveTurnEvent::ToolStarted {
                        call_id,
                        name,
                        args_preview,
                        child: start_child,
                    });
                }
            }
            LoopStreamEvent::ToolFinished {
                call_id,
                name,
                arguments,
                ok,
                duration_ms,
                output,
                ..
            } => {
                let output_preview = redact_tool_preview(&output, 320);
                let start_child = {
                    let mut st = bridge_ev.lock().unwrap_or_else(|e| e.into_inner());
                    if !ok {
                        st.failed_tools.push(name.clone());
                    }
                    st.tool_start_children.remove(&call_id)
                };
                let finish_child = if is_subagent_tool(&name) {
                    None
                } else {
                    extract_child_meta(&name, &arguments, Some(&output), &call_id).or(start_child)
                };
                if persist_messages {
                    daemon_ev.canonical_session.record_tool_finished_rich(
                        &tid_ev,
                        &rid_ev,
                        &call_id,
                        &name,
                        ok,
                        duration_ms,
                        &output_preview,
                        finish_child.as_ref().map(|c| CanonicalChildMeta {
                            child_id: c.child_id.clone(),
                            label: c.label.clone(),
                            kind: c.kind.clone(),
                            slot: c.slot.clone(),
                            task_preview: c.task_preview.clone(),
                        }),
                    );
                }
                if let Some(tx) = &live_tx_ev {
                    let _ = tx.send(LiveTurnEvent::ToolFinished {
                        call_id,
                        name: name.clone(),
                        ok,
                        duration_ms,
                        output_preview,
                        child: finish_child,
                    });
                }
                daemon_ev.stamp_and_publish(
                    Event::Log {
                        level: if ok { "info" } else { "warn" }.into(),
                        msg: format!("alex tool done · {name} ok={ok} bytes={}", output.len()),
                    },
                    Some(dec_ev.clone()),
                );
            }
            LoopStreamEvent::ChildEvent {
                child_id,
                label,
                kind,
                status,
                ..
            } => {
                if persist_messages {
                    daemon_ev
                        .canonical_session
                        .record_child_update(&tid_ev, &child_id, &label, &status, None);
                }
                daemon_ev.stamp_and_publish(
                    Event::Log {
                        level: "info".into(),
                        msg: format!("alex child · {kind}:{child_id} ({label}) status={status}"),
                    },
                    Some(dec_ev.clone()),
                );
            }
            _ => {}
        });

        let daemon_tools = Arc::clone(&self);
        let turn_id_tools = turn_id.clone();
        let response_id_tools = response_id.clone();
        let scope_tools = scope.clone();
        let llm_cfg_tools = client.config.clone();
        let live_tx_tools = live_tx.clone();
        let cancel_rx_tools = cancel_rx.clone();
        let subagent_call_seq = Arc::new(AtomicU64::new(1));
        let tool_executor: ToolExecutorHook = Arc::new(move |name: String, args: String| {
            let daemon_c = Arc::clone(&daemon_tools);
            let tid_c = turn_id_tools.clone();
            let rid_c = response_id_tools.clone();
            let scope_c = scope_tools.clone();
            let llm_cfg_c = llm_cfg_tools.clone();
            let live_tx_c = live_tx_tools.clone();
            let cancel_rx_c = cancel_rx_tools.clone();
            let seq_c = Arc::clone(&subagent_call_seq);
            Box::pin(async move {
                if is_subagent_tool(&name) {
                    if !scope_c.is_privileged() {
                        return Some(alex_harness::tools::ToolOutcome::err(format!(
                            "tool `{name}` requires privileged Owner/Operator/Trainer scope"
                        )));
                    }
                    let seq = seq_c.fetch_add(1, Ordering::Relaxed);
                    let parent_call_id = format!("{tid_c}::sp-{seq}");
                    let (sub_live_tx, drain_handle) = if persist_messages {
                        let (tap_tx, mut tap_rx) = mpsc::unbounded_channel::<LiveTurnEvent>();
                        let canon_tap = Arc::clone(&daemon_c.canonical_session);
                        let fwd_tx = live_tx_c.clone();
                        let tid_tap = tid_c.clone();
                        let rid_tap = rid_c.clone();
                        let handle = tokio::spawn(async move {
                            while let Some(ev) = tap_rx.recv().await {
                                match &ev {
                                    LiveTurnEvent::ChildStarted {
                                        child_id,
                                        label,
                                        kind,
                                        task,
                                        slot_id,
                                    } => {
                                        canon_tap.record_child_started(
                                            &tid_tap,
                                            &rid_tap,
                                            child_id,
                                            label,
                                            kind,
                                            task,
                                            slot_id.as_deref(),
                                        );
                                    }
                                    LiveTurnEvent::ChildDelta {
                                        child_id,
                                        text_delta,
                                        reasoning_delta,
                                    } => {
                                        canon_tap.record_child_delta(
                                            &tid_tap,
                                            &rid_tap,
                                            child_id,
                                            text_delta.as_deref(),
                                            reasoning_delta.as_deref(),
                                        );
                                    }
                                    LiveTurnEvent::ChildToolStarted {
                                        child_id,
                                        call_id,
                                        tool,
                                        args_preview,
                                        slot_id,
                                    } => {
                                        canon_tap.record_child_tool_started(
                                            &tid_tap,
                                            &rid_tap,
                                            child_id,
                                            call_id,
                                            tool,
                                            args_preview,
                                            slot_id.as_deref(),
                                        );
                                    }
                                    LiveTurnEvent::ChildToolFinished {
                                        child_id,
                                        call_id,
                                        tool,
                                        ok,
                                        duration_ms,
                                        output_preview,
                                        slot_id,
                                    } => {
                                        canon_tap.record_child_tool_finished(
                                            &tid_tap,
                                            &rid_tap,
                                            child_id,
                                            call_id,
                                            tool,
                                            *ok,
                                            *duration_ms,
                                            output_preview,
                                            slot_id.as_deref(),
                                        );
                                    }
                                    LiveTurnEvent::ChildFinished {
                                        child_id,
                                        status,
                                        ok,
                                        summary,
                                        duration_ms,
                                        slot_id,
                                    } => {
                                        canon_tap.record_child_finished(
                                            &tid_tap,
                                            &rid_tap,
                                            child_id,
                                            status,
                                            *ok,
                                            summary,
                                            *duration_ms,
                                            slot_id.as_deref(),
                                        );
                                    }
                                    _ => {}
                                }
                                if let Some(ref fwd) = fwd_tx {
                                    let _ = fwd.send(ev);
                                }
                            }
                        });
                        (Some(tap_tx), Some(handle))
                    } else {
                        (live_tx_c, None)
                    };
                    let rt = OwnerSubagentRuntime {
                        llm_cfg: llm_cfg_c,
                        tool_ctx: Arc::clone(&daemon_c.tool_ctx),
                        workspace: daemon_c.cfg.cwd.clone(),
                        data_dir: daemon_c.cfg.data_dir.clone(),
                        alex_dir: daemon_c.cfg.alex_dir.clone(),
                        live_tx: sub_live_tx,
                        cancel_rx: cancel_rx_c,
                    };
                    let out = execute_spawn_agent(rt, &parent_call_id, &args).await;
                    if let Some(handle) = drain_handle {
                        let _ = handle.await;
                    }
                    return Some(out);
                }
                Some(
                    daemon_c
                        .execute_tool_call_for_scope(&name, &args, &tid_c, &scope_c)
                        .await,
                )
            })
        });

        let mut known_input_tokens: u64 = 0;
        let loop_res = run_existing_messages_loop(
            &client,
            Arc::clone(&self.tool_ctx),
            ExistingLoopOpts {
                workspace: self.cfg.cwd.clone(),
                run_id: turn_id.clone(),
                session_id: response_id.clone(),
                turn_id: Some(turn_id.clone()),
                enable_tools: self.cfg.enable_tools,
                allow_subagents: self.cfg.enable_tools && scope.is_privileged(),
                include_capabilities,
                max_turns: self.cfg.max_turns.max(1),
                max_parallel: DEFAULT_MAX_PARALLEL,
                fast: false,
                verify_after_edit: false,
                tools_override: Some(tools.clone()),
                tool_executor: Some(tool_executor),
                cancel_rx: Some(cancel_rx.clone()),
                on_event: Some(on_event),
                event_sink: None,
                mcp_vision_passthrough: true,
                session_log: None,
                ephemeral_log_path: Some(self.cfg.data_dir.join("journal.jsonl")),
                task_types,
                workflows,
            },
            &mut messages,
            &mut known_input_tokens,
        )
        .await;

        let (mut final_content, mut final_reasoning, failed_tools) = {
            let mut st = bridge_state.lock().unwrap_or_else(|e| e.into_inner());
            (
                std::mem::take(&mut st.final_content),
                std::mem::take(&mut st.final_reasoning),
                std::mem::take(&mut st.failed_tools),
            )
        };

        for failed_tool_name in failed_tools {
            // Self-diagnostic tool failures carry `DiagnoseWorkflow` provenance so
            // rate-limit / validation errors NEVER trigger recursive auto-fault notices!
            let provenance = if failed_tool_name == "self_diagnose" {
                SpanProvenance::DiagnoseWorkflow { depth: 1 }
            } else {
                SpanProvenance::UserTurn
            };
            self.flight_recorder
                .record_error(
                    scope.principal_id.clone(),
                    scope.session_id.clone(),
                    Some(turn_id.clone()),
                    provenance,
                    "tool",
                    "tool_exec_failed",
                    None,
                    0,
                    "",
                )
                .await;
        }

        let (
            mut final_status,
            error_detail,
            turn_usage,
            last_ttft_ms,
            last_decode_tok_s,
            effective_ctx_window,
            observed_http_status,
            observed_retries,
        ) = match loop_res {
            Ok(outcome) => {
                let status = if outcome.cancelled || *cancel_rx.borrow() {
                    ResponseStatus::Cancelled
                } else if outcome.error_detail.is_some() || outcome.status == "llm_error" {
                    ResponseStatus::Failed
                } else {
                    ResponseStatus::Completed
                };
                if final_content.is_empty() && !outcome.final_answer.is_empty() && status == ResponseStatus::Completed {
                    final_content = outcome.final_answer;
                }
                if final_reasoning.is_empty()
                    && let Some(rc) = outcome.final_reasoning
                {
                    final_reasoning = rc;
                }
                (
                    status,
                    outcome.error_detail,
                    outcome.usage,
                    outcome.last_ttft_ms,
                    outcome.last_decode_tok_s,
                    outcome.effective_context_window,
                    outcome.observed_http_status,
                    outcome.observed_retries,
                )
            }
            Err(err) => (
                ResponseStatus::Failed,
                Some(format!("{err:#}")),
                TokenUsage::default(),
                None,
                0.0,
                client.config.context_window,
                None,
                0,
            ),
        };

        prune_rolling_vision_images(&mut messages, MAX_ROLLING_VISION_IMAGES);
        let est_after = estimate_messages_tokens(&messages, &tools);
        let clear_cancel = {
            let mut s = self.session.lock().await;
            let cleared = commit_turn_session_state(&mut s, &turn_id, messages, persist_messages);
            s.telemetry.turns += 1;
            if last_ttft_ms.is_some() {
                s.telemetry.last_ttft_ms = last_ttft_ms;
            }
            if last_decode_tok_s > 0.0 {
                s.telemetry.last_decode_tok_s = last_decode_tok_s;
            }
            s.telemetry.usage.add(&turn_usage);
            s.telemetry.estimated_context_tokens = est_after;
            s.telemetry.context_window = effective_ctx_window;
            cleared
        };
        if clear_cancel {
            *self.cancel_tx.lock().await = None;
        }

        let total_ms = turn_started.elapsed().as_millis() as u64;
        // Only turns whose backend reported cached-token counts contribute to the KV hit rate.
        let measured_prompt_tokens = turn_usage.measured_prompt_tokens();
        let kv_hit_rate = if measured_prompt_tokens > 0 {
            Some(((turn_usage.cached_tokens as f64) / (measured_prompt_tokens as f64)).clamp(0.0, 1.0))
        } else {
            None
        };
        // Preserve the real observed HTTP status & retry count (never fabricate 200/502 when unmeasured).
        self.flight_recorder
            .record_llm_turn(LlmTurnRecord {
                seq: 0,
                ts_ms: 0,
                principal_id: scope.principal_id.clone(),
                session_id: scope.session_id.clone(),
                turn_id: turn_id.clone(),
                provenance: SpanProvenance::UserTurn,
                voice_turn: false,
                ttft_ms: last_ttft_ms,
                total_ms: Some(total_ms),
                decode_tok_s: if last_decode_tok_s > 0.0 {
                    Some(last_decode_tok_s)
                } else {
                    None
                },
                prompt_tokens: Some(turn_usage.prompt_tokens),
                cached_tokens: turn_usage.cached_tokens_reported.then_some(turn_usage.cached_tokens),
                kv_hit_rate,
                reasoning_tokens: Some(turn_usage.reasoning_tokens),
                model: Some(model.clone()),
                base_model: None,
                route_tier: Some("chat".to_string()),
                retries: Some(observed_retries),
                http_status: observed_http_status,
            })
            .await;
        if error_detail.is_some() {
            self.flight_recorder
                .record_error(
                    scope.principal_id.clone(),
                    scope.session_id.clone(),
                    Some(turn_id.clone()),
                    SpanProvenance::UserTurn,
                    "llm",
                    "turn_failed",
                    observed_http_status,
                    observed_retries,
                    "",
                )
                .await;
        }

        if *cancel_rx.borrow() {
            final_status = ResponseStatus::Cancelled;
            final_content.clear();
            final_reasoning.clear();
        }
        if persist_messages {
            if final_status == ResponseStatus::Cancelled {
                self.canonical_session.finish_turn_stopped(Some(&turn_id));
            } else {
                self.canonical_session.finish_turn_done(
                    &turn_id,
                    &response_id,
                    &final_content,
                    &final_reasoning,
                    &model,
                    error_detail.as_deref(),
                );
            }
        }
        if let Some(tx) = &live_tx {
            let _ = tx.send(LiveTurnEvent::Finished {
                status: final_status,
                content: final_content,
                reasoning: final_reasoning,
                usage: turn_usage,
                error: error_detail.clone(),
            });
        }

        let done_env = self.stamp_and_publish(
            Event::AgentDone {
                response_id: response_id.clone(),
                status: final_status,
            },
            Some(decision_env_id.clone()),
        );
        if let Some(detail) = error_detail {
            self.stamp_and_publish(
                Event::ResponseDiagnostic {
                    response_id,
                    session_generation: 1,
                    terminal_event_id: done_env.id,
                    provider_status: None,
                    provider_reason: Some(detail),
                    terminal_status_mapped: final_status,
                    outcome_source: "provider".into(),
                    local_reason: None,
                },
                Some(decision_env_id),
            );
        }
        let _ = turn_id;
    }

    async fn finish_turn_error(
        &self,
        turn_id: &str,
        response_id: &str,
        decision_env_id: &str,
        detail: String,
        messages: Vec<ChatMessage>,
        persist_messages: bool,
    ) {
        let clear_cancel = {
            let mut s = self.session.lock().await;
            commit_turn_session_state(&mut s, turn_id, messages, persist_messages)
        };
        if clear_cancel {
            *self.cancel_tx.lock().await = None;
        }
        let done_env = self.stamp_and_publish(
            Event::AgentDone {
                response_id: response_id.to_string(),
                status: ResponseStatus::Failed,
            },
            Some(decision_env_id.to_string()),
        );
        self.stamp_and_publish(
            Event::ResponseDiagnostic {
                response_id: response_id.to_string(),
                session_generation: 1,
                terminal_event_id: done_env.id,
                provider_status: None,
                provider_reason: Some(detail),
                terminal_status_mapped: ResponseStatus::Failed,
                outcome_source: "local".into(),
                local_reason: Some("client_init_failed".into()),
            },
            Some(decision_env_id.to_string()),
        );
    }
}

/// Start and serve `alex app-server` or `alex daemon` until SIGINT, SIGTERM, or `--lifeline-stdin` EOF.
pub async fn run_daemon(cfg: DaemonConfig) -> Result<()> {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let handle = start_daemon(cfg.clone(), shutdown_rx).await?;
    if let Some(listen) = handle.listen_addr {
        eprintln!(
            "alex {} ready · http=http://{listen} socket={} observer={} session={}",
            cfg.mode.as_str(),
            cfg.socket_path.display(),
            handle.observer_addr,
            handle.session_id
        );
    } else {
        eprintln!(
            "alex {} ready · socket={} observer={} session={}",
            cfg.mode.as_str(),
            cfg.socket_path.display(),
            handle.observer_addr,
            handle.session_id
        );
    }

    if cfg.lifeline_stdin {
        let tx = shutdown_tx.clone();
        tokio::spawn(async move {
            let mut stdin = tokio::io::stdin();
            let mut buf = [0u8; 256];
            loop {
                match stdin.read(&mut buf).await {
                    Ok(0) | Err(_) => {
                        let _ = tx.send(true);
                        break;
                    }
                    Ok(_) => {}
                }
            }
        });
    }

    let sig_tx = shutdown_tx.clone();
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = async {
                    if let Some(ref mut s) = term {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        let _ = sig_tx.send(true);
    });

    handle.wait().await;
    Ok(())
}

pub struct DaemonHandle {
    pub observer_addr: SocketAddr,
    pub listen_addr: Option<SocketAddr>,
    pub session_id: String,
    pub boot_id: String,
    pub token: String,
    pub identity_repo: Arc<IdentityRepo>,
    pub escape_velocity: Arc<EscapeVelocityRuntime>,
    #[cfg(test)]
    pub sessions: Arc<OwnerSessionStore>,
    #[cfg(test)]
    pub supervision: Arc<SupervisionStore>,
    #[cfg(test)]
    pub pre_nonstream_finish_barrier:
        Arc<Mutex<Option<(watch::Sender<bool>, watch::Receiver<bool>)>>>,
    #[cfg(test)]
    pub pre_stream_header_barrier:
        Arc<Mutex<Option<(watch::Sender<bool>, watch::Receiver<bool>)>>>,
    task: tokio::task::JoinHandle<()>,
}

impl DaemonHandle {
    pub async fn wait(self) {
        let _ = self.task.await;
    }
}

/// Start the daemon bound to its UDS + loopback TCP ports (testable with a `watch::Receiver<bool>` shutdown).
pub async fn start_daemon(mut cfg: DaemonConfig, mut shutdown_rx: watch::Receiver<bool>) -> Result<DaemonHandle> {
    let non_loopback_listen = cfg.listen_addr.is_some_and(|addr| !addr.ip().is_loopback());
    if non_loopback_listen {
        if !cfg.allow_non_loopback {
            bail!(
                "refusing non-loopback listen address {:?} without allow_non_loopback=true",
                cfg.listen_addr
            );
        }
        if cfg.allow_unauthenticated {
            bail!("allow_non_loopback cannot be combined with allow_unauthenticated");
        }
    }

    let oidc = match cfg.oidc.clone() {
        Some(oidc_cfg) => Some(Arc::new(
            OidcClient::new_with_alex_dir(oidc_cfg, Some(cfg.alex_dir.clone()))
                .context("initializing Automagik ID OIDC client")?,
        )),
        None => None,
    };
    if !cfg.owner_token_login_enabled && oidc.is_none() {
        bail!("owner token browser login cannot be disabled without enabling Automagik ID OIDC");
    }
    if non_loopback_listen && cfg.oidc.as_ref().is_some_and(|o| o.public_origin.is_none()) {
        bail!(
            "non-loopback listen address with OIDC enabled strictly requires --oidc-public-origin / ALEX_OIDC_PUBLIC_ORIGIN"
        );
    }

    // Acquire exclusive `/alex` volume lock BEFORE mutating any shared runtime sockets or observer files
    // so a rejected duplicate daemon can never disconnect an already-running daemon.
    let alex_layout = AlexVolumeLayout::new(cfg.alex_dir.clone());
    let volume_lock = VolumeLock::acquire(&alex_layout)
        .with_context(|| format!("acquiring exclusive /alex volume lock at {}", cfg.alex_dir.display()))?;

    std::fs::create_dir_all(&cfg.data_dir)
        .with_context(|| format!("creating daemon data dir {}", cfg.data_dir.display()))?;
    let _ = std::fs::set_permissions(&cfg.data_dir, std::fs::Permissions::from_mode(0o700));
    std::fs::create_dir_all(&cfg.cwd)
        .with_context(|| format!("creating daemon workspace dir {}", cfg.cwd.display()))?;
    if let Some(p) = cfg.socket_path.parent() {
        std::fs::create_dir_all(p)?;
        let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700));
    }
    if let Some(p) = cfg.observer_file.parent() {
        std::fs::create_dir_all(p)?;
    }

    let token = if non_loopback_listen {
        let raw = std::fs::read_to_string(&cfg.token_file).with_context(|| {
            format!(
                "allow_non_loopback strictly requires a pre-provisioned readable --token-file at {}",
                cfg.token_file.display()
            )
        })?;
        let trimmed = raw.trim().to_string();
        if trimmed.len() < 16 {
            bail!(
                "--token-file {} must contain at least 16 non-whitespace characters for non-loopback binding",
                cfg.token_file.display()
            );
        }
        trimmed
    } else {
        load_or_create_token(&cfg.token_file)?
    };
    // On non-loopback binds, never leave WebSocket upgrades unauthenticated.
    if non_loopback_listen && cfg.ws_auth_token.is_none() {
        cfg.ws_auth_token = Some(token.clone());
    }
    let _ = std::fs::remove_file(&cfg.socket_path);
    let uds = UnixListener::bind(&cfg.socket_path)
        .with_context(|| format!("binding UDS {}", cfg.socket_path.display()))?;
    let _ = std::fs::set_permissions(&cfg.socket_path, std::fs::Permissions::from_mode(0o600));

    let tcp = TcpListener::bind("127.0.0.1:0")
        .await
        .context("binding protocol v2 observer listener on 127.0.0.1:0")?;
    let observer_addr = tcp.local_addr()?;
    write_file_0600_atomic(&cfg.observer_file, format!("{observer_addr}\n").as_bytes())?;

    let http_tcp = match cfg.listen_addr {
        Some(addr) => Some(
            TcpListener::bind(addr)
                .await
                .with_context(|| format!("binding OpenAI HTTP listener on {addr}"))?,
        ),
        None => None,
    };
    let listen_addr = http_tcp.as_ref().and_then(|l| l.local_addr().ok());

    let boot_id = format!("alex-b-{}-{}", utc_ms(), std::process::id());
    let instance_id = load_or_create_id(&cfg.data_dir.join("instance.id"), "alex-i")?;
    let session_id = load_or_create_id(&cfg.data_dir.join("session.id"), "alex-s")?;
    let journal_path = cfg.data_dir.join("journal.jsonl");
    let journal_file = if cfg.enable_journal {
        OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&journal_path)
            .ok()
    } else {
        None
    };

    let spill_dir = cfg.data_dir.join("tool-outputs");
    let media_dir = cfg.data_dir.join("media");
    let media = MediaStore::open(&media_dir).ok().map(Arc::new);
    let tool_ctx = Arc::new(ToolContext::new(cfg.cwd.clone(), spill_dir, media)?);

    let catalog = alex_model_catalog(&cfg.model, cfg.thinking);
    let spec = catalog.iter().find(|m| m.id == cfg.model).unwrap_or(&catalog[0]);
    let start_model = spec.id.clone();
    let start_thinking = if spec.efforts.contains(&cfg.thinking) {
        cfg.thinking
    } else {
        spec.default_effort
    };
    let start_ctx_window = cfg
        .context_window
        .unwrap_or_else(|| default_context_window_for_model(&start_model));
    let system_prompt = resolve_system_prompt_with_alex_dir(
        &cfg.cwd,
        Some(&cfg.alex_dir),
        None,
        PromptProfile {
            enable_tools: cfg.enable_tools,
            enable_subagents: cfg.enable_tools,
            visual_qc: false,
            has_completion_gate: false,
        },
    );
    let mut initial_messages = Vec::new();
    if !system_prompt.trim().is_empty() {
        initial_messages.push(ChatMessage::System(system_prompt));
    }

    let (bus, _) = broadcast::channel::<Arc<Envelope>>(2048);
    #[cfg(feature = "mounts")]
    let mount_registry = match &cfg.mount_registry {
        Some(r) => Arc::clone(r),
        None => crate::mount::MountRegistry::new(crate::mount::MountHostConfig {
            data_dir: cfg.data_dir.join("mounts"),
            shadow_mode: std::env::var("ALEX_MOUNT_SHADOW_MODE")
                .ok()
                .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true")),
            ..Default::default()
        })?,
    };
    #[cfg(feature = "mounts")]
    if !mount_registry.has_js_executor() && cfg.cwd.join("tools").is_dir() {
        let locked_only = std::env::var("ALEX_TOOLS_JS_LOCKED")
            .ok()
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or_else(|| cfg.cwd.join(".alex").join("alex.lock").is_file());
        let js_exec = crate::mount::ToolsJsExecutor::load_for_registry(
            &cfg.cwd,
            locked_only,
            Arc::clone(&mount_registry),
        )?;
        mount_registry.set_js_executor(js_exec);
    }
    #[cfg(feature = "mounts")]
    let _mount_worker_supervisor =
        crate::mount::spawn_worker_supervisor(Arc::clone(&mount_registry), shutdown_rx.clone());
    #[cfg(feature = "mounts")]
    let _mount_stimulus_supervisor = match std::env::var("ALEX_NATS_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        Some(nats_url) => {
            let stream = std::env::var("ALEX_NATS_STREAM")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "STIMULUS".to_string());
            let src = Arc::new(crate::mount::NatsJetStreamSource::new(&nats_url, stream)?);
            Some(crate::mount::spawn_stimulus_supervisor(
                Arc::clone(&mount_registry),
                src,
                shutdown_rx.clone(),
            ))
        }
        None => None,
    };
    #[cfg(feature = "mounts")]
    let mount_dispatcher = crate::mount::DualToolDispatcher::new(Arc::clone(&mount_registry));

    #[cfg(feature = "mounts")]
    let codex_rpc = CodexRpcServer::new_with_mounts(
        CodexRpcConfig {
            cwd: cfg.cwd.clone(),
            data_dir: cfg.data_dir.clone(),
            base_url: cfg.base_url.clone(),
            model: start_model.clone(),
            thinking: start_thinking,
            api_key_env: cfg.api_key_env.clone(),
            max_tokens: cfg.max_tokens,
            context_window: Some(start_ctx_window),
            max_turns: cfg.max_turns,
            enable_tools: cfg.enable_tools,
            allow_unauthenticated: cfg.allow_unauthenticated,
        },
        Some(mount_dispatcher.clone()),
    );
    #[cfg(not(feature = "mounts"))]
    let codex_rpc = CodexRpcServer::new(CodexRpcConfig {
        cwd: cfg.cwd.clone(),
        data_dir: cfg.data_dir.clone(),
        base_url: cfg.base_url.clone(),
        model: start_model.clone(),
        thinking: start_thinking,
        api_key_env: cfg.api_key_env.clone(),
        max_tokens: cfg.max_tokens,
        context_window: Some(start_ctx_window),
        max_turns: cfg.max_turns,
        enable_tools: cfg.enable_tools,
        allow_unauthenticated: cfg.allow_unauthenticated,
    });
    let producer = producer_name("guest");
    let binary_sha256 = compute_self_binary_sha256();
    let evolution_dir = resolve_evolution_dir(&cfg);
    let identity_repo = Arc::new(
        IdentityRepo::open_or_init(alex_layout.clone())
            .with_context(|| format!("initializing /alex identity repo at {}", cfg.alex_dir.display()))?,
    );
    let cards_repo = Arc::new(CardsRepo::new(Arc::clone(&identity_repo)));
    let settings_repo = Arc::new(SettingsRepo::new(Arc::clone(&identity_repo)));
    let jobs = JobStore::open_and_reconcile_in_layout(identity_repo.layout())
        .context("opening /alex/runtime/jobs/jobs.jsonl")?;
    let hc_runtime = Arc::new(HcRuntime::new(identity_repo.layout().clone()));
    let coding_agents = Arc::new(CodingAgentManager::new(
        identity_repo.layout().clone(),
        hc_runtime,
        Arc::clone(&jobs),
    ));
    let _reconciled_orphans = coding_agents.reconcile_orphaned_terminals_on_boot().await;
    let fractal_cx = match &cfg.fractal_cx {
        Some(fcx_cfg) => {
            let mut resolved = fcx_cfg.clone();
            if resolved.evolution_dir.as_os_str().is_empty() {
                resolved.evolution_dir = evolution_dir.clone();
            }
            if resolved.fallback_gen_sha256.trim().is_empty() {
                resolved.fallback_gen_sha256 = binary_sha256.clone();
            }
            let disp = FractalCxDispatcher::new(resolved)?;
            let _sse_task = disp.spawn_sse_listener(shutdown_rx.clone());
            Some(disp)
        }
        None => None,
    };
    let flight_recorder = Arc::new(FlightRecorder::new(&binary_sha256));
    let diagnose_worker = Arc::new(HcDiagnoseWorkerRunner::new(
        identity_repo.layout().clone(),
        Arc::clone(&coding_agents),
        Arc::clone(&jobs),
        cfg.cwd.clone(),
    ));
    let diagnose_github = Arc::new(LiveGitHubIssueTransport::new());
    let diagnose = DiagnoseManager::open(
        identity_repo.layout().clone(),
        Arc::clone(&jobs),
        diagnose_worker,
        diagnose_github,
    )
    .context("initializing /alex/runtime/diagnose_policy.json & incidents ledger")?;
    let _diagnose_cleanup_task = diagnose.spawn_periodic_cleanup(shutdown_rx.clone());
    let sessions = Arc::new(
        OwnerSessionStore::open_in_alex_dir(&cfg.alex_dir)
            .with_context(|| format!("initializing web session store at {}", cfg.alex_dir.display()))?,
    );
    let supervision = Arc::new(
        SupervisionStore::open(
            alex_layout.runtime_dir.clone(),
            vec![cfg.cwd.join(".alex"), alex_layout.repo_dir.clone()],
        )
        .context("initializing RFC 0009 supervision store")?,
    );
    let ui_connect = Arc::new(
        UiConnectStore::open(alex_layout.runtime_dir.clone())
            .context("initializing single-origin UI connect store")?,
    );
    let canonical_session = Arc::new(
        CanonicalSessionStore::open(alex_layout.runtime_dir.clone())
            .context("initializing canonical permanent owner session store")?,
    );
    initial_messages.extend(canonical_session.replay_chat_messages());
    let escape_velocity = Arc::new(
        EscapeVelocityRuntime::open(Arc::clone(&identity_repo))
            .context("initializing Escape Velocity runtime")?,
    );
    if let Some(ref url) = cfg.supervision_delivery_url {
        let bridge = crate::supervision::HttpSupervisionDeliveryBridge::new(
            url.clone(),
            cfg.supervision_delivery_token.clone(),
        )
        .context("initializing RFC 0009 supervision HTTP delivery bridge")?;
        supervision.set_delivery_bridge(Some(Arc::new(bridge))).await;
    }
    let daemon = Arc::new(Daemon {
        cfg: cfg.clone(),
        token: token.clone(),
        boot_id: boot_id.clone(),
        binary_sha256,
        evolution_dir,
        instance_id,
        session_id: session_id.clone(),
        utc_ms_at_origin: utc_ms(),
        started: Instant::now(),
        observer_addr,
        listen_addr,
        journal_path,
        journal_last_seq: AtomicU64::new(0),
        journal_file: std::sync::Mutex::new(journal_file),
        stamper: std::sync::Mutex::new(Stamper::new(Source::Guest, producer, Box::new(MonotonicClock::start()))),
        bus,
        attachments: AtomicU64::new(0),
        command_gen: AtomicU64::new(0),
        turn_seq: AtomicU64::new(canonical_session.next_turn_seq_hint()),
        session: Mutex::new(SessionState {
            model: start_model.clone(),
            thinking: start_thinking,
            answer_rev: 1,
            catalog,
            messages: initial_messages,
            busy: false,
            active_turn_id: None,
            active_response_id: None,
            telemetry: TelemetryState {
                context_window: start_ctx_window,
                ..Default::default()
            },
        }),
        cancel_tx: Mutex::new(None),
        tool_ctx,
        codex_rpc,
        fractal_cx,
        #[cfg(feature = "mounts")]
        mount_registry,
        #[cfg(feature = "mounts")]
        mount_dispatcher,
        _volume_lock: volume_lock,
        identity_repo: Arc::clone(&identity_repo),
        cards_repo,
        settings_repo,
        jobs,
        coding_agents,
        sessions: Arc::clone(&sessions),
        oidc,
        flight_recorder,
        diagnose,
        supervision: Arc::clone(&supervision),
        ui_connect,
        canonical_session,
        shutdown_rx: shutdown_rx.clone(),
        escape_velocity: Arc::clone(&escape_velocity),
        #[cfg(test)]
        pre_nonstream_finish_barrier: Arc::new(Mutex::new(None)),
        #[cfg(test)]
        pre_stream_header_barrier: Arc::new(Mutex::new(None)),
    });

    daemon.stamp_and_publish(
        Event::Log {
            level: "info".into(),
            msg: format!(
                "alex-llm ready · base_url={} model={} thinking={} tools={} workspace={}",
                cfg.base_url,
                start_model,
                start_thinking.as_str(),
                cfg.enable_tools,
                cfg.cwd.display()
            ),
        },
        None,
    );

    let d_auto = Arc::clone(&daemon);
    let mut auto_shutdown = shutdown_rx.clone();
    tokio::spawn(async move {
        let mut fr_rx = d_auto.flight_recorder.subscribe();
        loop {
            tokio::select! {
                _ = wait_cancelled(&mut auto_shutdown) => break,
                ev_res = fr_rx.recv() => {
                    let Ok(ev) = ev_res else {
                        if matches!(ev_res, Err(broadcast::error::RecvError::Closed)) {
                            break;
                        }
                        continue;
                    };
                    if ev.event != "fault.detected" && ev.event != "fault.late" {
                        continue;
                    }
                    if !d_auto.diagnose.get_policy().await.auto_trigger_workflow {
                        continue;
                    }
                    if ev.principal_id.starts_with("end_user") {
                        continue;
                    }
                    let scope = SessionScope {
                        role: crate::flight_recorder::CallerRole::Owner,
                        principal_id: ev.principal_id.clone(),
                        session_id: ev.session_id.clone(),
                    };
                    let Some(inc_id) = ev
                        .payload
                        .get("incident")
                        .and_then(|v| v.get("incident_id"))
                        .or_else(|| ev.payload.get("incident_id"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    else {
                        continue;
                    };
                    if let Some(inc) = d_auto
                        .flight_recorder
                        .get_incident_for_scope(&scope, Some(inc_id))
                        .await
                    {
                        let _ = d_auto
                            .diagnose
                            .trigger_diagnose(DiagnoseTriggerRequest {
                                incident: inc,
                                provenance: SpanProvenance::UserTurn,
                                scope,
                            })
                            .await;
                    }
                }
            }
        }
    });

    let d_loop = Arc::clone(&daemon);
    let socket_cleanup = cfg.socket_path.clone();
    let observer_cleanup = cfg.observer_file.clone();
    let task = tokio::spawn(async move {
        let mut heartbeat = tokio::time::interval(HEARTBEAT_INTERVAL);
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = wait_cancelled(&mut shutdown_rx) => break,
                _ = heartbeat.tick() => {
                    let hb = d_loop.ephemeral_envelope(Event::Heartbeat {
                        uptime_ms: d_loop.started.elapsed().as_millis() as u64,
                        attachments: d_loop.attachments.load(Ordering::Relaxed),
                    });
                    let _ = d_loop.bus.send(Arc::new(hb));
                }
                accepted = tcp.accept() => {
                    if let Ok((stream, _)) = accepted {
                        let d = Arc::clone(&d_loop);
                        tokio::spawn(async move {
                            serve_observer(d, stream).await;
                        });
                    }
                }
                accepted = uds.accept() => {
                    if let Ok((stream, _)) = accepted {
                        let d = Arc::clone(&d_loop);
                        tokio::spawn(async move {
                            serve_http(d, stream).await;
                        });
                    }
                }
                accepted = async {
                    if let Some(ref listener) = http_tcp {
                        listener.accept().await.ok()
                    } else {
                        std::future::pending().await
                    }
                } => {
                    if let Some((stream, _)) = accepted {
                        let d = Arc::clone(&d_loop);
                        tokio::spawn(async move {
                            serve_http(d, stream).await;
                        });
                    }
                }
            }
        }
        // Cancel any active turn and clean up ephemeral runtime files.
        let _ = d_loop.cancel_active().await;
        let _ = std::fs::remove_file(&socket_cleanup);
        let _ = std::fs::remove_file(&observer_cleanup);
    });

    Ok(DaemonHandle {
        observer_addr,
        listen_addr,
        session_id,
        boot_id,
        token,
        identity_repo,
        escape_velocity,
        #[cfg(test)]
        sessions,
        #[cfg(test)]
        supervision,
        #[cfg(test)]
        pre_nonstream_finish_barrier: Arc::clone(&daemon.pre_nonstream_finish_barrier),
        #[cfg(test)]
        pre_stream_header_barrier: Arc::clone(&daemon.pre_stream_header_barrier),
        task,
    })
}

async fn serve_observer(daemon: Arc<Daemon>, stream: TcpStream) {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    // Send Hello first (exact alex-protocol v2 handshake).
    let hello = daemon.ephemeral_envelope(daemon.hello_event());
    if write_half.write_all(hello.to_line().as_bytes()).await.is_err() {
        return;
    }

    // Expect Attach(role = Observer).
    let mut buf = Vec::new();
    let line = match tokio::time::timeout(Duration::from_secs(10), read_frame(&mut reader, &mut buf)).await {
        Ok(Ok(l)) => l,
        _ => return,
    };
    let Ok(Some(env)) = Envelope::parse_known(&line, Source::Host) else {
        return;
    };
    let Event::Attach { protocol, attachment_id, role } = env.event else {
        return;
    };
    if protocol != PROTOCOL_VERSION || role != Role::Observer {
        let rej = daemon.ephemeral_envelope(Event::Rejected {
            reason: format!("observer socket accepts only protocol v{PROTOCOL_VERSION} role=observer"),
        });
        let _ = write_half.write_all(rej.to_line().as_bytes()).await;
        return;
    }

    let mut rx = daemon.bus.subscribe();
    let ready = daemon.ephemeral_envelope(Event::Ready {
        attachment_id,
        role: Role::Observer,
    });
    if write_half.write_all(ready.to_line().as_bytes()).await.is_err() {
        return;
    }
    daemon.attachments.fetch_add(1, Ordering::Relaxed);

    loop {
        tokio::select! {
            msg = rx.recv() => match msg {
                Ok(env) => {
                    if write_half.write_all(env.to_line().as_bytes()).await.is_err() {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    let warn = daemon.ephemeral_envelope(Event::Log {
                        level: "warn".into(),
                        msg: format!("observer lagged and skipped {skipped} event(s)"),
                    });
                    if write_half.write_all(warn.to_line().as_bytes()).await.is_err() {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Closed) => break,
            },
            incoming = read_frame(&mut reader, &mut buf) => {
                if incoming.is_err() {
                    break;
                }
                let rej = daemon.ephemeral_envelope(Event::Rejected {
                    reason: "observer attachment is read-only".into(),
                });
                if write_half.write_all(rej.to_line().as_bytes()).await.is_err() {
                    break;
                }
            }
        }
    }
    daemon.attachments.fetch_sub(1, Ordering::Relaxed);
}

fn decode_query_component(raw: &str) -> Result<String, ()> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(());
                }
                let hi = (bytes[i + 1] as char).to_digit(16).ok_or(())?;
                let lo = (bytes[i + 2] as char).to_digit(16).ok_or(())?;
                out.push(((hi << 4) | lo) as u8);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

async fn serve_http<S>(daemon: Arc<Daemon>, mut stream: S)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let req = match read_http_request(&mut stream).await {
        Ok(r) => r,
        Err((code, refused)) => {
            let _ = write_http_json(&mut stream, code, &json!({ "refused": refused })).await;
            return;
        }
    };

    let path = req.path.split('?').next().unwrap_or(req.path.as_str());
    let is_ws_upgrade = req
        .upgrade
        .as_deref()
        .is_some_and(|u| u.eq_ignore_ascii_case("websocket"))
        && req.sec_websocket_key.is_some();
    let is_secure = is_secure_request(req.host.as_deref(), req.x_forwarded_proto.as_deref());
    let oidc_public_https = daemon.oidc.as_ref().is_some_and(|o| {
        o.config()
            .public_origin
            .as_deref()
            .is_some_and(|u| u.starts_with("https://"))
    });
    let cookie_secure = is_secure || oidc_public_https;
    let cookie_token = req
        .cookie
        .as_deref()
        .and_then(|c| extract_cookie(c, SESSION_COOKIE_NAME));

    // Centrally reject URL query-parameter credentials across all WebSocket upgrades and API/auth paths
    // (RFC 0007 §3.1: zero tokens in URL query strings).
    if (is_ws_upgrade || is_api_path(path)) && has_query_token_param(&req.path) {
        let _ = write_http_json_for_method(
            &mut stream,
            400,
            &[],
            &json!({ "refused": "query_token", "error": { "message": "Tokens in URL query parameters are forbidden" } }),
            req.method == "HEAD",
        )
        .await;
        return;
    }

    // WebSocket upgrades:
    // - `/v1/live` -> Native FramelessBidi realtime voice engine (`live_voice.rs`)
    // - everything else -> Codex `app-server` JSON-RPC 2.0 (`codex --remote ws://...`)
    if is_ws_upgrade
        && let Some(ws_key) = req.sec_websocket_key.as_deref()
    {
        let has_browser_ws_headers = req.origin.is_some() || req.cookie.is_some() || req.sec_fetch_site.is_some();
        let is_job_terminal_ws = path.starts_with("/_alex/jobs/terminal/");
        let required_ws_token: Option<&str> = if is_job_terminal_ws {
            // Terminal inspection/takeover strictly requires owner authentication in every mode.
            Some(daemon.token.as_str())
        } else {
            daemon.cfg.ws_auth_token.as_deref().or_else(|| {
                // In single-origin SPA mode (`--web-dir`), browser WebSockets on loopback MUST also
                // authenticate with a valid owner session cookie (or Bearer token), never anonymously.
                if daemon.cfg.web_dir.is_some() && has_browser_ws_headers {
                    Some(daemon.token.as_str())
                } else {
                    None
                }
            })
        };
        if let Some(ws_tok) = required_ws_token {
            let expected = format!("Bearer {ws_tok}");
            let bearer_ok = req
                .authorization
                .as_deref()
                .is_some_and(|a| constant_time_eq(a.as_bytes(), expected.as_bytes()));
            if !bearer_ok {
                let session = match cookie_token {
                    Some(raw) => daemon.sessions.verify(raw).await,
                    None => None,
                };
                let Some(info) = session else {
                    let _ = write_http_json(
                        &mut stream,
                        401,
                        &json!({ "refused": "token", "error": { "message": "Invalid WebSocket authentication" } }),
                    )
                    .await;
                    return;
                };
                if !check_same_origin(
                    req.host.as_deref(),
                    req.origin.as_deref(),
                    req.sec_fetch_site.as_deref(),
                    req.x_alex_csrf.as_deref(),
                    Some(&info.csrf_token),
                    true,
                    is_secure,
                ) {
                    let _ = write_http_json(
                        &mut stream,
                        403,
                        &json!({ "refused": "origin", "error": { "message": "Cross-origin WebSocket upgrade refused" } }),
                    )
                    .await;
                    return;
                }
            }
        } else if has_browser_ws_headers
            && !check_safe_read_same_site(
                req.host.as_deref(),
                req.origin.as_deref(),
                req.sec_fetch_site.as_deref(),
                is_secure,
            )
        {
            let _ = write_http_json(
                &mut stream,
                403,
                &json!({ "refused": "origin", "error": { "message": "Cross-origin WebSocket upgrade refused" } }),
            )
            .await;
            return;
        }
        // RFC 0007 §3.5 + RFC 0009 §4.1: Route `WSS /_alex/jobs/terminal/:id` BEFORE generic Codex
        // WebSocket handler, and enforce privileged scope (Curator & EndUser refused fail-closed).
        if let Some(target_id) = path.strip_prefix("/_alex/jobs/terminal/") {
            let ws_cookie = match cookie_token {
                Some(raw) => daemon.sessions.verify(raw).await,
                None => None,
            };
            let ws_scope = daemon.resolve_caller_scope(ws_cookie.as_ref(), &req);
            if !ws_scope.is_privileged() {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: raw sandbox terminal requires Trainer, Operator, or Owner scope" }),
                )
                .await;
                return;
            }
            if target_id.is_empty() || target_id.contains('/') {
                let _ = write_http_json(&mut stream, 400, &json!({ "error": "invalid terminal id" })).await;
                return;
            }
            let Some(meta) = daemon.coding_agents.resolve_owned_terminal(target_id).await else {
                let _ = write_http_json(
                    &mut stream,
                    404,
                    &json!({ "error": format!("terminal `{target_id}` not found") }),
                )
                .await;
                return;
            };
            let ws_cookie = match cookie_token {
                Some(raw) => daemon.sessions.verify(raw).await,
                None => None,
            };
            let ws_scope = daemon.resolve_caller_scope(ws_cookie.as_ref(), &req);
            if meta.observe_only && !ws_scope.is_privileged() {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: diagnostic terminal requires Owner or Operator scope" }),
                )
                .await;
                return;
            }
            serve_job_terminal_websocket(
                Arc::clone(daemon.coding_agents.hc()),
                stream,
                ws_key,
                meta.terminal_id,
                meta.auth_mode,
                meta.observe_only,
            )
            .await;
            return;
        }
        if path == "/v1/live" {
            let mut live_cfg = LiveVoiceConfig::from_env_with_base(
                &daemon.cfg.base_url,
                daemon.cfg.api_key_env.clone(),
                daemon.cfg.allow_unauthenticated,
            );
            if let Some(vp) = crate::live_voice::load_confined_voice_profile(
                &daemon.cfg.cwd,
                Some(&daemon.cfg.alex_dir),
            ) {
                live_cfg.apply_confined_voice_profile(vp);
            }
            live_cfg.voice_persona_prompt = crate::live_voice::load_confined_voice_persona_prompt(
                &daemon.cfg.cwd,
                Some(&daemon.cfg.alex_dir),
            );
            if std::env::var("ALEX_LIVE_LLM_MODEL")
                .ok()
                .map(|s| s.trim().is_empty())
                .unwrap_or(true)
                && !daemon.cfg.model.trim().is_empty()
            {
                live_cfg.llm_model = daemon.cfg.model.clone();
            }
            let ws_cookie = match cookie_token {
                Some(raw) => daemon.sessions.verify(raw).await,
                None => None,
            };
            let ws_scope = daemon.resolve_caller_scope(ws_cookie.as_ref(), &req);
            let env_opt_in = std::env::var("ALEX_BROWSER_AUDIO_TELEMETRY_OPT_IN")
                .ok()
                .map(|v| {
                    let t = v.trim();
                    t == "1" || t.eq_ignore_ascii_case("true")
                })
                .unwrap_or(false);
            let policy_opt_in = daemon.diagnose.get_policy().await.browser_audio_telemetry_opt_in;
            let browser_opt_in = env_opt_in || policy_opt_in;
            let sink = VoiceTelemetrySink {
                recorder: Arc::clone(&daemon.flight_recorder),
                scope: ws_scope.clone(),
                browser_audio_telemetry_opt_in: browser_opt_in,
            };
            let daemon_for_brain = Arc::clone(&daemon);
            let brain_scope = ws_scope;
            let brain_starter: VoiceBrainStarter = Arc::new(move |prompt, history, system| {
                let daemon_c = Arc::clone(&daemon_for_brain);
                let scope_c = brain_scope.clone();
                Box::pin(async move {
                    let mut msgs = Vec::with_capacity(history.len() + 3);
                    msgs.push(ChatMessage::System(
                        crate::live_voice::VOICE_CALL_BRAIN_REGISTER.to_string(),
                    ));
                    if let Some(sys) = system.filter(|s| !s.trim().is_empty()) {
                        msgs.push(ChatMessage::System(sys));
                    }
                    for (role, text) in history {
                        if text.trim().is_empty() {
                            continue;
                        }
                        match role.as_str() {
                            "assistant" => msgs.push(ChatMessage::Assistant {
                                content: Some(text),
                                reasoning_content: None,
                                tool_calls: Vec::new(),
                            }),
                            "system" => msgs.push(ChatMessage::System(text)),
                            _ => msgs.push(ChatMessage::user_text(text)),
                        }
                    }
                    msgs.push(ChatMessage::user_text(prompt));
                    let (turn_id, _resp_id, mut live_rx, cancel_tx) = daemon_c
                        .start_openai_turn(None, Some("high"), None, msgs, false, scope_c, None)
                        .await
                        .map_err(|(_, msg)| msg.to_string())?;
                    let (ev_tx, ev_rx) = mpsc::unbounded_channel();
                    // Separate explicit stop-work channel from the daemon's `cancel_tx`:
                    // dropping `stop_tx` on WS disconnect / `session.close` detaches cleanly
                    // WITHOUT dropping `cancel_tx` (so `wait_cancelled` does NOT kill Brain!).
                    let (stop_tx, mut stop_rx) = watch::channel(false);
                    tokio::spawn(async move {
                        let _keep_cancel_alive = cancel_tx;
                        let mut stop_open = true;
                        loop {
                            tokio::select! {
                                res = stop_rx.changed(), if stop_open => {
                                    match res {
                                        Ok(()) => {
                                            if *stop_rx.borrow() {
                                                let _ = _keep_cancel_alive.send(true);
                                                stop_open = false;
                                            }
                                        }
                                        Err(_) => {
                                            // Socket closed without explicit stop-work: keep
                                            // `_keep_cancel_alive` alive until Brain finishes!
                                            stop_open = false;
                                        }
                                    }
                                }
                                maybe_ev = live_rx.recv() => {
                                    let Some(ev) = maybe_ev else { break };
                                    let mapped = match ev {
                                        LiveTurnEvent::ReasoningDelta(_)
                                        | LiveTurnEvent::ChildStarted { .. }
                                        | LiveTurnEvent::ChildDelta { .. }
                                        | LiveTurnEvent::ChildToolStarted { .. }
                                        | LiveTurnEvent::ChildToolFinished { .. }
                                        | LiveTurnEvent::ChildFinished { .. } => continue,
                                        LiveTurnEvent::ContentDelta(delta) => {
                                            VoiceBrainEvent::ContentDelta(delta)
                                        }
                                        LiveTurnEvent::ToolStarted { name, .. } => {
                                            VoiceBrainEvent::ToolStarted { name }
                                        }
                                        LiveTurnEvent::ToolFinished { name, ok, .. } => {
                                            VoiceBrainEvent::ToolFinished { name, ok }
                                        }
                                        LiveTurnEvent::Finished {
                                            status,
                                            content,
                                            error,
                                            ..
                                        } => VoiceBrainEvent::Finished {
                                            ok: status == ResponseStatus::Completed,
                                            cancelled: status == ResponseStatus::Cancelled,
                                            content,
                                            error,
                                        },
                                    };
                                    let is_done = matches!(mapped, VoiceBrainEvent::Finished { .. });
                                    let _ = ev_tx.send(mapped);
                                    if is_done {
                                        break;
                                    }
                                }
                            }
                        }
                    });
                    Ok((turn_id, ev_rx, stop_tx))
                })
            });
            serve_live_voice_websocket_with_brain_and_recorder(
                live_cfg,
                Some(brain_starter),
                Some(sink),
                stream,
                ws_key,
            )
            .await;
            return;
        }
        serve_upgraded_websocket(Arc::clone(&daemon.codex_rpc), stream, ws_key).await;
        return;
    }

    // Frozen Arca v1 liveness probe (`GET /_alex/healthz`, `alex.healthz.v1`):
    // MUST remain unauthenticated with zero secrets/PII, returning 200 OK or 503 Degraded (no redirects).
    if req.method == "GET" && path == "/_alex/healthz" {
        let (code, report) = daemon.build_healthz_v1().await;
        let payload = serde_json::to_value(&report).unwrap_or_else(|_| json!({"schema": HEALTHZ_SCHEMA_V1, "status": "degraded"}));
        let _ = write_http_json(&mut stream, code, &payload).await;
        return;
    }

    // Host-owned public mounted webhook ingress (ONLY for routes under `/webhooks/` or
    // `/v1/webhooks/` explicitly declaring `require_auth: false`). Authorization, size limit,
    // and dispatch resolve atomically against ONE snapshot!
    #[cfg(feature = "mounts")]
    {
        let query = req.path.split_once('?').map(|(_, q)| q.to_string());
        match daemon
            .mount_registry
            .dispatch_webhook_checked(&req.method, path, query, req.headers.clone(), &req.body, false)
            .await
        {
            Ok(Some(resp)) => {
                let _ = write_http_json(&mut stream, resp.status, &resp.body).await;
                return;
            }
            Ok(None) => {}
            Err(e) => {
                let _ = write_http_json(&mut stream, 502, &json!({ "error": format!("{e:#}") })).await;
                return;
            }
        }
    }

    let expected = format!("Bearer {}", daemon.token);
    let bearer_ok = req
        .authorization
        .as_deref()
        .is_some_and(|auth| constant_time_eq(auth.as_bytes(), expected.as_bytes()));
    let api_key_ok = req
        .x_api_key
        .as_deref()
        .is_some_and(|k| constant_time_eq(k.as_bytes(), daemon.token.as_bytes()));

    // Owner-bound secure HttpOnly session endpoints (RFC 0007 §3.1).
    if path == "/_alex/auth/login" && req.method == "POST" {
        if !daemon.cfg.owner_token_login_enabled {
            let _ = write_http_json(
                &mut stream,
                403,
                &json!({ "authenticated": false, "error": "owner token browser login is disabled" }),
            )
            .await;
            return;
        }
        if has_query_token_param(&req.path) {
            let _ = write_http_json(
                &mut stream,
                400,
                &json!({ "error": "tokens in URL query parameters are forbidden" }),
            )
            .await;
            return;
        }
        if (req.origin.is_some() || req.sec_fetch_site.is_some())
            && !check_safe_read_same_site(
                req.host.as_deref(),
                req.origin.as_deref(),
                req.sec_fetch_site.as_deref(),
                is_secure,
            )
        {
            let _ = write_http_json(&mut stream, 403, &json!({ "error": "cross-origin login refused" })).await;
            return;
        }
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct LoginPayload {
            token: String,
        }
        let body_token_ok = if !req.body.is_empty() {
            match serde_json::from_slice::<LoginPayload>(&req.body) {
                Ok(p) => constant_time_eq(p.token.trim().as_bytes(), daemon.token.as_bytes()),
                Err(_) => {
                    let _ = write_http_json(&mut stream, 400, &json!({ "error": "invalid login payload" })).await;
                    return;
                }
            }
        } else {
            false
        };
        if !bearer_ok && !api_key_ok && !body_token_ok {
            let _ = write_http_json(
                &mut stream,
                401,
                &json!({ "authenticated": false, "error": "invalid owner token" }),
            )
            .await;
            return;
        }
        // Rotate any existing session cookie to prevent session fixation.
        if let Some(old_tok) = cookie_token {
            let _ = daemon.sessions.revoke(old_tok).await;
        }
        let (raw_cookie, info) = daemon.sessions.create().await;
        let set_cookie = build_set_cookie_header(&raw_cookie, cookie_secure);
        let _ = write_http_json_with_headers(
            &mut stream,
            200,
            &[("Set-Cookie", set_cookie.as_str())],
            &json!({
                "authenticated": true,
                "csrf_token": info.csrf_token,
                "expires_at_ms": info.expires_at_ms,
            }),
        )
        .await;
        return;
    }

    if path == "/_alex/auth/logout" && req.method == "POST" {
        if (req.origin.is_some() || req.sec_fetch_site.is_some())
            && !check_safe_read_same_site(
                req.host.as_deref(),
                req.origin.as_deref(),
                req.sec_fetch_site.as_deref(),
                is_secure,
            )
        {
            let _ = write_http_json(&mut stream, 403, &json!({ "error": "cross-origin logout refused" })).await;
            return;
        }
        if !bearer_ok && !api_key_ok {
            let verified_session = match cookie_token {
                Some(raw_tok) => daemon.sessions.verify(raw_tok).await,
                None => None,
            };
            // Always require same-origin (or matching CSRF token for active session) BEFORE revoking
            // or emitting Set-Cookie: Max-Age=0 so cross-site top-level POSTs cannot clear the cookie.
            if !check_same_origin(
                req.host.as_deref(),
                req.origin.as_deref(),
                req.sec_fetch_site.as_deref(),
                req.x_alex_csrf.as_deref(),
                verified_session.as_ref().map(|s| s.csrf_token.as_str()),
                false,
                is_secure,
            ) {
                let _ = write_http_json(&mut stream, 403, &json!({ "error": "cross-origin logout refused" })).await;
                return;
            }
            if let Some(raw_tok) = cookie_token {
                let _ = daemon.sessions.revoke(raw_tok).await;
            }
        } else if let Some(raw_tok) = cookie_token {
            let _ = daemon.sessions.revoke(raw_tok).await;
        }
        let clear_cookie = build_clear_cookie_header(cookie_secure);
        let _ = write_http_json_with_headers(
            &mut stream,
            200,
            &[("Set-Cookie", clear_cookie.as_str())],
            &json!({ "authenticated": false }),
        )
        .await;
        return;
    }

    if path == "/_alex/auth/session" && req.method == "GET" {
        if !check_safe_read_same_site(
            req.host.as_deref(),
            req.origin.as_deref(),
            req.sec_fetch_site.as_deref(),
            is_secure,
        ) {
            let _ = write_http_json(&mut stream, 403, &json!({ "error": "cross-origin session check refused" })).await;
            return;
        }
        if bearer_ok {
            let _ = write_http_json(
                &mut stream,
                200,
                &json!({ "authenticated": true, "auth_method": "bearer" }),
            )
            .await;
            return;
        }
        if api_key_ok {
            let _ = write_http_json(
                &mut stream,
                200,
                &json!({ "authenticated": true, "auth_method": "api_key" }),
            )
            .await;
            return;
        }
        if let Some(raw_tok) = cookie_token
            && let Some(info) = daemon.sessions.verify(raw_tok).await
        {
            let _ = write_http_json(
                &mut stream,
                200,
                &json!({
                    "authenticated": true,
                    "auth_method": "cookie",
                    "csrf_token": info.csrf_token,
                    "expires_at_ms": info.expires_at_ms,
                }),
            )
            .await;
            return;
        }
        let _ = write_http_json(
            &mut stream,
            200,
            &json!({ "authenticated": false, "auth_method": "none" }),
        )
        .await;
        return;
    }

    if path == "/_alex/auth/methods" && req.method == "GET" {
        if !check_safe_read_same_site(
            req.host.as_deref(),
            req.origin.as_deref(),
            req.sec_fetch_site.as_deref(),
            is_secure,
        ) {
            let _ = write_http_json(
                &mut stream,
                403,
                &json!({ "error": "cross-origin auth methods check refused" }),
            )
            .await;
            return;
        }
        let automagik_id = match daemon.oidc.as_ref() {
            Some(oidc) => json!({
                "enabled": true,
                "issuer": oidc.config().issuer,
                "client_id": oidc.config().client_id,
                "start_path": OIDC_START_PATH,
                "claim_pending": oidc.is_claim_pending().await,
            }),
            None => json!({
                "enabled": false,
                "issuer": DEFAULT_OIDC_ISSUER,
                "client_id": DEFAULT_OIDC_CLIENT_ID,
                "claim_pending": false,
            }),
        };
        let _ = write_http_json(
            &mut stream,
            200,
            &json!({
                "automagik_id": automagik_id,
                "owner_token": {
                    "enabled": daemon.cfg.owner_token_login_enabled,
                },
            }),
        )
        .await;
        return;
    }

    if path == OIDC_START_PATH && req.method == "GET" {
        if !check_safe_read_same_site(
            req.host.as_deref(),
            req.origin.as_deref(),
            req.sec_fetch_site.as_deref(),
            is_secure,
        ) {
            let _ = write_http_json(
                &mut stream,
                403,
                &json!({ "error": "cross-origin OIDC start refused" }),
            )
            .await;
            return;
        }
        let wants_json = accept_prefers_json(req.accept.as_deref());
        let Some(oidc) = daemon.oidc.as_ref() else {
            let err = OidcError::Disabled;
            let _ = write_http_json_with_headers(
                &mut stream,
                err.status(),
                &[("Referrer-Policy", "no-referrer")],
                &json!({ "error": err.message(), "code": err.code() }),
            )
            .await;
            return;
        };
        let bound_tcp_port = daemon.listen_addr.map(|a| a.port());
        let (_origin, redirect_uri) = match compute_redirect_uri(
            oidc.config().public_origin.as_deref(),
            req.host.as_deref(),
            is_secure,
            bound_tcp_port,
        ) {
            Ok(pair) => pair,
            Err(err) => {
                let _ = write_http_json_with_headers(
                    &mut stream,
                    err.status(),
                    &[("Referrer-Policy", "no-referrer")],
                    &json!({ "error": err.message(), "code": err.code() }),
                )
                .await;
                return;
            }
        };
        let started = match oidc.begin_login(redirect_uri).await {
            Ok(s) => s,
            Err(err) => {
                let _ = write_http_json_with_headers(
                    &mut stream,
                    err.status(),
                    &[("Referrer-Policy", "no-referrer")],
                    &json!({ "error": err.message(), "code": err.code() }),
                )
                .await;
                return;
            }
        };
        let flow_cookie = build_flow_set_cookie_header(&started.flow_binding, cookie_secure);
        if wants_json {
            let _ = write_http_json_with_headers(
                &mut stream,
                200,
                &[
                    ("Referrer-Policy", "no-referrer"),
                    ("Set-Cookie", flow_cookie.as_str()),
                ],
                &json!({ "authorize_url": started.authorize_url }),
            )
            .await;
        } else {
            let _ = write_http_redirect(
                &mut stream,
                &started.authorize_url,
                &[("Set-Cookie", flow_cookie.as_str())],
            )
            .await;
        }
        return;
    }

    if path == OIDC_CALLBACK_PATH && req.method == "GET" {
        let raw_query = req.path.split_once('?').map(|(_, q)| q).unwrap_or("");
        let wants_json = accept_prefers_json(req.accept.as_deref());
        let flow_cookie = req
            .cookie
            .as_deref()
            .and_then(|c| extract_cookie(c, OIDC_FLOW_COOKIE_NAME));
        let bound_tcp_port = daemon.listen_addr.map(|a| a.port());
        let outcome: std::result::Result<_, OidcError> = match daemon.oidc.as_ref() {
            None => Err(OidcError::Disabled),
            Some(oidc) => match compute_redirect_uri(
                oidc.config().public_origin.as_deref(),
                req.host.as_deref(),
                is_secure,
                bound_tcp_port,
            ) {
                Ok((expected_origin, _)) => {
                    oidc.complete_callback(raw_query, flow_cookie, Some(&expected_origin))
                        .await
                }
                Err(err) => Err(err),
            },
        };
        let clear_flow = build_flow_clear_cookie_header(cookie_secure);
        match outcome {
            Ok(owner) => {
                if let Some(old_tok) = cookie_token {
                    let _ = daemon.sessions.revoke(old_tok).await;
                }
                let (raw_cookie, _info) = daemon
                    .sessions
                    .create_with_role(crate::flight_recorder::CallerRole::Owner, owner.display_name)
                    .await;
                let set_cookie = build_set_cookie_header(&raw_cookie, cookie_secure);
                let _ = write_http_redirect(
                    &mut stream,
                    "/",
                    &[
                        ("Set-Cookie", set_cookie.as_str()),
                        ("Set-Cookie", clear_flow.as_str()),
                    ],
                )
                .await;
            }
            Err(err) => {
                if wants_json {
                    let _ = write_http_json_with_headers(
                        &mut stream,
                        err.status(),
                        &[
                            ("Referrer-Policy", "no-referrer"),
                            ("Set-Cookie", clear_flow.as_str()),
                        ],
                        &json!({ "error": err.message(), "code": err.code() }),
                    )
                    .await;
                } else {
                    let loc = format!("/?auth_error={}", err.code());
                    let _ = write_http_redirect(
                        &mut stream,
                        &loc,
                        &[("Set-Cookie", clear_flow.as_str())],
                    )
                    .await;
                }
            }
        }
        return;
    }

    // Escape Velocity static ESM vendor assets (`GET /_alex/vendor/*`) served from `web_dir/vendor/`
    // with `Access-Control-Allow-Origin: *`, immutable caching, and strict FD-anchored O_NOFOLLOW confinement.
    if let Some(vendor_subpath) = path.strip_prefix("/_alex/vendor/") {
        if req.method == "OPTIONS" {
            let resp = "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, HEAD, OPTIONS\r\nCache-Control: public, max-age=86400\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
            return;
        }
        if req.method != "GET" && req.method != "HEAD" {
            let _ = write_http_json(
                &mut stream,
                405,
                &json!({ "error": "method not allowed on /_alex/vendor/" }),
            )
            .await;
            return;
        }
        let head_only = req.method == "HEAD";
        let Some(ref web_dir) = daemon.cfg.web_dir else {
            let _ = write_http_json_for_method(
                &mut stream,
                404,
                &[("Access-Control-Allow-Origin", "*")],
                &json!({ "error": "vendor assets not configured" }),
                head_only,
            )
            .await;
            return;
        };
        match open_vendor_asset(web_dir, vendor_subpath) {
            SpaAssetOutcome::Serve(asset) => {
                let _ = write_http_vendor_static(
                    &mut stream,
                    &asset.bytes,
                    asset.content_type,
                    asset.cache_control,
                    head_only,
                )
                .await;
            }
            SpaAssetOutcome::NotFound => {
                let _ = write_http_json_for_method(
                    &mut stream,
                    404,
                    &[("Access-Control-Allow-Origin", "*")],
                    &json!({ "error": "vendor asset not found" }),
                    head_only,
                )
                .await;
            }
            SpaAssetOutcome::Forbidden => {
                let _ = write_http_json_for_method(
                    &mut stream,
                    403,
                    &[("Access-Control-Allow-Origin", "*")],
                    &json!({ "error": "forbidden vendor asset path" }),
                    head_only,
                )
                .await;
            }
        }
        return;
    }

    // Escape Velocity live-tsx module & sandbox iframe endpoints (`/_alex/mod/*`, `/_alex/sandbox/*`):
    // credential-free so `<iframe sandbox="allow-scripts">` (opaque origin) can load compiled ESM & CSS.
    #[cfg(feature = "live-tsx")]
    if path.starts_with("/_alex/mod/") || path.starts_with("/_alex/sandbox/") {
        if let Some(resp) = daemon
            .escape_velocity
            .tsx_host()
            .handle_request(&req.method, &req.path)
        {
            let wire = resp.to_http1_bytes();
            let _ = stream.write_all(&wire).await;
            let _ = stream.shutdown().await;
            return;
        }
    }

    // Escape Velocity plugin HTTP ingress (`ALL /_alex/p/<plugin>/*`):
    // enforces manifest route matching and visibility (`owner` | `link` | `public`) before QuickJS.
    if path.starts_with("/_alex/p/") {
        let caller = if bearer_ok || api_key_ok {
            IngressCaller::Owner {
                principal: "owner".to_string(),
                session_id: Some(daemon.session_id.clone()),
            }
        } else if let Some(raw_tok) = cookie_token {
            match daemon.sessions.verify(raw_tok).await {
                Some(info) => {
                    let is_safe_method = matches!(req.method.as_str(), "GET" | "HEAD" | "OPTIONS");
                    let csrf_ok = if is_safe_method {
                        check_safe_read_same_site(
                            req.host.as_deref(),
                            req.origin.as_deref(),
                            req.sec_fetch_site.as_deref(),
                            is_secure,
                        )
                    } else {
                        check_same_origin(
                            req.host.as_deref(),
                            req.origin.as_deref(),
                            req.sec_fetch_site.as_deref(),
                            req.x_alex_csrf.as_deref(),
                            Some(&info.csrf_token),
                            false,
                            is_secure,
                        )
                    };
                    if !csrf_ok {
                        let _ = write_http_json(
                            &mut stream,
                            403,
                            &json!({ "refused": "csrf", "error": { "message": "Cross-origin or missing CSRF proof refused" } }),
                        )
                        .await;
                        return;
                    }
                    if matches!(info.role, CallerRole::Owner) {
                        let principal = if info.display_name.trim().is_empty() {
                            "owner".to_string()
                        } else {
                            info.display_name
                        };
                        IngressCaller::Owner {
                            principal,
                            session_id: Some(info.session_digest),
                        }
                    } else {
                        IngressCaller::Anonymous
                    }
                }
                None => IngressCaller::Anonymous,
            }
        } else {
            IngressCaller::Anonymous
        };

        let resp = daemon
            .escape_velocity
            .plugin_ingress()
            .handle(PluginHttpRequest {
                method: req.method.clone(),
                raw_path: req.path.clone(),
                headers: req.headers.clone(),
                body: req.body.clone(),
                caller,
            })
            .await;
        let _ = write_plugin_http_response(&mut stream, &resp, req.method == "HEAD").await;
        return;
    }

    // Escape Velocity scoped read-only inspection API (`GET /_alex/inspect/*`, except Owner-only
    // `POST /_alex/inspect/tokens` which falls through to the Owner + CSRF gate below).
    if path.starts_with("/_alex/inspect/") && path != "/_alex/inspect/tokens" {
        let model = {
            let s = daemon.session.lock().await;
            s.model.clone()
        };
        let inspect_ctx = daemon.escape_velocity.build_inspection_context(
            &daemon.instance_id,
            &daemon.session_id,
            &model,
            Arc::clone(&daemon.flight_recorder),
            Arc::clone(&daemon.jobs),
        );
        let resp = handle_inspect_request(
            &inspect_ctx,
            &req.method,
            &req.path,
            req.authorization.as_deref(),
        )
        .await;
        let _ = write_http_json(&mut stream, resp.status, &resp.body).await;
        return;
    }

    // Single-origin SPA asset & client-route serving (`apps/web/dist`) on non-API GET/HEAD requests.
    if (req.method == "GET" || req.method == "HEAD")
        && !is_api_path(path)
        && let Some(ref web_dir) = daemon.cfg.web_dir
    {
        let head_only = req.method == "HEAD";
        match open_spa_asset(web_dir, path) {
            SpaAssetOutcome::Serve(asset) => {
                let _ = write_http_static(
                    &mut stream,
                    &asset.bytes,
                    asset.content_type,
                    asset.cache_control,
                    head_only,
                )
                .await;
            }
            SpaAssetOutcome::NotFound => {
                let _ = write_http_json_for_method(
                    &mut stream,
                    404,
                    &[],
                    &json!({ "error": "asset not found" }),
                    head_only,
                )
                .await;
            }
            SpaAssetOutcome::Forbidden => {
                let _ = write_http_json_for_method(
                    &mut stream,
                    403,
                    &[],
                    &json!({ "error": "forbidden asset path" }),
                    head_only,
                )
                .await;
            }
        }
        return;
    }

    // Protected API authentication gate: accept Bearer, X-Api-Key, or verified owner session cookie
    // (with strict same-origin / CSRF checks for cookie-authenticated requests).
    let mut verified_cookie: Option<crate::web_auth::SessionInfo> = None;
    if !bearer_ok && !api_key_ok {
        let session = match cookie_token {
            Some(raw) => daemon.sessions.verify(raw).await,
            None => None,
        };
        let Some(info) = session else {
            let _ = write_http_json(
                &mut stream,
                401,
                &json!({ "refused": "token", "error": { "message": "Invalid bearer token", "type": "authentication_error", "code": "invalid_api_key" } }),
            )
            .await;
            return;
        };
        let is_safe_method = matches!(req.method.as_str(), "GET" | "HEAD" | "OPTIONS");
        let csrf_ok = if is_safe_method {
            check_safe_read_same_site(
                req.host.as_deref(),
                req.origin.as_deref(),
                req.sec_fetch_site.as_deref(),
                is_secure,
            )
        } else {
            check_same_origin(
                req.host.as_deref(),
                req.origin.as_deref(),
                req.sec_fetch_site.as_deref(),
                req.x_alex_csrf.as_deref(),
                Some(&info.csrf_token),
                false,
                is_secure,
            )
        };
        if !csrf_ok {
            let _ = write_http_json(
                &mut stream,
                403,
                &json!({ "refused": "csrf", "error": { "message": "Cross-origin or missing CSRF proof refused" } }),
            )
            .await;
            return;
        }
        verified_cookie = Some(info);
    }
    let (caller_scope, caller_display_name) =
        daemon.resolve_caller_scope_and_name(verified_cookie.as_ref(), &req);

    // RFC 0009 runtime supervision ingress: runs BEFORE both FractalCx microVM dispatch and
    // local inference handlers on customer chat/responses/messages routes!
    // - When an active human takeover lease pauses AI, suspends immediately (HTTP 202 +
    //   `X-Alex-Ai-Paused: true`, ZERO FractalCx or upstream LLM calls).
    // - When supervision ingestion fails (e.g. store full or disk I/O error), fails closed with
    //   retryable HTTP `503 Service Unavailable` (NEVER `202 Accepted`) so customer messages are
    //   never silently lost.
    let mut supervised_conv_id: Option<String> = None;
    let mut supervised_want_stream = false;
    if req.method == "POST"
        && matches!(path, "/v1/chat/completions" | "/v1/responses" | "/v1/messages")
    {
        match evaluate_supervision_ingress(&daemon, &req).await {
            SupervisionIngressOutcome::None => {}
            SupervisionIngressOutcome::Proceed { conv_id, want_stream } => {
                supervised_conv_id = Some(conv_id);
                supervised_want_stream = want_stream;
            }
            SupervisionIngressOutcome::Paused { conv_id, want_stream } => {
                write_supervision_paused_response(&mut stream, &conv_id, want_stream).await;
                return;
            }
            SupervisionIngressOutcome::Unavailable => {
                write_supervision_unavailable_response(&mut stream).await;
                return;
            }
        }
    }

    // Live per-person FractalCx dispatch when `X-Alex-Person-Key` header is supplied on inference/status routes.
    if let (Some(disp), Some(person_key)) = (&daemon.fractal_cx, req.person_key.as_deref())
        && matches!(
            path,
            "/v1/models"
                | "/v1/chat/completions"
                | "/v1/responses"
                | "/v1/messages"
                | "/v1/messages/count_tokens"
                | "/v1/status"
                | "/v1/cancel"
                | "/cancel"
        )
    {
        let body_opt = if req.body.is_empty() {
            None
        } else {
            Some(req.body.as_slice())
        };
        let mut fcx_active_reg = if let Some(ref conv_id) = supervised_conv_id {
            let (tx, rx) = watch::channel(false);
            let Some(reg_id) = daemon.supervision.register_active_turn(conv_id, tx).await else {
                write_supervision_paused_response(&mut stream, conv_id, supervised_want_stream).await;
                return;
            };
            Some((conv_id.clone(), reg_id, rx))
        } else {
            None
        };
        let route_outcome = match fcx_active_reg.as_mut() {
            Some((_conv_id, _reg_id, cancel_rx)) => {
                tokio::select! {
                    biased;
                    _ = wait_cancelled(cancel_rx) => None,
                    r = disp.route_http(person_key, &req.method, path, body_opt) => Some(r),
                }
            }
            None => Some(disp.route_http(person_key, &req.method, path, body_opt).await),
        };
        let cancelled_before_emit = fcx_active_reg
            .as_ref()
            .map(|(_, _, rx)| *rx.borrow())
            .unwrap_or(false)
            || route_outcome.is_none();
        if cancelled_before_emit {
            if let Some((ref conv_id, _, _)) = fcx_active_reg {
                write_supervision_paused_response(&mut stream, conv_id, supervised_want_stream).await;
            }
            if let Some((conv_id, reg_id, _)) = fcx_active_reg {
                daemon.supervision.unregister_active_turn(&conv_id, reg_id).await;
            }
            return;
        }
        match route_outcome.unwrap() {
            Ok(proxied) => {
                if let Some(ref conv_id) = supervised_conv_id {
                    let mut reply_blocked_by_takeover = fcx_active_reg
                        .as_ref()
                        .map(|(_, _, rx)| *rx.borrow())
                        .unwrap_or(false);
                    if !reply_blocked_by_takeover {
                        if proxied.status == 200
                            && let Ok(val) = serde_json::from_slice::<Value>(&proxied.body)
                            && let Some(reply_text) = val
                                .pointer("/choices/0/message/content")
                                .and_then(Value::as_str)
                            && !reply_text.trim().is_empty()
                        {
                            if let Err(crate::supervision::SupervisionError::Conflict { .. }) = daemon
                                .supervision
                                .record_assistant_reply(conv_id, reply_text, Vec::new(), None)
                                .await
                            {
                                reply_blocked_by_takeover = true;
                            }
                        } else if daemon.supervision.is_ai_paused(conv_id).await {
                            reply_blocked_by_takeover = true;
                        }
                    }
                    if reply_blocked_by_takeover
                        || fcx_active_reg
                            .as_ref()
                            .map(|(_, _, rx)| *rx.borrow())
                            .unwrap_or(false)
                    {
                        write_supervision_paused_response(
                            &mut stream,
                            conv_id,
                            supervised_want_stream,
                        )
                        .await;
                        if let Some((conv_id, reg_id, _)) = fcx_active_reg {
                            daemon.supervision.unregister_active_turn(&conv_id, reg_id).await;
                        }
                        return;
                    }
                }
                let reason = http_reason_phrase(proxied.status);
                let header = format!(
                    "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nCache-Control: no-store\r\nX-Alex-Vm-Id: {}\r\nX-Alex-Gen-Id: {}\r\nX-Alex-Person-Hmac: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    proxied.status,
                    proxied.content_type,
                    proxied.vm_id,
                    proxied.gen_id,
                    proxied.person_key_hmac,
                    proxied.body.len()
                );
                // Keep active-turn cancellation registered all the way through outbound response
                // emission so a backpressured write aborts immediately on takeover!
                let mut fcx_cancel_rx = fcx_active_reg.as_mut().map(|(_, _, rx)| rx);
                let header_sent = write_all_cancellable(
                    &mut stream,
                    header.as_bytes(),
                    fcx_cancel_rx.as_deref_mut(),
                )
                .await
                .unwrap_or(false);
                if header_sent {
                    let _ = write_all_cancellable(
                        &mut stream,
                        &proxied.body,
                        fcx_cancel_rx,
                    )
                    .await;
                }
                let _ = stream.shutdown().await;
            }
            Err(e) => {
                let cancelled_on_err = fcx_active_reg
                    .as_ref()
                    .map(|(_, _, rx)| *rx.borrow())
                    .unwrap_or(false);
                if cancelled_on_err {
                    if let Some((ref conv_id, _, _)) = fcx_active_reg {
                        write_supervision_paused_response(
                            &mut stream,
                            conv_id,
                            supervised_want_stream,
                        )
                        .await;
                    }
                } else {
                    let msg = format!("{e:#}");
                    let (status, err_type) = if msg.contains("session_lost:") {
                        (503u16, "session_lost")
                    } else {
                        (502u16, "fractal_cx_error")
                    };
                    let fcx_cancel_rx = fcx_active_reg.as_mut().map(|(_, _, rx)| rx);
                    let _ = write_http_json_cancellable(
                        &mut stream,
                        status,
                        &json!({ "error": { "message": format!("FractalCx microVM dispatch failed: {msg}"), "type": err_type, "code": err_type } }),
                        fcx_cancel_rx,
                    )
                    .await;
                }
            }
        }
        if let Some((conv_id, reg_id, _)) = fcx_active_reg {
            daemon.supervision.unregister_active_turn(&conv_id, reg_id).await;
        }
        return;
    }

    match (req.method.as_str(), path) {
        ("GET", "/v1/fractal-cx/sessions") => {
            if let Some(disp) = &daemon.fractal_cx {
                let sessions = disp.list_sessions().await;
                let _ = write_http_json(&mut stream, 200, &json!({ "enabled": true, "sessions": sessions })).await;
            } else {
                let _ = write_http_json(&mut stream, 200, &json!({ "enabled": false, "sessions": [] })).await;
            }
        }
        ("GET", "/v1/fractal-cx/events") => {
            let Some(disp) = &daemon.fractal_cx else {
                let _ = write_http_json(&mut stream, 404, &json!({ "error": "fractal_cx dispatcher not enabled" })).await;
                return;
            };
            let mut rx = disp.subscribe_events();
            let header = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\n: keepalive\n\n";
            if stream.write_all(header.as_bytes()).await.is_err() {
                return;
            }
            let _ = stream.flush().await;
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(15)) => {
                        if stream.write_all(b": keepalive\n\n").await.is_err() {
                            break;
                        }
                        let _ = stream.flush().await;
                    }
                    ev = rx.recv() => {
                        match ev {
                            Ok(event) => {
                                if let Ok(frame) = event.to_sse_frame() {
                                    if stream.write_all(frame.as_bytes()).await.is_err() {
                                        break;
                                    }
                                    let _ = stream.flush().await;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
        }
        ("DELETE", p) if p.starts_with("/v1/fractal-cx/sessions/") => {
            let Some(disp) = &daemon.fractal_cx else {
                let _ = write_http_json(&mut stream, 404, &json!({ "error": "fractal_cx dispatcher not enabled" })).await;
                return;
            };
            let key = p.trim_start_matches("/v1/fractal-cx/sessions/");
            match disp.destroy_person(key).await {
                Ok(destroyed) => {
                    let _ = write_http_json(&mut stream, 200, &json!({ "destroyed": destroyed })).await;
                }
                Err(e) => {
                    let _ = write_http_json(&mut stream, 502, &json!({ "error": format!("{e:#}") })).await;
                }
            }
        }
        ("GET", "/_alex/agents") => {
            if !caller_scope.is_privileged() {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: coding agents require Trainer, Operator, or Owner scope" }),
                )
                .await;
                return;
            }
            let agents = daemon.coding_agents.list_agents().await;
            let _ = write_http_json(&mut stream, 200, &json!({ "agents": agents })).await;
        }
        ("POST", p) if p.starts_with("/_alex/agents/") => {
            if !caller_scope.is_privileged() {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: coding agents require Trainer, Operator, or Owner scope" }),
                )
                .await;
                return;
            }
            let rest = p.strip_prefix("/_alex/agents/").unwrap_or("");
            let parts: Vec<&str> = rest.split('/').collect();
            let Some(agent_id) = parts.first().and_then(|s| CodingAgentId::parse(s)) else {
                let _ = write_http_json(&mut stream, 404, &json!({ "error": "unknown coding agent" })).await;
                return;
            };
            match parts.as_slice() {
                [_, "install"] => match daemon.coding_agents.start_install(agent_id).await {
                    Ok(job) => {
                        let _ = write_http_json(&mut stream, 202, &json!({ "job": job })).await;
                    }
                    Err(e) => {
                        let _ = write_http_json(&mut stream, e.http_status(), &json!({ "error": e.to_string() })).await;
                    }
                },
                [_, "login"] => match daemon.coding_agents.start_login(agent_id).await {
                    Ok((job, ws_path)) => {
                        let _ = write_http_json(
                            &mut stream,
                            201,
                            &json!({ "job": job, "terminal_ws_path": ws_path }),
                        )
                        .await;
                    }
                    Err(e) => {
                        let _ = write_http_json(&mut stream, e.http_status(), &json!({ "error": e.to_string() })).await;
                    }
                },
                [_, "discover"] => match daemon.coding_agents.discover_models(agent_id).await {
                    Ok(models) => {
                        let _ = write_http_json(
                            &mut stream,
                            200,
                            &json!({ "agent": agent_id.as_str(), "models": models }),
                        )
                        .await;
                    }
                    Err(e) => {
                        let _ = write_http_json(&mut stream, e.http_status(), &json!({ "error": e.to_string() })).await;
                    }
                },
                [_, "delegate"] => match serde_json::from_slice::<DelegateTaskRequest>(&req.body) {
                    Ok(del_req) => match daemon.coding_agents.delegate_task(agent_id, del_req).await {
                        Ok((job, ws_path)) => {
                            let _ = write_http_json(
                                &mut stream,
                                201,
                                &json!({ "job": job, "terminal_ws_path": ws_path }),
                            )
                            .await;
                        }
                        Err(e) => {
                            let _ = write_http_json(&mut stream, e.http_status(), &json!({ "error": e.to_string() })).await;
                        }
                    },
                    Err(e) => {
                        let _ = write_http_json(
                            &mut stream,
                            400,
                            &json!({ "error": format!("invalid delegation payload: {e}") }),
                        )
                        .await;
                    }
                },
                [_, "oauth-relay", "register"] => {
                    match serde_json::from_slice::<RegisterOAuthRelayRequest>(&req.body) {
                        Ok(reg_req) => {
                            let mut forbidden_ports = vec![daemon.observer_addr.port()];
                            if let Some(la) = daemon.listen_addr {
                                forbidden_ports.push(la.port());
                            }
                            match daemon
                                .coding_agents
                                .register_oauth_relay(agent_id, reg_req, &forbidden_ports)
                                .await
                            {
                                Ok((relay_id, expires_at_ms)) => {
                                    let _ = write_http_json(
                                        &mut stream,
                                        201,
                                        &json!({ "relay_id": relay_id, "expires_at_ms": expires_at_ms }),
                                    )
                                    .await;
                                }
                                Err(e) => {
                                    let _ = write_http_json(&mut stream, e.http_status(), &json!({ "error": e.to_string() })).await;
                                }
                            }
                        }
                        Err(_) => {
                            let _ = write_http_json(
                                &mut stream,
                                400,
                                &json!({ "error": "invalid oauth relay registration" }),
                            )
                            .await;
                        }
                    }
                }
                [_, "oauth-relay", "complete"] => {
                    match serde_json::from_slice::<CompleteOAuthRelayRequest>(&req.body) {
                        Ok(comp_req) => match daemon.coding_agents.complete_oauth_relay(agent_id, comp_req).await {
                            Ok(upstream_status) => {
                                let _ = write_http_json(
                                    &mut stream,
                                    200,
                                    &json!({ "relayed": true, "upstream_status": upstream_status }),
                                )
                                .await;
                            }
                            Err(e) => {
                                let _ = write_http_json(&mut stream, e.http_status(), &json!({ "error": e.to_string() })).await;
                            }
                        },
                        Err(_) => {
                            let _ = write_http_json(
                                &mut stream,
                                400,
                                &json!({ "error": "invalid oauth relay payload" }),
                            )
                            .await;
                        }
                    }
                }
                _ => {
                    let _ = write_http_json(&mut stream, 404, &json!({ "error": "unknown coding agent action" })).await;
                }
            }
        }
        ("GET", "/_alex/plugins/status") => {
            if !matches!(caller_scope.role, CallerRole::Owner) {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: plugin status requires Owner scope" }),
                )
                .await;
                return;
            }
            let status = daemon.escape_velocity.status_json();
            let _ = write_http_json(&mut stream, 200, &status).await;
        }
        ("POST", "/_alex/plugins/reload") => {
            if !matches!(caller_scope.role, CallerRole::Owner) {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: plugin reload requires Owner scope" }),
                )
                .await;
                return;
            }
            let summary = daemon.escape_velocity.reload_from_repo().await;
            let status_code = if summary.ok { 200 } else { 422 };
            let _ = write_http_json(&mut stream, status_code, &json!(summary)).await;
        }
        ("POST", "/_alex/repo/rollback") => {
            if !matches!(caller_scope.role, CallerRole::Owner) {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: repo rollback requires Owner scope" }),
                )
                .await;
                return;
            }
            #[derive(serde::Deserialize, Default)]
            struct RollbackPayload {
                #[serde(default)]
                rev: Option<String>,
            }
            let payload: RollbackPayload = if req.body.is_empty() {
                RollbackPayload::default()
            } else {
                match serde_json::from_slice(&req.body) {
                    Ok(p) => p,
                    Err(e) => {
                        let _ = write_http_json(
                            &mut stream,
                            400,
                            &json!({ "error": format!("invalid rollback payload: {e}") }),
                        )
                        .await;
                        return;
                    }
                }
            };
            let meta = RepoCommitMeta::default().with_session(&daemon.session_id);
            let res = match payload.rev.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(rev) => daemon.identity_repo.revert_to_rev(rev, meta).await,
                None => daemon.identity_repo.rollback_to_good(meta).await,
            };
            match res {
                Ok(snap) => {
                    let reload = daemon.escape_velocity.reload_from_repo().await;
                    let good_rev = daemon.identity_repo.good_rev().await.ok().flatten();
                    let _ = write_http_json(
                        &mut stream,
                        200,
                        &json!({
                            "ok": true,
                            "head_sha": snap.head_sha,
                            "good_rev": good_rev,
                            "snapshot": snap,
                            "reload": reload,
                        }),
                    )
                    .await;
                }
                Err(e) => {
                    let _ = write_http_json(
                        &mut stream,
                        e.http_status(),
                        &json!({ "error": e.to_string() }),
                    )
                    .await;
                }
            }
        }
        ("POST", "/_alex/inspect/tokens") => {
            if !matches!(caller_scope.role, CallerRole::Owner) {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: minting inspect tokens requires Owner scope" }),
                )
                .await;
                return;
            }
            #[derive(serde::Deserialize)]
            struct MintInspectTokenPayload {
                #[serde(default = "default_inspect_principal")]
                principal: String,
                #[serde(default)]
                allowed_sessions: Vec<String>,
                #[serde(default = "default_true_flag")]
                can_read_traces: bool,
                #[serde(default)]
                ttl_ms: Option<u64>,
            }
            fn default_inspect_principal() -> String {
                "owner-inspect".to_string()
            }
            fn default_true_flag() -> bool {
                true
            }
            let payload: MintInspectTokenPayload = if req.body.is_empty() {
                MintInspectTokenPayload {
                    principal: default_inspect_principal(),
                    allowed_sessions: Vec::new(),
                    can_read_traces: true,
                    ttl_ms: None,
                }
            } else {
                match serde_json::from_slice(&req.body) {
                    Ok(p) => p,
                    Err(e) => {
                        let _ = write_http_json(
                            &mut stream,
                            400,
                            &json!({ "error": format!("invalid inspect token payload: {e}") }),
                        )
                        .await;
                        return;
                    }
                }
            };
            match daemon.escape_velocity.inspect_tokens().mint(InspectTokenMintRequest {
                principal: payload.principal,
                allowed_sessions: payload.allowed_sessions,
                can_read_traces: payload.can_read_traces,
                ttl_ms: payload.ttl_ms,
            }) {
                Ok((raw_token, record)) => {
                    let _ = write_http_json(
                        &mut stream,
                        201,
                        &json!({
                            "ok": true,
                            "token": raw_token,
                            "record": record,
                        }),
                    )
                    .await;
                }
                Err(e) => {
                    let resp = e.to_response();
                    let _ = write_http_json(&mut stream, resp.status, &resp.body).await;
                }
            }
        }
        ("GET", "/_alex/events") => {
            if !matches!(caller_scope.role, CallerRole::Owner) {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: /_alex/events requires Owner scope" }),
                )
                .await;
                return;
            }
            let mut revocations = daemon.sessions.subscribe_revocations();
            let bound_cookie_digest = verified_cookie.as_ref().map(|i| i.session_digest.clone());
            let cookie_expires_at_ms = verified_cookie.as_ref().map(|i| i.expires_at_ms);
            if let Some(ref d) = bound_cookie_digest
                && !daemon.sessions.is_digest_active(d).await
            {
                let _ = write_http_json(&mut stream, 401, &json!({ "error": "session revoked" })).await;
                return;
            }
            let topic_filters = parse_topic_filters(req.path.split_once('?').map(|(_, q)| q));
            let mut rx = daemon.escape_velocity.subscribe_events();
            let header = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\nX-Accel-Buffering: no\r\n\r\n: keepalive\n\n";
            if stream.write_all(header.as_bytes()).await.is_err() {
                return;
            }
            let _ = stream.flush().await;
            let expiry_deadline = cookie_expires_at_ms.map(|exp_ms| {
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                tokio::time::Instant::now() + Duration::from_millis(exp_ms.saturating_sub(now_ms))
            });
            loop {
                tokio::select! {
                    _ = async {
                        match expiry_deadline {
                            Some(dl) => tokio::time::sleep_until(dl).await,
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        break;
                    }
                    rev = revocations.recv() => {
                        match rev {
                            Ok(digest) if bound_cookie_digest.as_deref() == Some(digest.as_str()) => break,
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                if let Some(ref d) = bound_cookie_digest
                                    && !daemon.sessions.is_digest_active(d).await
                                {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                            _ => {}
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_secs(15)) => {
                        if let Some(ref d) = bound_cookie_digest
                            && !daemon.sessions.is_digest_active(d).await
                        {
                            break;
                        }
                        if stream.write_all(b": keepalive\n\n").await.is_err() {
                            break;
                        }
                        let _ = stream.flush().await;
                    }
                    ev = rx.recv() => {
                        match ev {
                            Ok(topic_ev) => {
                                if matches_any_topic(&topic_filters, &topic_ev.topic) {
                                    let frame = topic_ev.to_sse_frame();
                                    if stream.write_all(frame.as_bytes()).await.is_err() {
                                        break;
                                    }
                                    let _ = stream.flush().await;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
        }
        ("GET", "/_alex/identity") => {
            match daemon.identity_repo.snapshot().await {
                Ok(snap) => {
                    let _ = write_http_json(&mut stream, 200, &json!(snap)).await;
                }
                Err(e) => {
                    let _ = write_http_json(&mut stream, e.http_status(), &json!({ "error": e.to_string() })).await;
                }
            }
        }
        ("PUT", "/_alex/identity") => {
            if !matches!(caller_scope.role, CallerRole::Owner) {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: identity mutations require Owner scope" }),
                )
                .await;
                return;
            }
            match serde_json::from_slice::<IdentityUpdateRequest>(&req.body) {
                Ok(update_req) => match daemon.identity_repo.update(update_req).await {
                    Ok(snap) => {
                        let _ = write_http_json(&mut stream, 200, &json!(snap)).await;
                    }
                    Err(e) => {
                        let _ = write_http_json(&mut stream, e.http_status(), &json!({ "error": e.to_string() })).await;
                    }
                },
                Err(e) => {
                    let _ = write_http_json(&mut stream, 400, &json!({ "error": format!("invalid identity payload: {e}") })).await;
                }
            }
        }
        ("POST", "/_alex/identity/revert") => {
            if !matches!(caller_scope.role, CallerRole::Owner) {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: identity revert requires Owner scope" }),
                )
                .await;
                return;
            }
            match daemon.identity_repo.revert_last().await {
                Ok(snap) => {
                    let _ = write_http_json(&mut stream, 200, &json!(snap)).await;
                }
                Err(e) => {
                    let _ = write_http_json(&mut stream, e.http_status(), &json!({ "error": e.to_string() })).await;
                }
            }
        }
        ("GET", "/_alex/cards") => {
            match daemon.cards_repo.snapshot().await {
                Ok(snap) => {
                    let _ = write_http_json(&mut stream, 200, &json!(snap)).await;
                }
                Err(e) => {
                    let _ = write_http_json(&mut stream, e.http_status(), &json!({ "error": e.to_string() })).await;
                }
            }
        }
        ("PUT", p) if p.starts_with("/_alex/cards/") => {
            if !matches!(caller_scope.role, CallerRole::Owner) {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: card mutations require Owner scope" }),
                )
                .await;
                return;
            }
            let card_id = &p["/_alex/cards/".len()..];
            if req.body.len() > MAX_CARD_BYTES + 4096 {
                let _ = write_http_json(
                    &mut stream,
                    400,
                    &json!({ "error": format!("card payload exceeds {MAX_CARD_BYTES} byte limit") }),
                )
                .await;
                return;
            }
            match serde_json::from_slice::<PutCardRequest>(&req.body) {
                Ok(put_req) => match daemon.cards_repo.put_card(card_id, put_req).await {
                    Ok(snap) => {
                        let _ = write_http_json(&mut stream, 200, &json!(snap)).await;
                    }
                    Err(e) => {
                        let _ = write_http_json(&mut stream, e.http_status(), &json!({ "error": e.to_string() })).await;
                    }
                },
                Err(e) => {
                    let _ = write_http_json(&mut stream, 400, &json!({ "error": format!("invalid card payload: {e}") })).await;
                }
            }
        }
        ("DELETE", p) if p.starts_with("/_alex/cards/") => {
            if !matches!(caller_scope.role, CallerRole::Owner) {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: card deletion requires Owner scope" }),
                )
                .await;
                return;
            }
            let card_id = &p["/_alex/cards/".len()..];
            match daemon.cards_repo.delete_card(card_id).await {
                Ok(snap) => {
                    let _ = write_http_json(&mut stream, 200, &json!(snap)).await;
                }
                Err(e) => {
                    let _ = write_http_json(&mut stream, e.http_status(), &json!({ "error": e.to_string() })).await;
                }
            }
        }
        ("GET", "/_alex/settings") => {
            match daemon.settings_repo.snapshot().await {
                Ok(snap) => {
                    let _ = write_http_json(&mut stream, 200, &json!(snap)).await;
                }
                Err(e) => {
                    let _ = write_http_json(&mut stream, e.http_status(), &json!({ "error": e.to_string() })).await;
                }
            }
        }
        ("GET", "/_alex/settings/events") => {
            let mut revocations = daemon.sessions.subscribe_revocations();
            let bound_cookie_digest = verified_cookie.as_ref().map(|i| i.session_digest.clone());
            let cookie_expires_at_ms = verified_cookie.as_ref().map(|i| i.expires_at_ms);
            if let Some(ref d) = bound_cookie_digest
                && !daemon.sessions.is_digest_active(d).await
            {
                let _ = write_http_json(&mut stream, 401, &json!({ "error": "session revoked" })).await;
                return;
            }
            let (mut last_seq, initial, mut rx) = match daemon.settings_repo.subscribe_with_snapshot().await {
                Ok(tuple) => tuple,
                Err(e) => {
                    let _ = write_http_json(&mut stream, e.http_status(), &json!({ "error": e.to_string() })).await;
                    return;
                }
            };
            let snapshot_json = serde_json::to_string(&initial).unwrap_or_else(|_| "{}".into());
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\nevent: snapshot\ndata: {snapshot_json}\n\n"
            );
            if stream.write_all(header.as_bytes()).await.is_err() {
                return;
            }
            let _ = stream.flush().await;
            let expiry_deadline = cookie_expires_at_ms.map(|exp_ms| {
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                tokio::time::Instant::now() + Duration::from_millis(exp_ms.saturating_sub(now_ms))
            });
            loop {
                tokio::select! {
                    _ = async {
                        match expiry_deadline {
                            Some(dl) => tokio::time::sleep_until(dl).await,
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        break;
                    }
                    rev = revocations.recv() => {
                        match rev {
                            Ok(digest) if bound_cookie_digest.as_deref() == Some(digest.as_str()) => break,
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                if let Some(ref d) = bound_cookie_digest
                                    && !daemon.sessions.is_digest_active(d).await
                                {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                            _ => {}
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_secs(15)) => {
                        if let Some(ref d) = bound_cookie_digest
                            && !daemon.sessions.is_digest_active(d).await
                        {
                            break;
                        }
                        if stream.write_all(b": keepalive\n\n").await.is_err() {
                            break;
                        }
                        let _ = stream.flush().await;
                    }
                    ev = rx.recv() => {
                        match ev {
                            Ok(setting_ev) => {
                                if setting_ev.seq <= last_seq {
                                    continue;
                                }
                                if let Some(ref d) = bound_cookie_digest
                                    && !daemon.sessions.is_digest_active(d).await
                                {
                                    break;
                                }
                                last_seq = setting_ev.seq;
                                if let Ok(data) = serde_json::to_string(&setting_ev) {
                                    let frame = format!("event: settings\ndata: {data}\n\n");
                                    if stream.write_all(frame.as_bytes()).await.is_err() {
                                        break;
                                    }
                                    let _ = stream.flush().await;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                if let Ok(resync) = daemon.settings_repo.snapshot().await {
                                    last_seq = resync.seq;
                                    if let Ok(data) = serde_json::to_string(&resync) {
                                        let frame = format!("event: snapshot\ndata: {data}\n\n");
                                        if stream.write_all(frame.as_bytes()).await.is_err() {
                                            break;
                                        }
                                        let _ = stream.flush().await;
                                    }
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
        }
        ("PUT", p) if p.starts_with("/_alex/settings/") => {
            if !matches!(caller_scope.role, CallerRole::Owner) {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: settings mutations require Owner scope" }),
                )
                .await;
                return;
            }
            let setting_id = &p["/_alex/settings/".len()..];
            match serde_json::from_slice::<UpsertSettingRequest>(&req.body) {
                Ok(upsert_req) => match daemon.settings_repo.upsert_definition(setting_id, upsert_req).await {
                    Ok(snap) => {
                        let _ = write_http_json(&mut stream, 200, &json!(snap)).await;
                    }
                    Err(e) => {
                        let _ = write_http_json(&mut stream, e.http_status(), &json!({ "error": e.to_string() })).await;
                    }
                },
                Err(e) => {
                    let _ = write_http_json(&mut stream, 400, &json!({ "error": format!("invalid setting payload: {e}") })).await;
                }
            }
        }
        ("PATCH", p) if p.starts_with("/_alex/settings/") && p.ends_with("/value") => {
            if !matches!(caller_scope.role, CallerRole::Owner) {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: settings mutations require Owner scope" }),
                )
                .await;
                return;
            }
            let inner = &p["/_alex/settings/".len()..p.len() - "/value".len()];
            match serde_json::from_slice::<PatchSettingValueRequest>(&req.body) {
                Ok(patch_req) => match daemon.settings_repo.set_value(inner, patch_req).await {
                    Ok(snap) => {
                        let _ = write_http_json(&mut stream, 200, &json!(snap)).await;
                    }
                    Err(e) => {
                        let _ = write_http_json(&mut stream, e.http_status(), &json!({ "error": e.to_string() })).await;
                    }
                },
                Err(e) => {
                    let _ = write_http_json(&mut stream, 400, &json!({ "error": format!("invalid setting value payload: {e}") })).await;
                }
            }
        }
        ("DELETE", p) if p.starts_with("/_alex/settings/") => {
            if !matches!(caller_scope.role, CallerRole::Owner) {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: settings mutations require Owner scope" }),
                )
                .await;
                return;
            }
            let setting_id = &p["/_alex/settings/".len()..];
            match daemon.settings_repo.delete_definition(setting_id).await {
                Ok(snap) => {
                    let _ = write_http_json(&mut stream, 200, &json!(snap)).await;
                }
                Err(e) => {
                    let _ = write_http_json(&mut stream, e.http_status(), &json!({ "error": e.to_string() })).await;
                }
            }
        }
        ("POST", "/_alex/jobs") => {
            if !caller_scope.is_privileged() {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: jobs API requires Trainer, Operator, or Owner scope" }),
                )
                .await;
                return;
            }
            match serde_json::from_slice::<CreateJobRequest>(&req.body) {
                Ok(create_req) => {
                    if create_req.kind == JobKind::DiagnoseIncident {
                        let _ = write_http_json(
                            &mut stream,
                            400,
                            &json!({ "error": "use POST /_alex/diagnose/run or self_diagnose(trigger_workflow=true) to start diagnose.incident jobs" }),
                        )
                        .await;
                        return;
                    }
                    if let Some(ref tid) = create_req.terminal_id
                        && daemon.coding_agents.is_protected_terminal(tid.trim()).await
                    {
                        let _ = write_http_json(
                            &mut stream,
                            409,
                            &json!({ "error": "cannot attach a custom job to an active sign-in or observe-only terminal" }),
                        )
                        .await;
                        return;
                    }
                    match daemon.jobs.create(create_req).await {
                        Ok((job, _cancel_rx)) => {
                            let _ = write_http_json(&mut stream, 201, &json!({ "job": job })).await;
                        }
                        Err(e) => {
                            let _ = write_http_json(&mut stream, e.http_status(), &json!({ "error": e.to_string() })).await;
                        }
                    }
                }
                Err(e) => {
                    let _ = write_http_json(&mut stream, 400, &json!({ "error": format!("invalid job payload: {e}") })).await;
                }
            }
        }
        ("GET", "/_alex/jobs") => {
            if !caller_scope.is_privileged() {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: jobs API requires Trainer, Operator, or Owner scope" }),
                )
                .await;
                return;
            }
            let query = req.path.split_once('?').map(|(_, q)| q).unwrap_or("");
            let mut kind_filter: Option<JobKind> = None;
            let mut status_filter: Option<JobStatus> = None;
            for pair in query.split('&').filter(|p| !p.is_empty()) {
                let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
                let Ok(k) = decode_query_component(raw_k) else {
                    let _ = write_http_json(&mut stream, 400, &json!({ "error": "malformed percent-encoding in query key" })).await;
                    return;
                };
                let Ok(v) = decode_query_component(raw_v) else {
                    let _ = write_http_json(&mut stream, 400, &json!({ "error": "malformed percent-encoding in query value" })).await;
                    return;
                };
                if k == "kind" {
                    let Some(parsed) = (!v.is_empty()).then(|| JobKind::parse(&v)).flatten() else {
                        let _ = write_http_json(&mut stream, 400, &json!({ "error": format!("unknown job kind `{v}`") })).await;
                        return;
                    };
                    kind_filter = Some(parsed);
                } else if k == "status" {
                    let Some(parsed) = (!v.is_empty()).then(|| JobStatus::parse(&v)).flatten() else {
                        let _ = write_http_json(&mut stream, 400, &json!({ "error": format!("unknown job status `{v}`") })).await;
                        return;
                    };
                    status_filter = Some(parsed);
                }
            }
            let jobs = daemon.jobs.list(kind_filter, status_filter).await;
            let _ = write_http_json(
                &mut stream,
                200,
                &json!({
                    "jobs": jobs,
                    "reconciled_on_boot": daemon.jobs.reconciled_on_boot(),
                }),
            )
            .await;
        }
        ("GET", "/_alex/jobs/events") => {
            if !caller_scope.is_privileged() {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: jobs SSE requires Trainer, Operator, or Owner scope" }),
                )
                .await;
                return;
            }
            // Subscribe to session revocations BEFORE snapshotting and re-verify cookie activity
            // so logout/expiry revocations can never slip through the subscribe window.
            let mut revocations = daemon.sessions.subscribe_revocations();
            let bound_cookie_digest = verified_cookie.as_ref().map(|i| i.session_digest.clone());
            let cookie_expires_at_ms = verified_cookie.as_ref().map(|i| i.expires_at_ms);
            if let Some(ref d) = bound_cookie_digest
                && !daemon.sessions.is_digest_active(d).await
            {
                let _ = write_http_json(&mut stream, 401, &json!({ "error": "session revoked" })).await;
                return;
            }
            let (mut last_seq, initial, reconciled, mut rx) = daemon.jobs.subscribe_with_snapshot().await;
            let snapshot_json = serde_json::to_string(&json!({
                "seq": last_seq,
                "jobs": initial,
                "reconciled_on_boot": reconciled,
            }))
            .unwrap_or_else(|_| "{\"seq\":0,\"jobs\":[],\"reconciled_on_boot\":0}".into());
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\nevent: snapshot\ndata: {snapshot_json}\n\n"
            );
            if stream.write_all(header.as_bytes()).await.is_err() {
                return;
            }
            let _ = stream.flush().await;
            let expiry_deadline = cookie_expires_at_ms.map(|exp_ms| {
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                tokio::time::Instant::now() + Duration::from_millis(exp_ms.saturating_sub(now_ms))
            });
            loop {
                tokio::select! {
                    _ = async {
                        match expiry_deadline {
                            Some(dl) => tokio::time::sleep_until(dl).await,
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        break;
                    }
                    rev = revocations.recv() => {
                        match rev {
                            Ok(digest) if bound_cookie_digest.as_deref() == Some(digest.as_str()) => {
                                break;
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                if let Some(ref d) = bound_cookie_digest
                                    && !daemon.sessions.is_digest_active(d).await
                                {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                            _ => {}
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_secs(15)) => {
                        if let Some(ref d) = bound_cookie_digest
                            && !daemon.sessions.is_digest_active(d).await
                        {
                            break;
                        }
                        if stream.write_all(b": keepalive\n\n").await.is_err() {
                            break;
                        }
                        let _ = stream.flush().await;
                    }
                    ev = rx.recv() => {
                        match ev {
                            Ok(job_ev) => {
                                if job_ev.seq <= last_seq {
                                    continue;
                                }
                                if let Some(ref d) = bound_cookie_digest
                                    && !daemon.sessions.is_digest_active(d).await
                                {
                                    break;
                                }
                                last_seq = job_ev.seq;
                                if let Ok(data) = serde_json::to_string(&job_ev) {
                                    let frame = format!("event: {}\ndata: {data}\n\n", job_ev.event);
                                    if stream.write_all(frame.as_bytes()).await.is_err() {
                                        break;
                                    }
                                    let _ = stream.flush().await;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                if let Some(ref d) = bound_cookie_digest
                                    && !daemon.sessions.is_digest_active(d).await
                                {
                                    break;
                                }
                                let (new_seq, resync, rec) = daemon.jobs.snapshot_with_cursor().await;
                                last_seq = new_seq;
                                if let Ok(data) = serde_json::to_string(&json!({
                                    "seq": new_seq,
                                    "jobs": resync,
                                    "reconciled_on_boot": rec,
                                })) {
                                    let frame = format!("event: snapshot\ndata: {data}\n\n");
                                    if stream.write_all(frame.as_bytes()).await.is_err() {
                                        break;
                                    }
                                    let _ = stream.flush().await;
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
        }
        ("POST", p) if p.starts_with("/_alex/jobs/") && p.ends_with("/cancel") => {
            if !caller_scope.is_privileged() {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: jobs API requires Trainer, Operator, or Owner scope" }),
                )
                .await;
                return;
            }
            let job_id = p
                .strip_prefix("/_alex/jobs/")
                .and_then(|rest| rest.strip_suffix("/cancel"))
                .unwrap_or("");
            if job_id.is_empty() || job_id.contains('/') {
                let _ = write_http_json(&mut stream, 400, &json!({ "error": "invalid job id" })).await;
                return;
            }
            match daemon.jobs.cancel(job_id).await {
                Ok(job) => {
                    daemon.diagnose.on_job_cancelled(job_id).await;
                    let _ = write_http_json(&mut stream, 200, &json!({ "job": job })).await;
                }
                Err(e) => {
                    let _ = write_http_json(&mut stream, e.http_status(), &json!({ "error": e.to_string() })).await;
                }
            }
        }
        ("GET", p) if p.starts_with("/_alex/jobs/") && p.ends_with("/approval") => {
            let job_id = p
                .strip_prefix("/_alex/jobs/")
                .and_then(|rest| rest.strip_suffix("/approval"))
                .unwrap_or("");
            if job_id.is_empty() || job_id.contains('/') {
                let _ = write_http_json(&mut stream, 400, &json!({ "error": "invalid job id" })).await;
                return;
            }
            match daemon.diagnose.get_owner_approval_preview(&caller_scope, job_id).await {
                Ok(preview) => {
                    let _ = write_http_json(&mut stream, 200, &json!({ "approval": preview })).await;
                }
                Err(e) => {
                    let _ = write_http_json(&mut stream, e.http_status(), &json!({ "error": e.to_string() })).await;
                }
            }
        }
        ("POST", p) if p.starts_with("/_alex/jobs/") && p.ends_with("/approve") => {
            let job_id = p
                .strip_prefix("/_alex/jobs/")
                .and_then(|rest| rest.strip_suffix("/approve"))
                .unwrap_or("");
            if job_id.is_empty() || job_id.contains('/') {
                let _ = write_http_json(&mut stream, 400, &json!({ "error": "invalid job id" })).await;
                return;
            }
            let approve_req = match serde_json::from_slice::<ApproveJobRequest>(&req.body) {
                Ok(r) => r,
                Err(e) => {
                    let _ = write_http_json(&mut stream, 400, &json!({ "error": format!("invalid approve payload: {e}") })).await;
                    return;
                }
            };
            match daemon
                .diagnose
                .approve_pending_job(&caller_scope, job_id, approve_req)
                .await
            {
                Ok(res) => {
                    let _ = write_http_json(&mut stream, 200, &json!({ "result": res })).await;
                }
                Err(e) => {
                    let _ = write_http_json(&mut stream, e.http_status(), &json!({ "error": e.to_string() })).await;
                }
            }
        }
        ("GET", "/_alex/diagnose/policy") => {
            if !caller_scope.is_privileged() {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: diagnose policy requires Owner or Operator scope" }),
                )
                .await;
                return;
            }
            let policy = daemon.diagnose.get_policy().await;
            let _ = write_http_json(&mut stream, 200, &json!({ "policy": policy })).await;
        }
        ("PUT", "/_alex/diagnose/policy") => {
            let next_policy = match serde_json::from_slice::<DiagnosePolicy>(&req.body) {
                Ok(p) => p,
                Err(e) => {
                    let _ = write_http_json(
                        &mut stream,
                        400,
                        &json!({ "error": format!("invalid diagnose policy payload: {e}") }),
                    )
                    .await;
                    return;
                }
            };
            match daemon.diagnose.update_policy(&caller_scope, next_policy).await {
                Ok(saved) => {
                    let _ = write_http_json(&mut stream, 200, &json!({ "policy": saved })).await;
                }
                Err(e) => {
                    let _ = write_http_json(&mut stream, e.http_status(), &json!({ "error": e.to_string() })).await;
                }
            }
        }
        ("POST", "/_alex/diagnose/run") => {
            if !caller_scope.is_privileged() {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: diagnose run requires Owner or Operator scope" }),
                )
                .await;
                return;
            }
            let body_val: Value = if req.body.is_empty() {
                json!({})
            } else {
                match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = write_http_json(
                            &mut stream,
                            400,
                            &json!({ "error": format!("invalid diagnose run payload: {e}") }),
                        )
                        .await;
                        return;
                    }
                }
            };
            let incident_id = body_val.get("incident_id").and_then(Value::as_str);
            let Some(inc) = daemon
                .flight_recorder
                .get_incident_for_scope(&caller_scope, incident_id)
                .await
            else {
                let _ = write_http_json(
                    &mut stream,
                    404,
                    &json!({ "error": "no matching incident found in caller scope" }),
                )
                .await;
                return;
            };
            match daemon
                .diagnose
                .trigger_diagnose(DiagnoseTriggerRequest {
                    incident: inc,
                    provenance: SpanProvenance::UserTurn,
                    scope: caller_scope.clone(),
                })
                .await
            {
                Ok(outcome) => {
                    let code = match &outcome {
                        DiagnoseTriggerOutcome::Started { .. } => 201,
                        DiagnoseTriggerOutcome::DedupedActive { .. } => 200,
                        DiagnoseTriggerOutcome::SuppressedRecursive { .. } => 409,
                        DiagnoseTriggerOutcome::CircuitBreakerOpen { .. }
                        | DiagnoseTriggerOutcome::QueueFull { .. }
                        | DiagnoseTriggerOutcome::DailyBudgetExhausted { .. } => 429,
                    };
                    let _ = write_http_json(&mut stream, code, &json!({ "workflow": outcome })).await;
                }
                Err(e) => {
                    let _ = write_http_json(&mut stream, e.http_status(), &json!({ "error": e.to_string() })).await;
                }
            }
        }
        ("GET", p) if p.starts_with("/_alex/jobs/") => {
            if !caller_scope.is_privileged() {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: jobs API requires Trainer, Operator, or Owner scope" }),
                )
                .await;
                return;
            }
            let job_id = p.strip_prefix("/_alex/jobs/").unwrap_or("");
            if job_id.is_empty() || job_id.contains('/') {
                let _ = write_http_json(&mut stream, 400, &json!({ "error": "invalid job id" })).await;
                return;
            }
            match daemon.jobs.get(job_id).await {
                Some(job) => {
                    let _ = write_http_json(&mut stream, 200, &json!({ "job": job })).await;
                }
                None => {
                    let _ = write_http_json(&mut stream, 404, &json!({ "error": format!("job `{job_id}` not found") })).await;
                }
            }
        }
        ("GET", "/_alex/doctor/bundle") => {
            if !caller_scope.is_privileged() {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: doctor bundle requires Owner or Operator scope" }),
                )
                .await;
                return;
            }
            let bundle = daemon.build_doctor_bundle_v1(&caller_scope).await;
            let payload = serde_json::to_value(&bundle).unwrap_or_else(|_| {
                json!({"schema": DOCTOR_BUNDLE_SCHEMA_V1, "redacted": true, "failure_taxonomy_code": "none"})
            });
            let _ = write_http_json(&mut stream, 200, &payload).await;
        }
        ("GET", "/_alex/flight-recorder") => {
            let Some(snap) = daemon.flight_recorder.scoped_snapshot(&caller_scope, 20).await else {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: flight recorder requires Owner or Operator scope" }),
                )
                .await;
                return;
            };
            let _ = write_http_json(&mut stream, 200, &snap).await;
        }
        ("GET", "/_alex/flight-recorder/events") => {
            if !caller_scope.is_privileged() {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: flight recorder SSE requires Owner or Operator scope" }),
                )
                .await;
                return;
            }
            // Subscribe BEFORE snapshotting and re-verify cookie activity after subscribing so
            // neither faults nor logout revocations can slip through the subscribe window!
            let mut sub = daemon.flight_recorder.subscribe();
            let mut revocations = daemon.sessions.subscribe_revocations();
            let bound_cookie_digest = verified_cookie.as_ref().map(|i| i.session_digest.clone());
            let cookie_expires_at_ms = verified_cookie.as_ref().map(|i| i.expires_at_ms);
            if let Some(ref d) = bound_cookie_digest
                && !daemon.sessions.is_digest_active(d).await
            {
                let _ = write_http_json(&mut stream, 401, &json!({ "error": "session revoked" })).await;
                return;
            }
            let Some(snap) = daemon.flight_recorder.scoped_snapshot(&caller_scope, 20).await else {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: flight recorder SSE requires Owner or Operator scope" }),
                )
                .await;
                return;
            };
            let mut last_seq = snap["snapshot_max_incident_seq"].as_u64().unwrap_or(0);
            let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\n";
            if stream.write_all(head.as_bytes()).await.is_err() {
                return;
            }
            if let Ok(data) = serde_json::to_string(&snap) {
                let frame = format!("event: snapshot\ndata: {data}\n\n");
                if stream.write_all(frame.as_bytes()).await.is_err() {
                    return;
                }
                let _ = stream.flush().await;
            }
            let expiry_deadline = cookie_expires_at_ms.map(|exp_ms| {
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                tokio::time::Instant::now() + Duration::from_millis(exp_ms.saturating_sub(now_ms))
            });
            loop {
                tokio::select! {
                    _ = async {
                        match expiry_deadline {
                            Some(dl) => tokio::time::sleep_until(dl).await,
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        // Deterministic termination on idle cookie session expiry!
                        break;
                    }
                    rev = revocations.recv() => {
                        match rev {
                            Ok(digest) if bound_cookie_digest.as_deref() == Some(digest.as_str()) => {
                                break;
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                if let Some(ref d) = bound_cookie_digest
                                    && !daemon.sessions.is_digest_active(d).await
                                {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                            _ => {}
                        }
                    }
                    ev = sub.recv() => {
                        match ev {
                            Ok(fr_ev) => {
                                if fr_ev.seq <= last_seq {
                                    continue;
                                }
                                if !caller_scope.can_read_record(&fr_ev.principal_id, &fr_ev.session_id) {
                                    continue;
                                }
                                if let Some(ref d) = bound_cookie_digest
                                    && !daemon.sessions.is_digest_active(d).await
                                {
                                    break;
                                }
                                last_seq = fr_ev.seq;
                                if let Ok(data) = serde_json::to_string(&fr_ev) {
                                    let frame = format!("event: {}\ndata: {data}\n\n", fr_ev.event);
                                    if stream.write_all(frame.as_bytes()).await.is_err() {
                                        break;
                                    }
                                    let _ = stream.flush().await;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                if let Some(ref d) = bound_cookie_digest
                                    && !daemon.sessions.is_digest_active(d).await
                                {
                                    break;
                                }
                                if let Some(resync) = daemon.flight_recorder.scoped_snapshot(&caller_scope, 20).await
                                    && let Ok(data) = serde_json::to_string(&resync)
                                {
                                    last_seq = resync["snapshot_max_incident_seq"]
                                        .as_u64()
                                        .unwrap_or(last_seq);
                                    let frame = format!("event: snapshot\ndata: {data}\n\n");
                                    if stream.write_all(frame.as_bytes()).await.is_err() {
                                        break;
                                    }
                                    let _ = stream.flush().await;
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
            let _ = stream.shutdown().await;
        }
        // RFC 0009 §4.2: Authoritative role + capability matrix for UI progressive disclosure.
        ("GET", "/_alex/auth/me") => {
            let resp = AuthMeResponse {
                role: caller_scope.role_str().to_string(),
                display_name: caller_display_name,
                principal_id: caller_scope.principal_id.clone(),
                capabilities: caller_scope.capabilities(),
            };
            let _ = write_http_json(&mut stream, 200, &json!(resp)).await;
        }
        ("GET", "/_alex/channels") => {
            if !caller_scope.can_supervise() {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: channels catalog requires Curator+ scope" }),
                )
                .await;
                return;
            }
            let catalog = daemon.supervision.channels_and_workflows();
            let _ = write_http_json(&mut stream, 200, &json!(catalog)).await;
        }
        ("GET", p) if p.starts_with("/_alex/assets/icons/") => {
            if !caller_scope.can_supervise() {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: icon assets require Curator+ scope" }),
                )
                .await;
                return;
            }
            let kind = p.strip_prefix("/_alex/assets/icons/").unwrap_or("");
            match daemon.supervision.load_custom_icon_svg(kind) {
                Ok(bytes) => {
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\nContent-Security-Policy: default-src 'none'; sandbox\r\nX-Content-Type-Options: nosniff\r\nCache-Control: private, max-age=300\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        bytes.len()
                    );
                    let _ = stream.write_all(header.as_bytes()).await;
                    let _ = stream.write_all(&bytes).await;
                    let _ = stream.shutdown().await;
                }
                Err(err) => {
                    let _ = write_http_json(&mut stream, err.status_code(), &err.to_json()).await;
                }
            }
        }
        ("GET", "/_alex/conversations") => {
            if !caller_scope.can_supervise() {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: conversations require Curator+ scope" }),
                )
                .await;
                return;
            }
            let query = req.path.split_once('?').map(|(_, q)| q).unwrap_or("");
            let mut channel_filter: Option<String> = None;
            let mut cursor: Option<usize> = None;
            let mut limit: usize = 50;
            for pair in query.split('&').filter(|p| !p.is_empty()) {
                let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
                let Ok(k) = decode_query_component(raw_k) else {
                    let _ = write_http_json(&mut stream, 400, &json!({ "error": "malformed query key" })).await;
                    return;
                };
                let Ok(v) = decode_query_component(raw_v) else {
                    let _ = write_http_json(&mut stream, 400, &json!({ "error": "malformed query value" })).await;
                    return;
                };
                if k == "channel" && !v.is_empty() {
                    channel_filter = Some(v);
                } else if k == "cursor" && !v.is_empty() {
                    cursor = v.parse::<usize>().ok();
                } else if k == "limit"
                    && !v.is_empty()
                    && let Ok(n) = v.parse::<usize>()
                {
                    limit = n;
                }
            }
            let list = daemon
                .supervision
                .list_conversations(channel_filter.as_deref(), cursor, limit)
                .await;
            let _ = write_http_json(&mut stream, 200, &json!(list)).await;
        }
        ("GET", "/_alex/conversations/events") => {
            if !caller_scope.can_supervise() {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: conversations SSE requires Curator+ scope" }),
                )
                .await;
                return;
            }
            // Subscribe BEFORE snapshotting and re-verify cookie activity so neither events nor
            // logout revocations can slip through the subscribe window.
            let mut sub = daemon.supervision.subscribe_events();
            let mut revocations = daemon.sessions.subscribe_revocations();
            let bound_cookie_digest = verified_cookie.as_ref().map(|i| i.session_digest.clone());
            let cookie_expires_at_ms = verified_cookie.as_ref().map(|i| i.expires_at_ms);
            if let Some(ref d) = bound_cookie_digest
                && !daemon.sessions.is_digest_active(d).await
            {
                let _ = write_http_json(&mut stream, 401, &json!({ "error": "session revoked" })).await;
                return;
            }
            let snap = daemon.supervision.list_conversations(None, None, 50).await;
            let mut last_seq = snap.seq;
            let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\n";
            if stream.write_all(head.as_bytes()).await.is_err() {
                return;
            }
            if let Ok(data) = serde_json::to_string(&snap) {
                let frame = format!("event: snapshot\ndata: {data}\n\n");
                if stream.write_all(frame.as_bytes()).await.is_err() {
                    return;
                }
                let _ = stream.flush().await;
            }
            let expiry_deadline = cookie_expires_at_ms.map(|exp_ms| {
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                tokio::time::Instant::now() + Duration::from_millis(exp_ms.saturating_sub(now_ms))
            });
            let allow_xray = caller_scope.can_training_xray();
            loop {
                tokio::select! {
                    _ = async {
                        match expiry_deadline {
                            Some(dl) => tokio::time::sleep_until(dl).await,
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        break;
                    }
                    rev = revocations.recv() => {
                        match rev {
                            Ok(digest) if bound_cookie_digest.as_deref() == Some(digest.as_str()) => {
                                break;
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                if let Some(ref d) = bound_cookie_digest
                                    && !daemon.sessions.is_digest_active(d).await
                                {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                            _ => {}
                        }
                    }
                    ev = sub.recv() => {
                        match ev {
                            Ok(mut sup_ev) => {
                                if sup_ev.seq <= last_seq {
                                    continue;
                                }
                                if let Some(ref d) = bound_cookie_digest
                                    && !daemon.sessions.is_digest_active(d).await
                                {
                                    break;
                                }
                                if !allow_xray
                                    && let Some(msg_obj) = sup_ev.payload.get_mut("message").and_then(Value::as_object_mut)
                                {
                                    msg_obj.remove("xray");
                                }
                                last_seq = sup_ev.seq;
                                if let Ok(data) = serde_json::to_string(&sup_ev) {
                                    let frame = format!("event: {}\ndata: {data}\n\n", sup_ev.event);
                                    if stream.write_all(frame.as_bytes()).await.is_err() {
                                        break;
                                    }
                                    let _ = stream.flush().await;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                if let Some(ref d) = bound_cookie_digest
                                    && !daemon.sessions.is_digest_active(d).await
                                {
                                    break;
                                }
                                let resync = daemon.supervision.list_conversations(None, None, 50).await;
                                last_seq = resync.seq;
                                if let Ok(data) = serde_json::to_string(&resync) {
                                    let frame = format!("event: snapshot\ndata: {data}\n\n");
                                    if stream.write_all(frame.as_bytes()).await.is_err() {
                                        break;
                                    }
                                    let _ = stream.flush().await;
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
            let _ = stream.shutdown().await;
        }
        ("GET", p) if p.starts_with("/_alex/conversations/") && p.ends_with("/messages") => {
            if !caller_scope.can_supervise() {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: conversation messages require Curator+ scope" }),
                )
                .await;
                return;
            }
            let raw_conv_id = p
                .strip_prefix("/_alex/conversations/")
                .and_then(|rest| rest.strip_suffix("/messages"))
                .unwrap_or("");
            let Some(conv_id) = decode_path_segment(raw_conv_id) else {
                let _ = write_http_json(&mut stream, 400, &json!({ "error": "invalid conversation id" })).await;
                return;
            };
            match daemon
                .supervision
                .get_messages(&conv_id, caller_scope.can_training_xray())
                .await
            {
                Ok((conversation, messages)) => {
                    let _ = write_http_json(
                        &mut stream,
                        200,
                        &json!({ "conversation": conversation, "messages": messages }),
                    )
                    .await;
                }
                Err(err) => {
                    let _ = write_http_json(&mut stream, err.status_code(), &err.to_json()).await;
                }
            }
        }
        ("POST", p) if p.starts_with("/_alex/conversations/") && p.ends_with("/takeover") => {
            if !caller_scope.can_supervise() {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: takeover requires Curator+ scope" }),
                )
                .await;
                return;
            }
            let raw_conv_id = p
                .strip_prefix("/_alex/conversations/")
                .and_then(|rest| rest.strip_suffix("/takeover"))
                .unwrap_or("");
            let Some(conv_id) = decode_path_segment(raw_conv_id) else {
                let _ = write_http_json(&mut stream, 400, &json!({ "error": "invalid conversation id" })).await;
                return;
            };
            let ttl_ms = serde_json::from_slice::<Value>(&req.body)
                .ok()
                .and_then(|v| v.get("ttl_ms").and_then(Value::as_u64));
            match daemon
                .supervision
                .takeover(&conv_id, &caller_scope.principal_id, &caller_display_name, ttl_ms)
                .await
            {
                Ok(conversation) => {
                    let _ = write_http_json(&mut stream, 200, &json!({ "conversation": conversation })).await;
                }
                Err(err) => {
                    let _ = write_http_json(&mut stream, err.status_code(), &err.to_json()).await;
                }
            }
        }
        ("POST", p) if p.starts_with("/_alex/conversations/") && p.ends_with("/handback") => {
            if !caller_scope.can_supervise() {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: handback requires Curator+ scope" }),
                )
                .await;
                return;
            }
            let raw_conv_id = p
                .strip_prefix("/_alex/conversations/")
                .and_then(|rest| rest.strip_suffix("/handback"))
                .unwrap_or("");
            let Some(conv_id) = decode_path_segment(raw_conv_id) else {
                let _ = write_http_json(&mut stream, 400, &json!({ "error": "invalid conversation id" })).await;
                return;
            };
            match daemon
                .supervision
                .handback(
                    &conv_id,
                    &caller_scope.principal_id,
                    caller_scope.can_override_lease(),
                )
                .await
            {
                Ok(conversation) => {
                    let _ = write_http_json(&mut stream, 200, &json!({ "conversation": conversation })).await;
                }
                Err(err) => {
                    let _ = write_http_json(&mut stream, err.status_code(), &err.to_json()).await;
                }
            }
        }
        ("POST", p) if p.starts_with("/_alex/conversations/") && p.ends_with("/messages") => {
            if !caller_scope.can_supervise() {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: sending messages requires Curator+ scope" }),
                )
                .await;
                return;
            }
            let raw_conv_id = p
                .strip_prefix("/_alex/conversations/")
                .and_then(|rest| rest.strip_suffix("/messages"))
                .unwrap_or("");
            let Some(conv_id) = decode_path_segment(raw_conv_id) else {
                let _ = write_http_json(&mut stream, 400, &json!({ "error": "invalid conversation id" })).await;
                return;
            };
            let Ok(body) = serde_json::from_slice::<Value>(&req.body) else {
                let _ = write_http_json(&mut stream, 400, &json!({ "error": "invalid JSON body" })).await;
                return;
            };
            let text = body.get("text").and_then(Value::as_str).unwrap_or("");
            match daemon
                .supervision
                .post_message(&conv_id, &caller_scope.principal_id, &caller_display_name, text)
                .await
            {
                Ok(message) => {
                    let _ = write_http_json(&mut stream, 201, &json!({ "message": message })).await;
                }
                Err(err) => {
                    let _ = write_http_json(&mut stream, err.status_code(), &err.to_json()).await;
                }
            }
        }
        ("POST", p) if p.starts_with("/_alex/conversations/") && p.ends_with("/feedback") => {
            if !caller_scope.can_supervise() {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: feedback requires Curator+ scope" }),
                )
                .await;
                return;
            }
            let raw_conv_id = p
                .strip_prefix("/_alex/conversations/")
                .and_then(|rest| rest.strip_suffix("/feedback"))
                .unwrap_or("");
            let Some(conv_id) = decode_path_segment(raw_conv_id) else {
                let _ = write_http_json(&mut stream, 400, &json!({ "error": "invalid conversation id" })).await;
                return;
            };
            let Ok(body) = serde_json::from_slice::<Value>(&req.body) else {
                let _ = write_http_json(&mut stream, 400, &json!({ "error": "invalid JSON body" })).await;
                return;
            };
            let verdict = body.get("verdict").and_then(Value::as_str).unwrap_or("");
            let message_id = body
                .get("message_id")
                .and_then(Value::as_str)
                .map(str::to_string);
            let suggested_reply = body.get("suggested_reply").and_then(Value::as_str);
            match daemon
                .supervision
                .submit_feedback(
                    &conv_id,
                    &caller_scope.principal_id,
                    &caller_display_name,
                    message_id,
                    verdict,
                    suggested_reply,
                )
                .await
            {
                Ok(example) => {
                    let _ = write_http_json(&mut stream, 201, &json!({ "example": example })).await;
                }
                Err(err) => {
                    let _ = write_http_json(&mut stream, err.status_code(), &err.to_json()).await;
                }
            }
        }
        ("POST", "/_alex/practice/start") => {
            if !caller_scope.can_supervise() {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: practice mode requires Curator+ scope" }),
                )
                .await;
                return;
            }
            let Ok(body) = serde_json::from_slice::<Value>(&req.body) else {
                let _ = write_http_json(&mut stream, 400, &json!({ "error": "invalid JSON body" })).await;
                return;
            };
            let channel_id = body.get("channel_id").and_then(Value::as_str).unwrap_or("whatsapp");
            let scenario_id = body.get("scenario_id").and_then(Value::as_str);
            match daemon
                .supervision
                .start_practice(channel_id, scenario_id)
                .await
            {
                Ok(conversation) => {
                    let _ = write_http_json(
                        &mut stream,
                        201,
                        &json!({ "conversation_id": conversation.id, "conversation": conversation }),
                    )
                    .await;
                }
                Err(err) => {
                    let _ = write_http_json(&mut stream, err.status_code(), &err.to_json()).await;
                }
            }
        }
        ("GET", "/_alex/curation/impact") => {
            if !caller_scope.can_supervise() {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: curation impact requires Curator+ scope" }),
                )
                .await;
                return;
            }
            let impact = daemon
                .supervision
                .curation_impact(&caller_scope.principal_id)
                .await;
            let _ = write_http_json(&mut stream, 200, &json!(impact)).await;
        }
        ("GET", "/_alex/connect/session") => {
            if !caller_scope.can_supervise() {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: UI session requires Curator+ scope" }),
                )
                .await;
                return;
            }
            let session = daemon.ui_connect.get_session();
            let _ = write_http_json(&mut stream, 200, &json!({ "ok": true, "session": session })).await;
        }
        ("PUT" | "POST", "/_alex/connect/session") => {
            if !caller_scope.can_supervise() {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: UI session mutation requires Curator+ scope" }),
                )
                .await;
                return;
            }
            match daemon.ui_connect.save_session(&req.body) {
                SaveUiSessionOutcome::Saved(session) => {
                    let _ = write_http_json(&mut stream, 200, &json!({ "ok": true, "session": session })).await;
                }
                SaveUiSessionOutcome::Conflict { current, error } => {
                    let _ = write_http_json(
                        &mut stream,
                        200,
                        &json!({
                            "ok": false,
                            "conflict": true,
                            "error": error,
                            "session": current,
                        }),
                    )
                    .await;
                }
                SaveUiSessionOutcome::TooLarge => {
                    let _ = write_http_json(
                        &mut stream,
                        413,
                        &json!({ "error": "session snapshot exceeds 4 MiB safety limit" }),
                    )
                    .await;
                }
                SaveUiSessionOutcome::InvalidJson => {
                    let _ = write_http_json(&mut stream, 400, &json!({ "error": "invalid session json" })).await;
                }
                SaveUiSessionOutcome::InvalidSchema => {
                    let _ = write_http_json(
                        &mut stream,
                        422,
                        &json!({
                            "ok": false,
                            "conflict": false,
                            "error": "invalid session payload",
                            "session": serde_json::Value::Null,
                        }),
                    )
                    .await;
                }
                SaveUiSessionOutcome::IoError(msg) => {
                    let _ = write_http_json(&mut stream, 500, &json!({ "ok": false, "error": msg })).await;
                }
            }
        }
        ("DELETE", "/_alex/connect/session") => {
            if !caller_scope.can_supervise() {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: UI session reset requires Curator+ scope" }),
                )
                .await;
                return;
            }
            daemon.ui_connect.reset_session();
            let _ = write_http_json(&mut stream, 200, &json!({ "ok": true })).await;
        }
        ("GET", "/_alex/connect/extract/events") => {
            if !caller_scope.can_supervise() {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: extract SSE requires Curator+ scope" }),
                )
                .await;
                return;
            }
            let mut revocations = daemon.sessions.subscribe_revocations();
            let bound_cookie_digest = verified_cookie.as_ref().map(|i| i.session_digest.clone());
            let cookie_expires_at_ms = verified_cookie.as_ref().map(|i| i.expires_at_ms);
            if let Some(ref d) = bound_cookie_digest
                && !daemon.sessions.is_digest_active(d).await
            {
                let _ = write_http_json(&mut stream, 401, &json!({ "error": "session revoked" })).await;
                return;
            }
            let header = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-store\r\nConnection: keep-alive\r\nX-Accel-Buffering: no\r\n\r\nevent: snapshot\ndata: {\"jobs\":[]}\n\n";
            if stream.write_all(header.as_bytes()).await.is_err() {
                return;
            }
            let _ = stream.flush().await;
            let expiry_deadline = cookie_expires_at_ms.map(|exp_ms| {
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                tokio::time::Instant::now() + Duration::from_millis(exp_ms.saturating_sub(now_ms))
            });
            loop {
                tokio::select! {
                    _ = async {
                        match expiry_deadline {
                            Some(dl) => tokio::time::sleep_until(dl).await,
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        break;
                    }
                    rev = revocations.recv() => {
                        match rev {
                            Ok(digest) if bound_cookie_digest.as_deref() == Some(digest.as_str()) => {
                                break;
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                if let Some(ref d) = bound_cookie_digest
                                    && !daemon.sessions.is_digest_active(d).await
                                {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                            _ => {}
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_secs(15)) => {
                        if let Some(ref d) = bound_cookie_digest
                            && !daemon.sessions.is_digest_active(d).await
                        {
                            break;
                        }
                        if stream.write_all(b": keepalive\n\n").await.is_err() {
                            break;
                        }
                        let _ = stream.flush().await;
                    }
                }
            }
            let _ = stream.shutdown().await;
        }
        ("GET", "/_alex/connect/ontology/state") => {
            if !caller_scope.is_privileged() {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: ontology state requires Trainer, Operator, or Owner scope" }),
                )
                .await;
                return;
            }
            let payload = daemon.ui_connect.ontology_state_payload();
            let _ = write_http_json(&mut stream, 200, &payload).await;
        }
        ("GET", "/_alex/connect/datasets") => {
            if !caller_scope.is_privileged() {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: datasets catalog requires Trainer, Operator, or Owner scope" }),
                )
                .await;
                return;
            }
            let payload = daemon.ui_connect.datasets_payload();
            let _ = write_http_json(&mut stream, 200, &payload).await;
        }
        // Canonical permanent owner session SSE + message/stop/reset endpoints.
        ("GET", "/_alex/session/stream") => {
            if !matches!(caller_scope.role, CallerRole::Owner) {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: canonical session stream requires Owner scope" }),
                )
                .await;
                return;
            }
            let mut revocations = daemon.sessions.subscribe_revocations();
            let bound_cookie_digest = verified_cookie.as_ref().map(|i| i.session_digest.clone());
            let cookie_expires_at_ms = verified_cookie.as_ref().map(|i| i.expires_at_ms);
            if let Some(ref d) = bound_cookie_digest
                && !daemon.sessions.is_digest_active(d).await
            {
                let _ = write_http_json(&mut stream, 401, &json!({ "error": "session revoked" })).await;
                return;
            }
            let (snap, mut rx) = daemon.canonical_session.subscribe_with_snapshot();
            let mut last_seq = snap.seq;
            let snap_json = serde_json::to_string(&snap).unwrap_or_else(|_| "{}".into());
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-store\r\nConnection: keep-alive\r\nX-Accel-Buffering: no\r\n\r\nevent: session.snapshot\ndata: {snap_json}\n\n"
            );
            let sse_write_timeout = Duration::from_secs(5);
            if tokio::time::timeout(sse_write_timeout, async {
                stream.write_all(header.as_bytes()).await?;
                stream.flush().await
            })
            .await
            .map_or(true, |r| r.is_err())
            {
                return;
            }
            let expiry_deadline = cookie_expires_at_ms.map(|exp_ms| {
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                tokio::time::Instant::now() + Duration::from_millis(exp_ms.saturating_sub(now_ms))
            });
            let mut daemon_shutdown = daemon.shutdown_rx.clone();
            loop {
                tokio::select! {
                    _ = wait_cancelled(&mut daemon_shutdown) => {
                        break;
                    }
                    _ = async {
                        match expiry_deadline {
                            Some(dl) => tokio::time::sleep_until(dl).await,
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        let _ = tokio::time::timeout(sse_write_timeout, async {
                            stream.write_all(b"event: session.revoked\ndata: {\"reason\":\"session_expired\"}\n\n").await?;
                            stream.flush().await
                        }).await;
                        break;
                    }
                    rev = revocations.recv() => {
                        match rev {
                            Ok(digest) if bound_cookie_digest.as_deref() == Some(digest.as_str()) => {
                                let _ = tokio::time::timeout(sse_write_timeout, async {
                                    stream.write_all(b"event: session.revoked\ndata: {\"reason\":\"session_revoked\"}\n\n").await?;
                                    stream.flush().await
                                }).await;
                                break;
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                if let Some(ref d) = bound_cookie_digest
                                    && !daemon.sessions.is_digest_active(d).await
                                {
                                    let _ = tokio::time::timeout(sse_write_timeout, async {
                                        stream.write_all(b"event: session.revoked\ndata: {\"reason\":\"session_revoked\"}\n\n").await?;
                                        stream.flush().await
                                    }).await;
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                            _ => {}
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_secs(15)) => {
                        if let Some(ref d) = bound_cookie_digest
                            && !daemon.sessions.is_digest_active(d).await
                        {
                            let _ = tokio::time::timeout(sse_write_timeout, async {
                                stream.write_all(b"event: session.revoked\ndata: {\"reason\":\"session_revoked\"}\n\n").await?;
                                stream.flush().await
                            }).await;
                            break;
                        }
                        if tokio::time::timeout(sse_write_timeout, async {
                            stream.write_all(b": keepalive\n\n").await?;
                            stream.flush().await
                        })
                        .await
                        .map_or(true, |r| r.is_err())
                        {
                            break;
                        }
                    }
                    ev = rx.recv() => {
                        match ev {
                            Ok(sess_ev) => {
                                if sess_ev.seq <= last_seq {
                                    continue;
                                }
                                if let Some(ref d) = bound_cookie_digest
                                    && !daemon.sessions.is_digest_active(d).await
                                {
                                    let _ = tokio::time::timeout(sse_write_timeout, async {
                                        stream.write_all(b"event: session.revoked\ndata: {\"reason\":\"session_revoked\"}\n\n").await?;
                                        stream.flush().await
                                    }).await;
                                    break;
                                }
                                last_seq = sess_ev.seq;
                                if let Ok(data) = serde_json::to_string(&sess_ev) {
                                    let frame = format!("event: {}\ndata: {data}\n\n", sess_ev.event);
                                    if tokio::time::timeout(sse_write_timeout, async {
                                        stream.write_all(frame.as_bytes()).await?;
                                        stream.flush().await
                                    })
                                    .await
                                    .map_or(true, |r| r.is_err())
                                    {
                                        break;
                                    }
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                if let Some(ref d) = bound_cookie_digest
                                    && !daemon.sessions.is_digest_active(d).await
                                {
                                    let _ = stream
                                        .write_all(b"event: session.revoked\ndata: {\"reason\":\"session_revoked\"}\n\n")
                                        .await;
                                    let _ = stream.flush().await;
                                    break;
                                }
                                let fresh = daemon.canonical_session.snapshot();
                                last_seq = fresh.seq;
                                if let Ok(data) = serde_json::to_string(&fresh) {
                                    let frame = format!("event: session.snapshot\ndata: {data}\n\n");
                                    if stream.write_all(frame.as_bytes()).await.is_err() {
                                        break;
                                    }
                                    let _ = stream.flush().await;
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
            let _ = stream.shutdown().await;
        }
        ("POST", "/_alex/session/message") => {
            if !matches!(caller_scope.role, CallerRole::Owner) {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: canonical session message requires Owner scope" }),
                )
                .await;
                return;
            }
            if let Some(ref info) = verified_cookie {
                let csrf_ok = req
                    .x_alex_csrf
                    .as_deref()
                    .is_some_and(|got| constant_time_eq(got.as_bytes(), info.csrf_token.as_bytes()));
                if !csrf_ok {
                    let _ = write_http_json(
                        &mut stream,
                        403,
                        &json!({ "refused": "csrf", "error": { "message": "Missing or invalid X-Alex-Csrf header" } }),
                    )
                    .await;
                    return;
                }
            }
            let Ok(body) = serde_json::from_slice::<Value>(&req.body) else {
                let _ = write_http_json(&mut stream, 400, &json!({ "error": "invalid json body" })).await;
                return;
            };
            let Some(message) = body.get("message").and_then(Value::as_str) else {
                let _ = write_http_json(&mut stream, 400, &json!({ "error": "`message` string is required" })).await;
                return;
            };
            let model_override = body.get("model").and_then(Value::as_str);
            let thinking_override = body.get("thinking").and_then(Value::as_str);
            let system_context = body.get("system_context").and_then(Value::as_str);
            let source_override = body.get("source").and_then(Value::as_str);
            match daemon
                .submit_canonical_message(
                    message,
                    model_override,
                    thinking_override,
                    system_context,
                    source_override,
                    caller_scope,
                )
                .await
            {
                Ok((session_id, turn_id, response_id)) => {
                    let _ = write_http_json(
                        &mut stream,
                        202,
                        &json!({
                            "ok": true,
                            "session_id": session_id,
                            "turn_id": turn_id,
                            "response_id": response_id,
                        }),
                    )
                    .await;
                }
                Err((code, reason)) => {
                    let _ = write_http_json(&mut stream, code, &json!({ "ok": false, "error": reason })).await;
                }
            }
        }
        ("POST", "/_alex/session/stop") => {
            if !matches!(caller_scope.role, CallerRole::Owner) {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: canonical session stop requires Owner scope" }),
                )
                .await;
                return;
            }
            if let Some(ref info) = verified_cookie {
                let csrf_ok = req
                    .x_alex_csrf
                    .as_deref()
                    .is_some_and(|got| constant_time_eq(got.as_bytes(), info.csrf_token.as_bytes()));
                if !csrf_ok {
                    let _ = write_http_json(
                        &mut stream,
                        403,
                        &json!({ "refused": "csrf", "error": { "message": "Missing or invalid X-Alex-Csrf header" } }),
                    )
                    .await;
                    return;
                }
            }
            let cancel_res = daemon.cancel_active().await;
            let stopped_tid = daemon.canonical_session.finish_turn_stopped(None);
            let stopped = cancel_res["cancelled"].as_bool().unwrap_or(false) || stopped_tid.is_some();
            let _ = write_http_json(
                &mut stream,
                200,
                &json!({
                    "ok": true,
                    "stopped": stopped,
                    "turn_id": stopped_tid,
                }),
            )
            .await;
        }
        ("POST", "/_alex/session/reset") => {
            if !matches!(caller_scope.role, CallerRole::Owner) {
                let _ = write_http_json(
                    &mut stream,
                    403,
                    &json!({ "error": "forbidden: canonical session reset requires Owner scope" }),
                )
                .await;
                return;
            }
            if let Some(ref info) = verified_cookie {
                let csrf_ok = req
                    .x_alex_csrf
                    .as_deref()
                    .is_some_and(|got| constant_time_eq(got.as_bytes(), info.csrf_token.as_bytes()));
                if !csrf_ok {
                    let _ = write_http_json(
                        &mut stream,
                        403,
                        &json!({ "refused": "csrf", "error": { "message": "Missing or invalid X-Alex-Csrf header" } }),
                    )
                    .await;
                    return;
                }
            }
            match daemon.reset_canonical_session().await {
                Ok(snap) => {
                    let _ = write_http_json(&mut stream, 200, &json!({ "ok": true, "session": snap })).await;
                }
                Err(err) => {
                    eprintln!("warn: POST /_alex/session/reset failed: {err:#}");
                    let _ = write_http_json(
                        &mut stream,
                        500,
                        &json!({ "ok": false, "error": "Failed to persist canonical session reset" }),
                    )
                    .await;
                }
            }
        }
        ("GET", "/health") => {
            let _ = write_http_json(
                &mut stream,
                200,
                &json!({
                    "ok": true,
                    "runtime_mode": daemon.cfg.mode.as_str(),
                    "sandbox": detect_sandbox_boundary(),
                    "boot_id": daemon.boot_id,
                    "session_id": daemon.session_id,
                    "observer_addr": daemon.observer_addr.to_string(),
                    "listen_addr": daemon.listen_addr.map(|a| a.to_string()),
                }),
            )
            .await;
        }
        ("GET", "/v1/models") => {
            let body = daemon.models_json().await;
            let _ = write_http_json(&mut stream, 200, &body).await;
        }
        ("POST", "/v1/chat/completions") => {
            handle_chat_completions(daemon, &req.body, caller_scope, supervised_conv_id, &mut stream)
                .await;
        }
        ("POST", "/v1/responses") => {
            handle_responses(daemon, &req.body, caller_scope, supervised_conv_id, &mut stream)
                .await;
        }
        ("POST", "/v1/messages") => {
            let (model, thinking) = {
                let s = daemon.session.lock().await;
                (s.model.clone(), s.thinking)
            };
            let bridge_cfg = AnthropicBridgeConfig {
                base_url: daemon.cfg.base_url.clone(),
                default_model: model,
                default_thinking: thinking,
                api_key_env: daemon.cfg.api_key_env.clone(),
                max_tokens: daemon.cfg.max_tokens,
                context_window: daemon.cfg.context_window,
            };
            if let Some(ref conv_id) = supervised_conv_id {
                let (tx, mut cancel_rx) = watch::channel(false);
                let Some(reg_id) = daemon.supervision.register_active_turn(conv_id, tx).await
                else {
                    write_supervision_paused_response(
                        &mut stream,
                        conv_id,
                        supervised_want_stream,
                    )
                    .await;
                    return;
                };
                let cancelled = tokio::select! {
                    biased;
                    _ = wait_cancelled(&mut cancel_rx) => true,
                    _ = handle_anthropic_messages(&bridge_cfg, &req.body, &mut stream) => false,
                };
                daemon.supervision.unregister_active_turn(conv_id, reg_id).await;
                if cancelled {
                    let _ = stream.shutdown().await;
                }
            } else {
                handle_anthropic_messages(&bridge_cfg, &req.body, &mut stream).await;
            }
        }
        ("POST", "/v1/messages/count_tokens") => {
            let thinking = daemon.session.lock().await.thinking;
            handle_count_tokens(&req.body, thinking, &mut stream).await;
        }
        ("GET", "/v1/status") => {
            let status = daemon.status_json().await;
            let _ = write_http_json(&mut stream, 200, &status).await;
        }
        ("GET", "/answer-with") | ("GET", "/v1/answer-with") => {
            let body = daemon.answer_with_json().await;
            let _ = write_http_json(&mut stream, 200, &body).await;
        }
        ("POST", "/answer-with") | ("POST", "/v1/answer-with") => {
            let Ok(parsed) = serde_json::from_slice::<Value>(&req.body) else {
                let _ = write_http_json(&mut stream, 400, &json!({ "refused": "body" })).await;
                return;
            };
            match daemon.pick_answer_with(&parsed).await {
                Ok(v) => {
                    let _ = write_http_json(&mut stream, 200, &v).await;
                }
                Err((code, refused)) => {
                    let _ = write_http_json(&mut stream, code, &json!({ "refused": refused })).await;
                }
            }
        }
        ("POST", "/submit") => {
            let Ok(parsed) = serde_json::from_slice::<Value>(&req.body) else {
                let _ = write_http_json(&mut stream, 400, &json!({ "refused": "body" })).await;
                return;
            };
            match daemon.submit_turn(&parsed, caller_scope).await {
                Ok(v) => {
                    let _ = write_http_json(&mut stream, 200, &v).await;
                }
                Err((code, refused)) => {
                    let _ = write_http_json(&mut stream, code, &json!({ "refused": refused })).await;
                }
            }
        }
        ("POST", "/cancel") | ("POST", "/v1/cancel") => {
            let v = daemon.cancel_active().await;
            let _ = write_http_json(&mut stream, 200, &v).await;
        }
        #[cfg(feature = "mounts")]
        ("GET", "/v1/mounts/status") => {
            let status = daemon.mount_registry.status_redacted();
            let payload = serde_json::to_value(&status).unwrap_or_else(|_| json!({}));
            let _ = write_http_json(&mut stream, 200, &payload).await;
        }
        #[cfg(feature = "mounts")]
        ("POST", "/v1/mounts/mount") | ("POST", "/v1/mounts/reload") => {
            let Ok(parsed) = serde_json::from_slice::<Value>(&req.body) else {
                let _ = write_http_json(&mut stream, 400, &json!({ "refused": "body" })).await;
                return;
            };
            let (Some(organ_dir), Some(organ_id), Some(publisher), Some(tenant), Some(service)) = (
                parsed.get("organ_dir").and_then(Value::as_str),
                parsed.get("organ_id").and_then(Value::as_str),
                parsed.get("publisher").and_then(Value::as_str),
                parsed.get("tenant").and_then(Value::as_str),
                parsed.get("service").and_then(Value::as_str),
            ) else {
                let _ = write_http_json(&mut stream, 400, &json!({ "refused": "body" })).await;
                return;
            };
            let caps_vec: Vec<String> = parsed
                .get("capabilities")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
                .unwrap_or_default();
            let caps = alex_organ::lifecycle::CoeffectSnapshot::from_iter(caps_vec);
            let atts: std::collections::BTreeMap<String, alex_mount_abi::NativeToolAttestationRecord> =
                parsed
                    .get("attestations")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();
            match daemon
                .mount_registry
                .mount_verified_organ_dir(
                    Path::new(organ_dir),
                    organ_id,
                    publisher,
                    tenant,
                    service,
                    &caps,
                    atts,
                    &crate::mount::MountLaunchConfig::default(),
                )
                .await
            {
                Ok(gen_id) => {
                    let _ = write_http_json(&mut stream, 200, &json!({ "ok": true, "generation": gen_id })).await;
                }
                Err(e) => {
                    let _ = write_http_json(&mut stream, 400, &json!({ "error": format!("{e:#}") })).await;
                }
            }
        }
        #[cfg(feature = "mounts")]
        ("POST", "/v1/mounts/drain") => {
            let Ok(parsed) = serde_json::from_slice::<Value>(&req.body) else {
                let _ = write_http_json(&mut stream, 400, &json!({ "refused": "body" })).await;
                return;
            };
            let Some(id) = parsed.get("id").and_then(Value::as_str) else {
                let _ = write_http_json(&mut stream, 400, &json!({ "refused": "body" })).await;
                return;
            };
            match daemon.mount_registry.drain_mount(id).await {
                Ok(()) => {
                    let _ = write_http_json(&mut stream, 200, &json!({ "ok": true, "drained": id })).await;
                }
                Err(e) => {
                    let _ = write_http_json(&mut stream, 404, &json!({ "error": format!("{e:#}") })).await;
                }
            }
        }
        #[cfg(feature = "mounts")]
        ("POST", "/v1/mounts/unmount") => {
            let Ok(parsed) = serde_json::from_slice::<Value>(&req.body) else {
                let _ = write_http_json(&mut stream, 400, &json!({ "refused": "body" })).await;
                return;
            };
            let Some(id) = parsed.get("id").and_then(Value::as_str) else {
                let _ = write_http_json(&mut stream, 400, &json!({ "refused": "body" })).await;
                return;
            };
            match daemon.mount_registry.unmount(id).await {
                Ok(()) => {
                    let _ = write_http_json(&mut stream, 200, &json!({ "ok": true, "unmounted": id })).await;
                }
                Err(e) => {
                    let _ = write_http_json(&mut stream, 404, &json!({ "error": format!("{e:#}") })).await;
                }
            }
        }
        _ => {
            #[cfg(feature = "mounts")]
            {
                let query = req.path.split_once('?').map(|(_, q)| q.to_string());
                match daemon
                    .mount_registry
                    .dispatch_webhook_checked(&req.method, path, query, req.headers.clone(), &req.body, true)
                    .await
                {
                    Ok(Some(resp)) => {
                        let _ = write_http_json(&mut stream, resp.status, &resp.body).await;
                        return;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        let _ = write_http_json(&mut stream, 502, &json!({ "error": format!("{e:#}") })).await;
                        return;
                    }
                }
            }
            let _ = write_http_json(
                &mut stream,
                404,
                &json!({ "refused": "not_found", "error": { "message": format!("Unknown route: {} {}", req.method, path), "type": "invalid_request_error", "code": "not_found" } }),
            )
            .await;
        }
    }
}

fn extract_openai_text(val: &Value) -> String {
    if let Some(s) = val.as_str() {
        return s.to_string();
    }
    if let Some(arr) = val.as_array() {
        let mut out = String::new();
        for item in arr {
            if let Some(text) = item.get("text").and_then(Value::as_str) {
                if !out.is_empty() {
                    out.push('\n');
                }
                out.push_str(text);
            }
        }
        return out;
    }
    String::new()
}

fn parse_openai_messages(val: &Value) -> Option<Vec<ChatMessage>> {
    let arr = val.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let role = item.get("role").and_then(Value::as_str).unwrap_or("user");
        match role {
            "system" | "developer" => {
                let text = item.get("content").map(extract_openai_text).unwrap_or_default();
                if !text.is_empty() {
                    out.push(ChatMessage::System(text));
                }
            }
            "assistant" => {
                let text = item.get("content").map(extract_openai_text).unwrap_or_default();
                let rc = item.get("reasoning_content").and_then(Value::as_str).map(str::to_string);
                out.push(ChatMessage::Assistant {
                    content: if text.is_empty() { None } else { Some(text) },
                    reasoning_content: rc,
                    tool_calls: vec![],
                });
            }
            _ => {
                let parts = item.get("content").map(parse_openai_content_parts).unwrap_or_default();
                if parts.is_empty() {
                    let text = item.get("content").map(extract_openai_text).unwrap_or_default();
                    out.push(ChatMessage::user_text(text));
                } else {
                    out.push(ChatMessage::user_parts(parts));
                }
            }
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

fn openai_usage_json(u: &TokenUsage) -> Value {
    let total = u.prompt_tokens.saturating_add(u.completion_tokens);
    let mut obj = json!({
        "prompt_tokens": u.prompt_tokens,
        "completion_tokens": u.completion_tokens,
        "total_tokens": total,
        "completion_tokens_details": { "reasoning_tokens": u.reasoning_tokens },
    });
    if u.cached_tokens_reported {
        obj["prompt_tokens_details"] = json!({ "cached_tokens": u.cached_tokens });
    }
    obj
}

fn responses_usage_json(u: &TokenUsage) -> Value {
    let total = u.prompt_tokens.saturating_add(u.completion_tokens);
    let mut obj = json!({
        "input_tokens": u.prompt_tokens,
        "output_tokens": u.completion_tokens,
        "total_tokens": total,
        "output_tokens_details": { "reasoning_tokens": u.reasoning_tokens },
    });
    if u.cached_tokens_reported {
        obj["input_tokens_details"] = json!({ "cached_tokens": u.cached_tokens });
    }
    obj
}

/// Strictly percent-decode a single HTTP path segment (`%XX` only, never `+` -> space),
/// rejecting path separators (`/` / `\`), NUL bytes, or malformed escape sequences.
fn decode_path_segment(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > 256 {
        return None;
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            let b = ((hi << 4) | lo) as u8;
            if b == 0 || b == b'/' || b == b'\\' {
                return None;
            }
            out.push(b);
            i += 3;
        } else {
            if bytes[i] == 0 || bytes[i] == b'/' || bytes[i] == b'\\' {
                return None;
            }
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

enum SupervisionIngressOutcome {
    None,
    Proceed { conv_id: String, want_stream: bool },
    Paused { conv_id: String, want_stream: bool },
    Unavailable,
}

async fn evaluate_supervision_ingress(
    daemon: &Arc<Daemon>,
    req: &ParsedHttpRequest,
) -> SupervisionIngressOutcome {
    let Ok(body) = serde_json::from_slice::<Value>(&req.body) else {
        return SupervisionIngressOutcome::None;
    };
    let supervised_conv_id: Option<String> = req
        .x_alex_conversation_id
        .clone()
        .or_else(|| {
            body.get("conversation_id")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .or_else(|| {
            body.pointer("/metadata/conversation_id")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s != "mother" && crate::supervision::is_valid_conversation_id(s));

    let Some(conv_id) = supervised_conv_id else {
        return SupervisionIngressOutcome::None;
    };
    let want_stream = body.get("stream").and_then(Value::as_bool).unwrap_or(false);
    let last_user_text = body
        .get("messages")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .rev()
                .find(|item| {
                    item.get("role")
                        .and_then(Value::as_str)
                        .unwrap_or("user")
                        == "user"
                })
                .and_then(|item| item.get("content"))
                .map(extract_openai_text)
        })
        .or_else(|| match body.get("input") {
            Some(Value::String(s)) => Some(s.clone()),
            Some(Value::Array(arr)) => arr
                .iter()
                .rev()
                .find(|item| {
                    item.get("role")
                        .and_then(Value::as_str)
                        .unwrap_or("user")
                        == "user"
                })
                .and_then(|item| item.get("content"))
                .map(extract_openai_text),
            _ => None,
        })
        .unwrap_or_default();
    let ch = req
        .x_alex_channel_id
        .as_deref()
        .or_else(|| body.pointer("/metadata/channel_id").and_then(Value::as_str))
        .unwrap_or("web");
    let label = req
        .x_alex_customer_label
        .as_deref()
        .or_else(|| body.pointer("/metadata/customer_label").and_then(Value::as_str))
        .unwrap_or(conv_id.as_str());

    match daemon
        .supervision
        .record_customer_message(&conv_id, ch, label, &last_user_text)
        .await
    {
        Ok((_summary, true)) => SupervisionIngressOutcome::Paused { conv_id, want_stream },
        Ok((_summary, false)) => SupervisionIngressOutcome::Proceed { conv_id, want_stream },
        Err(_) => SupervisionIngressOutcome::Unavailable,
    }
}

async fn write_supervision_paused_response<S>(stream: &mut S, conv_id: &str, want_stream: bool)
where
    S: AsyncWrite + Unpin,
{
    let created = utc_ms() / 1000;
    let paused_id = format!("chatcmpl-paused-{}", uuid::Uuid::new_v4().simple());
    if want_stream {
        let headers = "HTTP/1.1 202 Accepted\r\nContent-Type: text/event-stream\r\nX-Alex-Ai-Paused: true\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
        let _ = stream.write_all(headers.as_bytes()).await;
        let _ = stream.write_all(b"data: [DONE]\n\n").await;
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
    } else {
        let out = json!({
            "id": paused_id,
            "object": "chat.completion",
            "created": created,
            "model": "paused",
            "ai_paused": true,
            "conversation_id": conv_id,
            "choices": [],
        });
        let _ = write_http_json_with_headers(stream, 202, &[("X-Alex-Ai-Paused", "true")], &out).await;
    }
}

async fn write_supervision_unavailable_response<S>(stream: &mut S)
where
    S: AsyncWrite + Unpin,
{
    let _ = write_http_json_with_headers(
        stream,
        503,
        &[("Retry-After", "1")],
        &json!({
            "error": {
                "message": "Supervision message ingestion is temporarily unavailable; please retry.",
                "type": "service_unavailable",
                "code": "supervision_ingestion_unavailable",
            }
        }),
    )
    .await;
}

async fn handle_chat_completions<S>(
    daemon: Arc<Daemon>,
    raw_body: &[u8],
    caller_scope: SessionScope,
    supervised_conv_id: Option<String>,
    stream: &mut S,
)
where
    S: AsyncWrite + Unpin,
{
    let Ok(body) = serde_json::from_slice::<Value>(raw_body) else {
        let _ = write_http_json(
            stream,
            400,
            &json!({ "error": { "message": "Invalid JSON body", "type": "invalid_request_error", "code": "invalid_json" } }),
        )
        .await;
        return;
    };
    let Some(messages) = body.get("messages").and_then(parse_openai_messages) else {
        let _ = write_http_json(
            stream,
            400,
            &json!({ "error": { "message": "`messages` must be a non-empty array", "type": "invalid_request_error", "code": "missing_messages" } }),
        )
        .await;
        return;
    };
    let model_override = body.get("model").and_then(Value::as_str);
    let effort_override = body
        .get("reasoning_effort")
        .and_then(Value::as_str)
        .or_else(|| body.get("reasoning").and_then(|r| r.get("effort")).and_then(Value::as_str));
    let max_tokens_override = body
        .get("max_completion_tokens")
        .or_else(|| body.get("max_tokens"))
        .and_then(Value::as_u64)
        .map(|n| n as u32);
    let want_stream = body.get("stream").and_then(Value::as_bool).unwrap_or(false);
    let persist = body.get("session").and_then(Value::as_str).is_some_and(|s| !s.is_empty());

    // Atomically register our cancellation handle BEFORE spawning `run_turn_loop` so any
    // concurrent or mid-generation human takeover immediately cancels this turn!
    let (active_turn_reg, external_cancel) = if let Some(ref conv_id) = supervised_conv_id {
        let (tx, rx) = watch::channel(false);
        let Some(reg_id) = daemon.supervision.register_active_turn(conv_id, tx.clone()).await
        else {
            write_supervision_paused_response(stream, conv_id, want_stream).await;
            return;
        };
        (Some((conv_id.clone(), reg_id)), Some((tx, rx)))
    } else {
        (None, None)
    };

    let turn_start = daemon
        .start_openai_turn(
            model_override,
            effort_override,
            max_tokens_override,
            messages,
            persist,
            caller_scope,
            external_cancel,
        )
        .await;

    let (response_id, model, mut live_rx, cancel_tx) = match turn_start {
        Ok(x) => x,
        Err((code, reason)) => {
            if let Some((ref conv_id, reg_id)) = active_turn_reg {
                daemon.supervision.unregister_active_turn(conv_id, reg_id).await;
            }
            let _ = write_http_json(
                stream,
                code,
                &json!({ "error": { "message": reason, "type": "api_error", "code": reason } }),
            )
            .await;
            return;
        }
    };

    let cmpl_id = format!("chatcmpl-{response_id}");
    let created = utc_ms() / 1000;
    let mut cancel_watch = cancel_tx.subscribe();

    if want_stream {
        let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
        let emit_ordinary_cancelled_chat_sse = |cmpl_id: &str, created: u64, model: &str| {
            json!({
                "id": cmpl_id,
                "object": "chat.completion.chunk",
                "created": created,
                "model": model,
                "choices": [{ "index": 0, "delta": {}, "finish_reason": "cancelled" }],
            })
        };
        if *cancel_watch.borrow() {
            if let Some((ref conv_id, reg_id)) = active_turn_reg
                && daemon.supervision.is_ai_paused(conv_id).await
            {
                write_supervision_paused_response(stream, conv_id, true).await;
                daemon.supervision.unregister_active_turn(conv_id, reg_id).await;
                return;
            }
            let final_chunk = emit_ordinary_cancelled_chat_sse(&cmpl_id, created, &model);
            let _ = stream.write_all(headers.as_bytes()).await;
            let _ = write_sse_data(stream, &final_chunk).await;
            let _ = stream.write_all(b"data: [DONE]\n\n").await;
            let _ = stream.flush().await;
            let _ = stream.shutdown().await;
            if let Some((ref conv_id, reg_id)) = active_turn_reg {
                daemon.supervision.unregister_active_turn(conv_id, reg_id).await;
            }
            return;
        }
        // Barrier placed AFTER pre-check, immediately before `write_all_cancellable_status(headers)`
        // so tests deterministically exercise `CancelledBeforeBytes` with zero race window!
        #[cfg(test)]
        {
            let barrier = daemon.pre_stream_header_barrier.lock().await.take();
            if let Some((entered_tx, mut release_rx)) = barrier {
                let _ = entered_tx.send(true);
                while !*release_rx.borrow_and_update() {
                    if release_rx.changed().await.is_err() {
                        break;
                    }
                }
            }
        }
        match write_all_cancellable_status(
            stream,
            headers.as_bytes(),
            supervised_conv_id.as_ref().map(|_| &mut cancel_watch),
        )
        .await
        {
            Ok(CancellableWrite::Complete) => {}
            Ok(CancellableWrite::CancelledBeforeBytes) => {
                if let Some((ref conv_id, _)) = active_turn_reg
                    && daemon.supervision.is_ai_paused(conv_id).await
                {
                    write_supervision_paused_response(stream, conv_id, true).await;
                } else {
                    let final_chunk = emit_ordinary_cancelled_chat_sse(&cmpl_id, created, &model);
                    let _ = stream.write_all(headers.as_bytes()).await;
                    let _ = write_sse_data(stream, &final_chunk).await;
                    let _ = stream.write_all(b"data: [DONE]\n\n").await;
                    let _ = stream.flush().await;
                    let _ = stream.shutdown().await;
                }
                if let Some((ref conv_id, reg_id)) = active_turn_reg {
                    daemon.supervision.unregister_active_turn(conv_id, reg_id).await;
                }
                return;
            }
            Ok(CancellableWrite::CancelledMidWrite) | Err(_) => {
                let _ = cancel_tx.send(true);
                let _ = stream.shutdown().await;
                if let Some((ref conv_id, reg_id)) = active_turn_reg {
                    daemon.supervision.unregister_active_turn(conv_id, reg_id).await;
                }
                return;
            }
        }
        let mut sent_role = false;
        loop {
            let next_ev = if supervised_conv_id.is_some() {
                tokio::select! {
                    biased;
                    _ = wait_cancelled(&mut cancel_watch) => {
                        let final_chunk = json!({
                            "id": cmpl_id,
                            "object": "chat.completion.chunk",
                            "created": created,
                            "model": model,
                            "choices": [{ "index": 0, "delta": {}, "finish_reason": "cancelled" }],
                        });
                        let _ = write_sse_data(stream, &final_chunk).await;
                        let _ = stream.write_all(b"data: [DONE]\n\n").await;
                        let _ = stream.flush().await;
                        let _ = stream.shutdown().await;
                        break;
                    }
                    ev = live_rx.recv() => ev,
                }
            } else {
                live_rx.recv().await
            };
            let Some(ev) = next_ev else { break };
            match ev {
                LiveTurnEvent::ReasoningDelta(rc) => {
                    if supervised_conv_id.is_some() && *cancel_watch.borrow() {
                        let _ = stream.shutdown().await;
                        break;
                    }
                    let delta = if !sent_role {
                        sent_role = true;
                        json!({ "role": "assistant", "reasoning_content": rc })
                    } else {
                        json!({ "reasoning_content": rc })
                    };
                    let chunk = json!({
                        "id": cmpl_id,
                        "object": "chat.completion.chunk",
                        "created": created,
                        "model": model,
                        "choices": [{ "index": 0, "delta": delta, "finish_reason": Value::Null }],
                    });
                    let wrote = write_sse_data_cancellable(
                        stream,
                        &chunk,
                        supervised_conv_id.as_ref().map(|_| &mut cancel_watch),
                    )
                    .await
                    .unwrap_or(false);
                    if !wrote {
                        let _ = cancel_tx.send(true);
                        let _ = stream.shutdown().await;
                        break;
                    }
                }
                LiveTurnEvent::ContentDelta(text) => {
                    if supervised_conv_id.is_some() && *cancel_watch.borrow() {
                        let _ = stream.shutdown().await;
                        break;
                    }
                    let delta = if !sent_role {
                        sent_role = true;
                        json!({ "role": "assistant", "content": text })
                    } else {
                        json!({ "content": text })
                    };
                    let chunk = json!({
                        "id": cmpl_id,
                        "object": "chat.completion.chunk",
                        "created": created,
                        "model": model,
                        "choices": [{ "index": 0, "delta": delta, "finish_reason": Value::Null }],
                    });
                    let wrote = write_sse_data_cancellable(
                        stream,
                        &chunk,
                        supervised_conv_id.as_ref().map(|_| &mut cancel_watch),
                    )
                    .await
                    .unwrap_or(false);
                    if !wrote {
                        let _ = cancel_tx.send(true);
                        let _ = stream.shutdown().await;
                        break;
                    }
                }
                ev @ (LiveTurnEvent::ToolStarted { .. }
                | LiveTurnEvent::ToolFinished { .. }
                | LiveTurnEvent::ChildStarted { .. }
                | LiveTurnEvent::ChildDelta { .. }
                | LiveTurnEvent::ChildToolStarted { .. }
                | LiveTurnEvent::ChildToolFinished { .. }
                | LiveTurnEvent::ChildFinished { .. }) => {
                    if supervised_conv_id.is_some() && *cancel_watch.borrow() {
                        let _ = stream.shutdown().await;
                        break;
                    }
                    if let Some((_, alex_ev)) = ev.to_alex_event() {
                        let chunk = json!({
                            "id": cmpl_id,
                            "object": "chat.completion.chunk",
                            "created": created,
                            "model": model,
                            "choices": [{ "index": 0, "delta": {}, "finish_reason": Value::Null }],
                            "alex_event": alex_ev,
                        });
                        let wrote = write_sse_data_cancellable(
                            stream,
                            &chunk,
                            supervised_conv_id.as_ref().map(|_| &mut cancel_watch),
                        )
                        .await
                        .unwrap_or(false);
                        if !wrote {
                            let _ = cancel_tx.send(true);
                            let _ = stream.shutdown().await;
                            break;
                        }
                    }
                }
                LiveTurnEvent::Finished { status, content, usage, .. } => {
                    let mut cancelled_by_takeover = *cancel_watch.borrow();
                    if let Some(ref conv_id) = supervised_conv_id
                        && !cancelled_by_takeover
                    {
                        if status == ResponseStatus::Completed && !content.trim().is_empty() {
                            if let Err(crate::supervision::SupervisionError::Conflict { .. }) =
                                daemon
                                    .supervision
                                    .record_assistant_reply(conv_id, &content, Vec::new(), None)
                                    .await
                            {
                                cancelled_by_takeover = true;
                            }
                        } else if daemon.supervision.is_ai_paused(conv_id).await {
                            cancelled_by_takeover = true;
                        }
                    }
                    let finish_reason = if cancelled_by_takeover {
                        "cancelled"
                    } else {
                        match status {
                            ResponseStatus::Completed => "stop",
                            ResponseStatus::Cancelled => "cancelled",
                            ResponseStatus::Failed => "error",
                        }
                    };
                    let final_chunk = json!({
                        "id": cmpl_id,
                        "object": "chat.completion.chunk",
                        "created": created,
                        "model": model,
                        "choices": [{ "index": 0, "delta": {}, "finish_reason": finish_reason }],
                        "usage": openai_usage_json(&usage),
                    });
                    let wrote = write_sse_data_cancellable(
                        stream,
                        &final_chunk,
                        supervised_conv_id.as_ref().map(|_| &mut cancel_watch),
                    )
                    .await
                    .unwrap_or(false);
                    if wrote {
                        let _ = write_all_cancellable(
                            stream,
                            b"data: [DONE]\n\n",
                            supervised_conv_id.as_ref().map(|_| &mut cancel_watch),
                        )
                        .await;
                    }
                    let _ = stream.shutdown().await;
                    break;
                }
            }
        }
        if let Some((ref conv_id, reg_id)) = active_turn_reg {
            daemon.supervision.unregister_active_turn(conv_id, reg_id).await;
        }
        return;
    }

    // Non-streaming JSON response.
    loop {
        let next_ev = if supervised_conv_id.is_some() {
            tokio::select! {
                biased;
                _ = wait_cancelled(&mut cancel_watch) => {
                    if let Some(ref conv_id) = supervised_conv_id
                        && daemon.supervision.is_ai_paused(conv_id).await
                    {
                        write_supervision_paused_response(stream, conv_id, false).await;
                    } else {
                        // Ordinary cancellation (/cancel or supersession, NOT takeover):
                        // preserve the standard cancelled chat.completion contract.
                        let out = json!({
                            "id": cmpl_id,
                            "object": "chat.completion",
                            "created": created,
                            "model": model,
                            "choices": [{
                                "index": 0,
                                "message": { "role": "assistant", "content": "" },
                                "finish_reason": "cancelled",
                            }],
                            "usage": openai_usage_json(&TokenUsage::default()),
                        });
                        let _ = write_http_json(stream, 200, &out).await;
                    }
                    break;
                }
                ev = live_rx.recv() => ev,
            }
        } else {
            live_rx.recv().await
        };
        let Some(ev) = next_ev else { break };
        if let LiveTurnEvent::Finished { status, content, reasoning, usage, error } = ev {
            let mut paused_by_takeover = false;
            if let Some(ref conv_id) = supervised_conv_id {
                if daemon.supervision.is_ai_paused(conv_id).await {
                    paused_by_takeover = true;
                } else if !*cancel_watch.borrow()
                    && status == ResponseStatus::Completed
                    && !content.trim().is_empty()
                    && let Err(crate::supervision::SupervisionError::Conflict { .. }) = daemon
                        .supervision
                        .record_assistant_reply(conv_id, &content, Vec::new(), None)
                        .await
                {
                    paused_by_takeover = true;
                }
                if paused_by_takeover {
                    // Takeover committed right before/during completion (even on Failed turns):
                    // NEVER leak late AI output — return paused `202` with empty choices!
                    write_supervision_paused_response(stream, conv_id, false).await;
                    break;
                }
            }
            let cancelled = *cancel_watch.borrow() || status == ResponseStatus::Cancelled;
            if !cancelled && status == ResponseStatus::Failed {
                let _ = write_http_json_cancellable(
                    stream,
                    502,
                    &json!({ "error": { "message": error.unwrap_or_else(|| "turn failed".into()), "type": "api_error", "code": "turn_failed" } }),
                    supervised_conv_id.as_ref().map(|_| &mut cancel_watch),
                )
                .await;
                break;
            }
            let finish_reason = if cancelled { "cancelled" } else { "stop" };
            let mut msg = json!({
                "role": "assistant",
                "content": if cancelled { String::new() } else { content },
            });
            if !reasoning.is_empty() && !cancelled {
                msg["reasoning_content"] = json!(reasoning);
            }
            let out = json!({
                "id": cmpl_id,
                "object": "chat.completion",
                "created": created,
                "model": model,
                "choices": [{ "index": 0, "message": msg, "finish_reason": finish_reason }],
                "usage": openai_usage_json(&usage),
            });
            let _ = write_http_json_cancellable(
                stream,
                200,
                &out,
                supervised_conv_id.as_ref().map(|_| &mut cancel_watch),
            )
            .await;
            break;
        }
    }
    if let Some((ref conv_id, reg_id)) = active_turn_reg {
        daemon.supervision.unregister_active_turn(conv_id, reg_id).await;
    }
}

async fn handle_responses<S>(
    daemon: Arc<Daemon>,
    raw_body: &[u8],
    caller_scope: SessionScope,
    supervised_conv_id: Option<String>,
    stream: &mut S,
)
where
    S: AsyncWrite + Unpin,
{
    let Ok(body) = serde_json::from_slice::<Value>(raw_body) else {
        let _ = write_http_json(
            stream,
            400,
            &json!({ "error": { "message": "Invalid JSON body", "type": "invalid_request_error", "code": "invalid_json" } }),
        )
        .await;
        return;
    };
    let mut messages = Vec::new();
    if let Some(instr) = body.get("instructions").and_then(Value::as_str)
        && !instr.trim().is_empty()
    {
        messages.push(ChatMessage::System(instr.to_string()));
    }
    match body.get("input") {
        Some(Value::String(s)) if !s.trim().is_empty() => {
            messages.push(ChatMessage::user_text(s.clone()));
        }
        Some(arr @ Value::Array(_)) => {
            if let Some(parsed) = parse_openai_messages(arr) {
                messages.extend(parsed);
            }
        }
        _ => {}
    }
    if messages.is_empty() {
        let _ = write_http_json(
            stream,
            400,
            &json!({ "error": { "message": "`input` is required (string or message array)", "type": "invalid_request_error", "code": "missing_input" } }),
        )
        .await;
        return;
    }

    let model_override = body.get("model").and_then(Value::as_str);
    let effort_override = body
        .get("reasoning")
        .and_then(|r| r.get("effort"))
        .and_then(Value::as_str)
        .or_else(|| body.get("reasoning_effort").and_then(Value::as_str));
    let max_tokens_override = body
        .get("max_output_tokens")
        .and_then(Value::as_u64)
        .map(|n| n as u32);
    let want_stream = body.get("stream").and_then(Value::as_bool).unwrap_or(false);
    let persist = body.get("session").and_then(Value::as_str).is_some_and(|s| !s.is_empty());

    let (active_turn_reg, external_cancel) = if let Some(ref conv_id) = supervised_conv_id {
        let (tx, rx) = watch::channel(false);
        let Some(reg_id) = daemon.supervision.register_active_turn(conv_id, tx.clone()).await
        else {
            write_supervision_paused_response(stream, conv_id, want_stream).await;
            return;
        };
        (Some((conv_id.clone(), reg_id)), Some((tx, rx)))
    } else {
        (None, None)
    };

    let (response_id, model, mut live_rx, cancel_tx) = match daemon
        .start_openai_turn(
            model_override,
            effort_override,
            max_tokens_override,
            messages,
            persist,
            caller_scope,
            external_cancel,
        )
        .await
    {
        Ok(x) => x,
        Err((code, reason)) => {
            if let Some((ref conv_id, reg_id)) = active_turn_reg {
                daemon.supervision.unregister_active_turn(conv_id, reg_id).await;
            }
            let _ = write_http_json(
                stream,
                code,
                &json!({ "error": { "message": reason, "type": "api_error", "code": reason } }),
            )
            .await;
            return;
        }
    };

    let resp_id = format!("resp_{response_id}");
    let item_id = format!("msg_{response_id}");
    let created = utc_ms() / 1000;
    let mut cancel_watch = cancel_tx.subscribe();

    if want_stream {
        let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
        let emit_ordinary_cancelled_resp_sse = |resp_id: &str, item_id: &str, created: u64, model: &str| {
            let resp_obj = build_response_object(
                resp_id,
                item_id,
                created,
                model,
                "cancelled",
                "",
                "",
                &TokenUsage::default(),
                None,
            );
            json!({ "type": "response.completed", "response": resp_obj })
        };
        if *cancel_watch.borrow() {
            if let Some((ref conv_id, reg_id)) = active_turn_reg
                && daemon.supervision.is_ai_paused(conv_id).await
            {
                write_supervision_paused_response(stream, conv_id, true).await;
                daemon.supervision.unregister_active_turn(conv_id, reg_id).await;
                return;
            }
            let done_ev = emit_ordinary_cancelled_resp_sse(&resp_id, &item_id, created, &model);
            let _ = stream.write_all(headers.as_bytes()).await;
            let _ = write_sse_event(stream, "response.completed", &done_ev).await;
            let _ = stream.write_all(b"data: [DONE]\n\n").await;
            let _ = stream.flush().await;
            let _ = stream.shutdown().await;
            if let Some((ref conv_id, reg_id)) = active_turn_reg {
                daemon.supervision.unregister_active_turn(conv_id, reg_id).await;
            }
            return;
        }
        // Barrier placed AFTER pre-check, immediately before `write_all_cancellable_status(headers)`
        // so tests deterministically exercise `CancelledBeforeBytes` with zero race window!
        #[cfg(test)]
        {
            let barrier = daemon.pre_stream_header_barrier.lock().await.take();
            if let Some((entered_tx, mut release_rx)) = barrier {
                let _ = entered_tx.send(true);
                while !*release_rx.borrow_and_update() {
                    if release_rx.changed().await.is_err() {
                        break;
                    }
                }
            }
        }
        match write_all_cancellable_status(
            stream,
            headers.as_bytes(),
            supervised_conv_id.as_ref().map(|_| &mut cancel_watch),
        )
        .await
        {
            Ok(CancellableWrite::Complete) => {}
            Ok(CancellableWrite::CancelledBeforeBytes) => {
                if let Some((ref conv_id, _)) = active_turn_reg
                    && daemon.supervision.is_ai_paused(conv_id).await
                {
                    write_supervision_paused_response(stream, conv_id, true).await;
                } else {
                    let done_ev =
                        emit_ordinary_cancelled_resp_sse(&resp_id, &item_id, created, &model);
                    let _ = stream.write_all(headers.as_bytes()).await;
                    let _ = write_sse_event(stream, "response.completed", &done_ev).await;
                    let _ = stream.write_all(b"data: [DONE]\n\n").await;
                    let _ = stream.flush().await;
                    let _ = stream.shutdown().await;
                }
                if let Some((ref conv_id, reg_id)) = active_turn_reg {
                    daemon.supervision.unregister_active_turn(conv_id, reg_id).await;
                }
                return;
            }
            Ok(CancellableWrite::CancelledMidWrite) | Err(_) => {
                let _ = cancel_tx.send(true);
                let _ = stream.shutdown().await;
                if let Some((ref conv_id, reg_id)) = active_turn_reg {
                    daemon.supervision.unregister_active_turn(conv_id, reg_id).await;
                }
                return;
            }
        }
        let created_ev = json!({
            "type": "response.created",
            "response": { "id": resp_id, "object": "response", "created_at": created, "status": "in_progress", "model": model, "output": [] },
        });
        let created_ok = write_sse_event_cancellable(
            stream,
            "response.created",
            &created_ev,
            supervised_conv_id.as_ref().map(|_| &mut cancel_watch),
        )
        .await
        .unwrap_or(false);
        if !created_ok {
            let _ = cancel_tx.send(true);
            let _ = stream.shutdown().await;
            if let Some((ref conv_id, reg_id)) = active_turn_reg {
                daemon.supervision.unregister_active_turn(conv_id, reg_id).await;
            }
            return;
        }
        loop {
            let next_ev = if supervised_conv_id.is_some() {
                tokio::select! {
                    biased;
                    _ = wait_cancelled(&mut cancel_watch) => {
                        let resp_obj = build_response_object(&resp_id, &item_id, created, &model, "cancelled", "", "", &TokenUsage::default(), None);
                        let done_ev = json!({ "type": "response.completed", "response": resp_obj });
                        let _ = write_sse_event(stream, "response.completed", &done_ev).await;
                        let _ = stream.write_all(b"data: [DONE]\n\n").await;
                        let _ = stream.flush().await;
                        let _ = stream.shutdown().await;
                        break;
                    }
                    ev = live_rx.recv() => ev,
                }
            } else {
                live_rx.recv().await
            };
            let Some(ev) = next_ev else { break };
            match ev {
                LiveTurnEvent::ReasoningDelta(rc) => {
                    if supervised_conv_id.is_some() && *cancel_watch.borrow() {
                        let _ = stream.shutdown().await;
                        break;
                    }
                    let ev_json = json!({ "type": "response.reasoning_summary_text.delta", "item_id": item_id, "delta": rc });
                    let wrote = write_sse_event_cancellable(
                        stream,
                        "response.reasoning_summary_text.delta",
                        &ev_json,
                        supervised_conv_id.as_ref().map(|_| &mut cancel_watch),
                    )
                    .await
                    .unwrap_or(false);
                    if !wrote {
                        let _ = cancel_tx.send(true);
                        let _ = stream.shutdown().await;
                        break;
                    }
                }
                LiveTurnEvent::ContentDelta(text) => {
                    if supervised_conv_id.is_some() && *cancel_watch.borrow() {
                        let _ = stream.shutdown().await;
                        break;
                    }
                    let ev_json = json!({ "type": "response.output_text.delta", "item_id": item_id, "output_index": 0, "content_index": 0, "delta": text });
                    let wrote = write_sse_event_cancellable(
                        stream,
                        "response.output_text.delta",
                        &ev_json,
                        supervised_conv_id.as_ref().map(|_| &mut cancel_watch),
                    )
                    .await
                    .unwrap_or(false);
                    if !wrote {
                        let _ = cancel_tx.send(true);
                        let _ = stream.shutdown().await;
                        break;
                    }
                }
                ev @ (LiveTurnEvent::ToolStarted { .. }
                | LiveTurnEvent::ToolFinished { .. }
                | LiveTurnEvent::ChildStarted { .. }
                | LiveTurnEvent::ChildDelta { .. }
                | LiveTurnEvent::ChildToolStarted { .. }
                | LiveTurnEvent::ChildToolFinished { .. }
                | LiveTurnEvent::ChildFinished { .. }) => {
                    if supervised_conv_id.is_some() && *cancel_watch.borrow() {
                        let _ = stream.shutdown().await;
                        break;
                    }
                    if let Some((ev_name, mut ev_json)) = ev.to_alex_event() {
                        if let Some(obj) = ev_json.as_object_mut() {
                            obj.insert("type".to_string(), Value::String(ev_name.to_string()));
                            obj.insert("item_id".to_string(), Value::String(item_id.clone()));
                        }
                        let wrote = write_sse_event_cancellable(
                            stream,
                            ev_name,
                            &ev_json,
                            supervised_conv_id.as_ref().map(|_| &mut cancel_watch),
                        )
                        .await
                        .unwrap_or(false);
                        if !wrote {
                            let _ = cancel_tx.send(true);
                            let _ = stream.shutdown().await;
                            break;
                        }
                    }
                }
                LiveTurnEvent::Finished { status, content, reasoning, usage, error } => {
                    let mut cancelled_by_takeover = *cancel_watch.borrow();
                    if let Some(ref conv_id) = supervised_conv_id
                        && !cancelled_by_takeover
                    {
                        if status == ResponseStatus::Completed && !content.trim().is_empty() {
                            if let Err(crate::supervision::SupervisionError::Conflict { .. }) =
                                daemon
                                    .supervision
                                    .record_assistant_reply(conv_id, &content, Vec::new(), None)
                                    .await
                            {
                                cancelled_by_takeover = true;
                            }
                        } else if daemon.supervision.is_ai_paused(conv_id).await {
                            cancelled_by_takeover = true;
                        }
                    }
                    let suppressed = cancelled_by_takeover || status == ResponseStatus::Cancelled;
                    let status_str = if suppressed {
                        "cancelled"
                    } else {
                        match status {
                            ResponseStatus::Completed => "completed",
                            ResponseStatus::Cancelled => "cancelled",
                            ResponseStatus::Failed => "failed",
                        }
                    };
                    let out_content = if suppressed { "" } else { &content };
                    let out_reasoning = if suppressed { "" } else { &reasoning };
                    let out_error = if suppressed { None } else { error.as_deref() };
                    let resp_obj = build_response_object(&resp_id, &item_id, created, &model, status_str, out_content, out_reasoning, &usage, out_error);
                    let done_type = if !suppressed && status == ResponseStatus::Failed { "response.failed" } else { "response.completed" };
                    let done_ev = json!({ "type": done_type, "response": resp_obj });
                    let wrote = write_sse_event_cancellable(
                        stream,
                        done_type,
                        &done_ev,
                        supervised_conv_id.as_ref().map(|_| &mut cancel_watch),
                    )
                    .await
                    .unwrap_or(false);
                    if wrote {
                        let _ = write_all_cancellable(
                            stream,
                            b"data: [DONE]\n\n",
                            supervised_conv_id.as_ref().map(|_| &mut cancel_watch),
                        )
                        .await;
                    }
                    let _ = stream.shutdown().await;
                    break;
                }
            }
        }
        if let Some((ref conv_id, reg_id)) = active_turn_reg {
            daemon.supervision.unregister_active_turn(conv_id, reg_id).await;
        }
        return;
    }

    loop {
        let next_ev = if supervised_conv_id.is_some() {
            tokio::select! {
                biased;
                _ = wait_cancelled(&mut cancel_watch) => {
                    if let Some(ref conv_id) = supervised_conv_id
                        && daemon.supervision.is_ai_paused(conv_id).await
                    {
                        write_supervision_paused_response(stream, conv_id, false).await;
                    } else {
                        // Ordinary cancellation (/cancel or supersession, NOT takeover):
                        // preserve the standard cancelled Responses API contract.
                        let resp_obj = build_response_object(
                            &resp_id,
                            &item_id,
                            created,
                            &model,
                            "cancelled",
                            "",
                            "",
                            &TokenUsage::default(),
                            None,
                        );
                        let _ = write_http_json(stream, 200, &resp_obj).await;
                    }
                    break;
                }
                ev = live_rx.recv() => ev,
            }
        } else {
            live_rx.recv().await
        };
        let Some(ev) = next_ev else { break };
        if let LiveTurnEvent::Finished { status, content, reasoning, usage, error } = ev {
            #[cfg(test)]
            if status == ResponseStatus::Failed {
                let barrier = daemon.pre_nonstream_finish_barrier.lock().await.take();
                if let Some((entered_tx, mut release_rx)) = barrier {
                    let _ = entered_tx.send(true);
                    while !*release_rx.borrow_and_update() {
                        if release_rx.changed().await.is_err() {
                            break;
                        }
                    }
                }
            }
            let mut paused_by_takeover = false;
            if let Some(ref conv_id) = supervised_conv_id {
                if daemon.supervision.is_ai_paused(conv_id).await {
                    paused_by_takeover = true;
                } else if !*cancel_watch.borrow()
                    && status == ResponseStatus::Completed
                    && !content.trim().is_empty()
                    && let Err(crate::supervision::SupervisionError::Conflict { .. }) = daemon
                        .supervision
                        .record_assistant_reply(conv_id, &content, Vec::new(), None)
                        .await
                {
                    paused_by_takeover = true;
                }
                if paused_by_takeover {
                    // Suppress accumulated content/reasoning for EVERY takeover-paused turn,
                    // regardless of terminal status (Completed, Cancelled, or Failed)!
                    write_supervision_paused_response(stream, conv_id, false).await;
                    break;
                }
            }
            let suppressed = *cancel_watch.borrow() || status == ResponseStatus::Cancelled;
            let status_str = if suppressed {
                "cancelled"
            } else {
                match status {
                    ResponseStatus::Completed => "completed",
                    ResponseStatus::Cancelled => "cancelled",
                    ResponseStatus::Failed => "failed",
                }
            };
            let code = if !suppressed && status == ResponseStatus::Failed { 502 } else { 200 };
            let out_content = if suppressed { "" } else { &content };
            let out_reasoning = if suppressed { "" } else { &reasoning };
            let out_error = if suppressed { None } else { error.as_deref() };
            let resp_obj = build_response_object(&resp_id, &item_id, created, &model, status_str, out_content, out_reasoning, &usage, out_error);
            let _ = write_http_json_cancellable(
                stream,
                code,
                &resp_obj,
                supervised_conv_id.as_ref().map(|_| &mut cancel_watch),
            )
            .await;
            break;
        }
    }
    if let Some((ref conv_id, reg_id)) = active_turn_reg {
        daemon.supervision.unregister_active_turn(conv_id, reg_id).await;
    }
}

#[allow(clippy::too_many_arguments)]
fn build_response_object(
    resp_id: &str,
    item_id: &str,
    created: u64,
    model: &str,
    status: &str,
    content: &str,
    reasoning: &str,
    usage: &TokenUsage,
    error: Option<&str>,
) -> Value {
    let mut output = Vec::new();
    if !reasoning.is_empty() {
        output.push(json!({
            "id": format!("rs_{resp_id}"),
            "type": "reasoning",
            "summary": [{ "type": "summary_text", "text": reasoning }],
        }));
    }
    output.push(json!({
        "id": item_id,
        "type": "message",
        "status": status,
        "role": "assistant",
        "content": [{ "type": "output_text", "text": content, "annotations": [] }],
    }));
    json!({
        "id": resp_id,
        "object": "response",
        "created_at": created,
        "status": status,
        "error": error.map(|m| json!({ "message": m, "code": "turn_failed" })),
        "model": model,
        "output": output,
        "output_text": content,
        "usage": responses_usage_json(usage),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CancellableWrite {
    Complete,
    CancelledBeforeBytes,
    CancelledMidWrite,
}

async fn write_all_cancellable_status<S: AsyncWrite + Unpin>(
    stream: &mut S,
    bytes: &[u8],
    cancel_watch: Option<&mut watch::Receiver<bool>>,
) -> Result<CancellableWrite> {
    match cancel_watch {
        Some(rx) => {
            let mut written = 0usize;
            while written < bytes.len() {
                if *rx.borrow() {
                    return Ok(if written == 0 {
                        CancellableWrite::CancelledBeforeBytes
                    } else {
                        CancellableWrite::CancelledMidWrite
                    });
                }
                tokio::select! {
                    biased;
                    _ = wait_cancelled(rx) => {
                        return Ok(if written == 0 {
                            CancellableWrite::CancelledBeforeBytes
                        } else {
                            CancellableWrite::CancelledMidWrite
                        });
                    }
                    res = stream.write(&bytes[written..]) => {
                        let n = res?;
                        if n == 0 {
                            return Err(anyhow::anyhow!("unexpected EOF while writing response"));
                        }
                        written += n;
                    }
                }
            }
            if *rx.borrow() {
                return Ok(if written == 0 {
                    CancellableWrite::CancelledBeforeBytes
                } else {
                    CancellableWrite::CancelledMidWrite
                });
            }
            tokio::select! {
                biased;
                _ = wait_cancelled(rx) => Ok(if written == 0 {
                    CancellableWrite::CancelledBeforeBytes
                } else {
                    CancellableWrite::CancelledMidWrite
                }),
                res = stream.flush() => {
                    res?;
                    Ok(CancellableWrite::Complete)
                }
            }
        }
        None => {
            stream.write_all(bytes).await?;
            stream.flush().await?;
            Ok(CancellableWrite::Complete)
        }
    }
}

async fn write_all_cancellable<S: AsyncWrite + Unpin>(
    stream: &mut S,
    bytes: &[u8],
    cancel_watch: Option<&mut watch::Receiver<bool>>,
) -> Result<bool> {
    Ok(write_all_cancellable_status(stream, bytes, cancel_watch).await? == CancellableWrite::Complete)
}

async fn write_sse_data<S: AsyncWrite + Unpin>(stream: &mut S, payload: &Value) -> Result<()> {
    let line = format!("data: {}\n\n", serde_json::to_string(payload)?);
    stream.write_all(line.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

async fn write_sse_data_cancellable<S: AsyncWrite + Unpin>(
    stream: &mut S,
    payload: &Value,
    cancel_watch: Option<&mut watch::Receiver<bool>>,
) -> Result<bool> {
    let line = format!("data: {}\n\n", serde_json::to_string(payload)?);
    write_all_cancellable(stream, line.as_bytes(), cancel_watch).await
}

async fn write_sse_event<S: AsyncWrite + Unpin>(stream: &mut S, event: &str, payload: &Value) -> Result<()> {
    let frame = format!("event: {event}\ndata: {}\n\n", serde_json::to_string(payload)?);
    stream.write_all(frame.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

async fn write_sse_event_cancellable<S: AsyncWrite + Unpin>(
    stream: &mut S,
    event: &str,
    payload: &Value,
    cancel_watch: Option<&mut watch::Receiver<bool>>,
) -> Result<bool> {
    let frame = format!("event: {event}\ndata: {}\n\n", serde_json::to_string(payload)?);
    write_all_cancellable(stream, frame.as_bytes(), cancel_watch).await
}

async fn write_http_json_cancellable<S: AsyncWrite + Unpin>(
    stream: &mut S,
    code: u16,
    body: &Value,
    cancel_watch: Option<&mut watch::Receiver<bool>>,
) -> Result<bool> {
    let reason = http_reason_phrase(code);
    let payload = serde_json::to_vec(body)?;
    let header = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    let mut buf = Vec::with_capacity(header.len() + payload.len());
    buf.extend_from_slice(header.as_bytes());
    buf.extend_from_slice(&payload);
    let wrote = write_all_cancellable(stream, &buf, cancel_watch).await?;
    let _ = stream.shutdown().await;
    Ok(wrote)
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    authorization: Option<String>,
    x_api_key: Option<String>,
    person_key: Option<String>,
    cookie: Option<String>,
    host: Option<String>,
    accept: Option<String>,
    origin: Option<String>,
    x_forwarded_proto: Option<String>,
    sec_fetch_site: Option<String>,
    x_alex_csrf: Option<String>,
    x_alex_caller_role: Option<String>,
    x_alex_conversation_id: Option<String>,
    x_alex_channel_id: Option<String>,
    x_alex_customer_label: Option<String>,
    upgrade: Option<String>,
    sec_websocket_key: Option<String>,
    headers: std::collections::BTreeMap<String, String>,
    body: Vec<u8>,
}

async fn read_http_request<S: AsyncRead + Unpin>(stream: &mut S) -> std::result::Result<ParsedHttpRequest, (u16, &'static str)> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_crlf_crlf(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err((400, "request"));
        }
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
            .await
            .map_err(|_| (400, "request"))?
            .map_err(|_| (400, "request"))?;
        if n == 0 {
            return Err((400, "request"));
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let head = std::str::from_utf8(&buf[..header_end]).map_err(|_| (400, "request"))?;
    let mut lines = head.split("\r\n");
    let req_line = lines.next().ok_or((400, "request"))?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().ok_or((400, "request"))?.to_string();
    let path = parts.next().ok_or((400, "request"))?.to_string();

    let mut content_length: Option<usize> = None;
    let mut authorization: Option<String> = None;
    let mut x_api_key: Option<String> = None;
    let mut person_key: Option<String> = None;
    let mut seen_person_key = false;
    let mut cookie: Option<String> = None;
    let mut host: Option<String> = None;
    let mut accept: Option<String> = None;
    let mut origin: Option<String> = None;
    let mut x_forwarded_proto: Option<String> = None;
    let mut sec_fetch_site: Option<String> = None;
    let mut x_alex_csrf: Option<String> = None;
    let mut x_alex_caller_role: Option<String> = None;
    let mut x_alex_conversation_id: Option<String> = None;
    let mut x_alex_channel_id: Option<String> = None;
    let mut x_alex_customer_label: Option<String> = None;
    let mut upgrade: Option<String> = None;
    let mut sec_websocket_key: Option<String> = None;
    let mut headers = std::collections::BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "transfer-encoding" => return Err((400, "transfer_encoding")),
                "content-length" => {
                    if content_length.is_some() {
                        return Err((400, "duplicate_header"));
                    }
                    let parsed: usize = val.parse().map_err(|_| (400, "request"))?;
                    if parsed > MAX_HTTP_BODY_BYTES {
                        return Err((400, "body"));
                    }
                    content_length = Some(parsed);
                }
                "authorization" => {
                    if authorization.is_some() {
                        return Err((400, "duplicate_header"));
                    }
                    authorization = Some(val.to_string());
                }
                "x-api-key" => {
                    if x_api_key.is_some() {
                        return Err((400, "duplicate_header"));
                    }
                    x_api_key = Some(val.to_string());
                }
                "x-alex-person-key" => {
                    if seen_person_key {
                        return Err((400, "duplicate_header"));
                    }
                    seen_person_key = true;
                    if !val.is_empty() {
                        person_key = Some(val.to_string());
                    }
                }
                "cookie" if !val.is_empty() => match cookie.as_mut() {
                    Some(existing) => {
                        existing.push_str("; ");
                        existing.push_str(val);
                    }
                    None => cookie = Some(val.to_string()),
                },
                "host" => {
                    if host.is_some() {
                        return Err((400, "duplicate_header"));
                    }
                    host = Some(val.to_string());
                }
                "accept" if !val.is_empty() => {
                    match accept.as_mut() {
                        Some(existing) => {
                            existing.push_str(", ");
                            existing.push_str(val);
                        }
                        None => accept = Some(val.to_string()),
                    }
                    headers
                        .entry(key)
                        .and_modify(|existing: &mut String| {
                            existing.push_str(", ");
                            existing.push_str(val);
                        })
                        .or_insert_with(|| val.to_string());
                }
                "origin" => {
                    if origin.is_some() {
                        return Err((400, "duplicate_header"));
                    }
                    origin = Some(val.to_string());
                }
                "x-forwarded-proto" => {
                    if x_forwarded_proto.is_some() {
                        return Err((400, "duplicate_header"));
                    }
                    x_forwarded_proto = Some(val.to_string());
                }
                "sec-fetch-site" => {
                    if sec_fetch_site.is_some() {
                        return Err((400, "duplicate_header"));
                    }
                    sec_fetch_site = Some(val.to_string());
                }
                "x-alex-csrf" => {
                    if x_alex_csrf.is_some() {
                        return Err((400, "duplicate_header"));
                    }
                    x_alex_csrf = Some(val.to_string());
                }
                "x-alex-caller-role" => {
                    if x_alex_caller_role.is_some() {
                        return Err((400, "duplicate_header"));
                    }
                    x_alex_caller_role = Some(val.to_string());
                }
                "x-alex-conversation-id" => {
                    if x_alex_conversation_id.is_some() {
                        return Err((400, "duplicate_header"));
                    }
                    x_alex_conversation_id = Some(val.to_string());
                }
                "x-alex-channel-id" => {
                    if x_alex_channel_id.is_some() {
                        return Err((400, "duplicate_header"));
                    }
                    x_alex_channel_id = Some(val.to_string());
                }
                "x-alex-customer-label" => {
                    if x_alex_customer_label.is_some() {
                        return Err((400, "duplicate_header"));
                    }
                    x_alex_customer_label = Some(val.to_string());
                }
                "upgrade" => {
                    if upgrade.is_some() {
                        return Err((400, "duplicate_header"));
                    }
                    upgrade = Some(val.to_string());
                }
                "sec-websocket-key" => {
                    if sec_websocket_key.is_some() {
                        return Err((400, "duplicate_header"));
                    }
                    sec_websocket_key = Some(val.to_string());
                }
                _ => {
                    if !key.is_empty() {
                        headers.insert(key, val.to_string());
                    }
                }
            }
        }
    }

    let content_length = content_length.unwrap_or(0);
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_length {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
            .await
            .map_err(|_| (400, "request"))?
            .map_err(|_| (400, "request"))?;
        if n == 0 {
            return Err((400, "request"));
        }
        body.extend_from_slice(&chunk[..n]);
        if body.len() > MAX_HTTP_BODY_BYTES {
            return Err((400, "body"));
        }
    }
    body.truncate(content_length);

    Ok(ParsedHttpRequest {
        method,
        path,
        authorization,
        x_api_key,
        person_key,
        cookie,
        host,
        accept,
        origin,
        x_forwarded_proto,
        sec_fetch_site,
        x_alex_csrf,
        x_alex_caller_role,
        x_alex_conversation_id,
        x_alex_channel_id,
        x_alex_customer_label,
        upgrade,
        sec_websocket_key,
        headers,
        body,
    })
}

fn http_reason_phrase(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Error",
    }
}

async fn write_http_json<S: AsyncWrite + Unpin>(stream: &mut S, code: u16, body: &Value) -> Result<()> {
    write_http_json_with_headers(stream, code, &[], body).await
}

async fn write_http_json_with_headers<S: AsyncWrite + Unpin>(
    stream: &mut S,
    code: u16,
    extra_headers: &[(&str, &str)],
    body: &Value,
) -> Result<()> {
    write_http_json_for_method(stream, code, extra_headers, body, false).await
}

async fn write_http_json_for_method<S: AsyncWrite + Unpin>(
    stream: &mut S,
    code: u16,
    extra_headers: &[(&str, &str)],
    body: &Value,
    head_only: bool,
) -> Result<()> {
    let reason = http_reason_phrase(code);
    let payload = serde_json::to_vec(body)?;
    let mut header = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n",
        payload.len()
    );
    for (k, v) in extra_headers {
        header.push_str(k);
        header.push_str(": ");
        header.push_str(v);
        header.push_str("\r\n");
    }
    header.push_str("\r\n");
    stream.write_all(header.as_bytes()).await?;
    if !head_only {
        stream.write_all(&payload).await?;
    }
    stream.shutdown().await?;
    Ok(())
}

async fn write_http_redirect<S: AsyncWrite + Unpin>(
    stream: &mut S,
    location: &str,
    extra_headers: &[(&str, &str)],
) -> Result<()> {
    anyhow::ensure!(
        !location.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0),
        "redirect Location must not contain CR/LF/NUL"
    );
    for (k, v) in extra_headers {
        anyhow::ensure!(
            !k.is_empty()
                && !k.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0 || b == b':')
                && !v.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0),
            "redirect header must not contain CR/LF/NUL"
        );
    }
    let mut header = format!(
        "HTTP/1.1 302 Found\r\nLocation: {location}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nContent-Length: 0\r\nConnection: close\r\n"
    );
    for (k, v) in extra_headers {
        header.push_str(k);
        header.push_str(": ");
        header.push_str(v);
        header.push_str("\r\n");
    }
    header.push_str("\r\n");
    stream.write_all(header.as_bytes()).await?;
    stream.shutdown().await?;
    Ok(())
}

async fn write_http_static<S: AsyncWrite + Unpin>(
    stream: &mut S,
    bytes: &[u8],
    content_type: &str,
    cache_control: &str,
    head_only: bool,
) -> Result<()> {
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nCache-Control: {cache_control}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    );
    stream.write_all(header.as_bytes()).await?;
    if !head_only {
        stream.write_all(bytes).await?;
    }
    stream.shutdown().await?;
    Ok(())
}

async fn write_http_vendor_static<S: AsyncWrite + Unpin>(
    stream: &mut S,
    bytes: &[u8],
    content_type: &str,
    cache_control: &str,
    head_only: bool,
) -> Result<()> {
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nCache-Control: {cache_control}\r\nAccess-Control-Allow-Origin: *\r\nCross-Origin-Resource-Policy: cross-origin\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    );
    stream.write_all(header.as_bytes()).await?;
    if !head_only {
        stream.write_all(bytes).await?;
    }
    stream.shutdown().await?;
    Ok(())
}

async fn write_plugin_http_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    resp: &PluginHttpResponse,
    head_only: bool,
) -> Result<()> {
    let reason = http_reason_phrase(resp.status);
    let mut header = format!("HTTP/1.1 {} {}\r\n", resp.status, reason);
    let mut has_cl = false;
    let mut has_conn = false;
    for (k, v) in &resp.headers {
        if k.eq_ignore_ascii_case("content-length") {
            has_cl = true;
        }
        if k.eq_ignore_ascii_case("connection") {
            has_conn = true;
        }
        header.push_str(k);
        header.push_str(": ");
        header.push_str(v);
        header.push_str("\r\n");
    }
    if !has_cl {
        header.push_str(&format!("Content-Length: {}\r\n", resp.body.len()));
    }
    if !has_conn {
        header.push_str("Connection: close\r\n");
    }
    header.push_str("\r\n");
    stream.write_all(header.as_bytes()).await?;
    if !head_only {
        stream.write_all(&resp.body).await?;
    }
    stream.shutdown().await?;
    Ok(())
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn resolve_evolution_dir(cfg: &DaemonConfig) -> PathBuf {
    if let Some(d) = &cfg.evolution_dir {
        return d.clone();
    }
    if cfg.data_dir.file_name().and_then(|s| s.to_str()) == Some("daemon")
        && let Some(parent) = cfg.data_dir.parent()
    {
        return parent.join("evolution");
    }
    cfg.data_dir.join("evolution")
}

fn sha256_prefixed(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(7 + 64);
    hex.push_str("sha256:");
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn compute_self_binary_sha256() -> String {
    if let Ok(exe) = std::env::current_exe()
        && let Ok(bytes) = std::fs::read(&exe)
    {
        return sha256_prefixed(&bytes);
    }
    sha256_prefixed(env!("CARGO_PKG_VERSION").as_bytes())
}

fn now_rfc3339_utc() -> String {
    let secs = utc_ms() / 1_000;
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn read_process_rss_mb() -> u64 {
    #[cfg(target_os = "linux")]
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:")
                && let Some(kb_str) = rest.split_whitespace().next()
                && let Ok(kb) = kb_str.parse::<u64>()
            {
                return kb / 1024;
            }
        }
    }
    0
}

fn collect_resource_snapshot(path: &Path) -> ResourceSnapshot {
    let mut disk_free_gb = 0.0f64;
    let mut inodes_free_pct = 100.0f64;
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        if let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) {
            let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
            if unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) } == 0 {
                let frsize = if stat.f_frsize > 0 {
                    stat.f_frsize as f64
                } else {
                    stat.f_bsize as f64
                };
                disk_free_gb = ((stat.f_bavail as f64) * frsize) / (1024.0 * 1024.0 * 1024.0);
                if stat.f_files > 0 {
                    inodes_free_pct =
                        (((stat.f_favail as f64) / (stat.f_files as f64)) * 100.0).clamp(0.0, 100.0);
                }
            }
        }
    }
    ResourceSnapshot {
        rss_mb: read_process_rss_mb(),
        disk_free_gb: (disk_free_gb * 100.0).round() / 100.0,
        inodes_free_pct: (inodes_free_pct * 100.0).round() / 100.0,
    }
}

impl Daemon {
    async fn build_healthz_v1(&self) -> (u16, HealthzReport) {
        let mut status = HealthStatus::Ok;
        let mut gen_id = "gen-0000".to_string();
        let mut gen_sha256 = self.binary_sha256.clone();
        let mut repo_commit = option_env!("ALEX_GIT_SHA")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(env!("CARGO_PKG_VERSION"))
            .to_string();

        let active_path = self.evolution_dir.join("active.json");
        if active_path.is_file() {
            match std::fs::read_to_string(&active_path)
                .ok()
                .and_then(|raw| serde_json::from_str::<EvolutionActive>(&raw).ok())
            {
                Some(active) if active.validate().is_ok() => {
                    gen_id = active.gen_id.clone();
                    gen_sha256 = active.gen_sha256.clone();
                    let gen_path = self.evolution_dir.join(format!("{}.json", active.gen_id));
                    match std::fs::read(&gen_path) {
                        Ok(bytes) if sha256_prefixed(&bytes) == active.gen_sha256 => {
                            if let Ok(gen_bundle) = serde_json::from_slice::<EvolutionGeneration>(&bytes)
                                && !gen_bundle.repo_commit.trim().is_empty()
                            {
                                repo_commit = gen_bundle.repo_commit;
                            }
                        }
                        _ => {
                            status = HealthStatus::Degraded;
                        }
                    }
                }
                _ => {
                    status = HealthStatus::Degraded;
                }
            }
        }

        let (kv_hit_rate, kv_hit_rate_measured) = {
            let s = self.session.lock().await;
            let measured = s.telemetry.usage.measured_prompt_tokens();
            if measured > 0 {
                (
                    ((s.telemetry.usage.cached_tokens as f64) / (measured as f64)).clamp(0.0, 1.0),
                    Some(true),
                )
            } else if s.telemetry.usage.prompt_tokens > 0 {
                // Positive prompt usage with zero reported cache counts: do not publish a fake 100%.
                (0.0, Some(false))
            } else {
                // Fresh/idle daemon before any LLM prompts have been served.
                (1.0, Some(false))
            }
        };

        let report = HealthzReport {
            schema: HEALTHZ_SCHEMA_V1.into(),
            status,
            gen_id,
            gen_sha256,
            boot_id: self.boot_id.clone(),
            repo_commit,
            binary_sha256: self.binary_sha256.clone(),
            kv_hit_rate,
            kv_hit_rate_measured,
            system1_p95_ms: self.flight_recorder.system1_p95_ms().await,
            compliance_block_rate: self.flight_recorder.compliance_block_rate().await,
            uptime_s: self.started.elapsed().as_secs(),
            ts: now_rfc3339_utc(),
        };
        let code = if status == HealthStatus::Ok { 200 } else { 503 };
        (code, report)
    }

    async fn build_doctor_bundle_v1(&self, scope: &SessionScope) -> DoctorBundle {
        let (_code, mut healthz) = self.build_healthz_v1().await;
        // Scope DataGuard aggregates strictly to this caller's authorized session boundary!
        healthz.system1_p95_ms = self.flight_recorder.system1_p95_ms_for_scope(scope).await;
        healthz.compliance_block_rate = self
            .flight_recorder
            .compliance_block_rate_for_scope(scope)
            .await;
        let transition_path = self.evolution_dir.join("transition.json");
        let transition = std::fs::read_to_string(&transition_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<EvolutionTransition>(&raw).ok())
            .filter(|t| t.validate().is_ok());

        let failure_taxonomy_code = transition
            .as_ref()
            .map(|t| t.failure_code)
            .unwrap_or(FailureTaxonomyCode::None);
        let journal_bytes = std::fs::metadata(&self.journal_path)
            .map(|m| m.len())
            .unwrap_or(0);
        let journal_last_seq = self.journal_last_seq.load(Ordering::Relaxed);
        let resource_snapshot = collect_resource_snapshot(&self.cfg.data_dir);

        let mut bundle = DoctorBundle {
            schema: DOCTOR_BUNDLE_SCHEMA_V1.into(),
            gen_id: healthz.gen_id.clone(),
            ts: now_rfc3339_utc(),
            failure_taxonomy_code,
            redacted: true,
            journal_bytes,
            journal_last_seq,
            healthz: Some(healthz),
            transition,
            last_errors: self
                .flight_recorder
                .recent_errors_for_doctor_scoped(scope, 16)
                .await,
            resource_snapshot,
        };
        if let Ok(bytes) = serde_json::to_vec(&bundle)
            && bytes.len() > MAX_DOCTOR_BUNDLE_BYTES
        {
            bundle.last_errors.clear();
        }
        bundle
    }
}

fn extract_last_user_text(messages: &[ChatMessage]) -> Option<String> {
    messages.iter().rev().find_map(|m| match m {
        ChatMessage::User { parts } => {
            let joined: String = parts
                .iter()
                .filter_map(|p| match p {
                    alex_agentd::alex_llm::ContentPart::Text(t) => Some(t.as_str()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("\n");
            let trimmed = joined.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        _ => None,
    })
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn write_file_0600_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    let mut f = OpenOptions::new().create(true).truncate(true).write(true).mode(0o600).open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn load_or_create_id(path: &Path, prefix: &str) -> Result<String> {
    if let Ok(existing) = std::fs::read_to_string(path) {
        let s = existing.trim();
        if !s.is_empty() {
            return Ok(s.to_string());
        }
    }
    let id = format!("{prefix}-{}-{}", utc_ms(), std::process::id());
    write_file_0600_atomic(path, format!("{id}\n").as_bytes())?;
    Ok(id)
}

pub(crate) async fn wait_cancelled(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

fn is_loopback_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    let rest = lower
        .strip_prefix("http://")
        .or_else(|| lower.strip_prefix("https://"))
        .unwrap_or(&lower);
    let host = rest.split('/').next().unwrap_or("");
    let host_only = if let Some(h) = host.strip_prefix('[') {
        h.split(']').next().unwrap_or("")
    } else {
        host.split(':').next().unwrap_or("")
    };
    matches!(host_only, "127.0.0.1" | "localhost" | "::1")
}

#[allow(dead_code)]
fn summarize_args(raw: &str) -> String {
    let short: String = raw.chars().take(120).collect();
    if raw.chars().count() > 120 { format!("{short}…") } else { short }
}

/// Redact likely secrets/tokens from JSON/text tool previews before sending over Web SSE.
pub(crate) fn redact_tool_preview(raw: &str, max_chars: usize) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let normalized = if let Ok(mut val) = serde_json::from_str::<Value>(trimmed) {
        redact_json_secrets(&mut val);
        serde_json::to_string(&val).unwrap_or_else(|_| trimmed.to_string())
    } else {
        redact_text_secrets(trimmed)
    };
    let short: String = normalized.chars().take(max_chars).collect();
    if normalized.chars().count() > max_chars {
        format!("{short}…")
    } else {
        short
    }
}

fn is_sensitive_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    k.contains("secret")
        || k.contains("token")
        || k.contains("password")
        || k.contains("passwd")
        || k.contains("api_key")
        || k.contains("apikey")
        || k.contains("authorization")
        || k.contains("cookie")
        || k.contains("private_key")
        || k.contains("credential")
}

fn redact_json_secrets(val: &mut Value) {
    match val {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_sensitive_key(k) {
                    *v = Value::String("[REDACTED]".into());
                } else {
                    redact_json_secrets(v);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                redact_json_secrets(item);
            }
        }
        Value::String(s) => {
            let redacted = redact_text_secrets(s);
            if redacted != *s {
                *s = redacted;
            }
        }
        _ => {}
    }
}

fn redact_text_secrets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for word in input.split_inclusive(char::is_whitespace) {
        let trimmed = word.trim();
        let lower = trimmed.to_ascii_lowercase();
        let looks_secret = lower.starts_with("sk-")
            || lower.starts_with("ghp_")
            || lower.starts_with("gho_")
            || lower.starts_with("xoxb-")
            || lower.starts_with("xoxp-")
            || lower.starts_with("eyj") && trimmed.len() > 24;
        if looks_secret {
            let trailing = &word[trimmed.len()..];
            out.push_str("[REDACTED]");
            out.push_str(trailing);
        } else {
            out.push_str(word);
        }
    }
    if out.to_ascii_lowercase().contains("bearer ") {
        let mut rebuilt = Vec::new();
        let mut mask_next = false;
        for part in out.split(' ') {
            if mask_next {
                rebuilt.push("[REDACTED]");
                mask_next = false;
            } else if part.eq_ignore_ascii_case("bearer") {
                rebuilt.push(part);
                mask_next = true;
            } else {
                rebuilt.push(part);
            }
        }
        return rebuilt.join(" ");
    }
    out
}

/// Detect spawned child / Meeseeks / subagent / workflow / desktop-slot tool invocations
/// so the Web UI can render each spawned child visibly and clickably inside the turn.
fn extract_child_meta(
    tool_name: &str,
    args_raw: &str,
    output_raw: Option<&str>,
    call_id: &str,
) -> Option<LiveChildMeta> {
    let lower = tool_name.to_ascii_lowercase();
    let args_val = serde_json::from_str::<Value>(args_raw).ok();
    let out_val = output_raw.and_then(|s| serde_json::from_str::<Value>(s).ok());

    let pick_str = |keys: &[&str]| -> Option<String> {
        for source in [out_val.as_ref(), args_val.as_ref()].into_iter().flatten() {
            if let Some(obj) = source.as_object() {
                for key in keys {
                    if let Some(s) = obj.get(*key).and_then(Value::as_str).map(str::trim)
                        && !s.is_empty()
                    {
                        return Some(s.to_string());
                    }
                }
            }
        }
        None
    };

    let explicit_child = pick_str(&["child_id", "subagent_id", "agent_id", "meeseeks_id", "worker_id"]);
    let explicit_slot = pick_str(&["slot", "slot_id", "desktop_slot", "container", "vm_slot"]);
    let explicit_role = pick_str(&["role", "name", "worker", "specialist", "workflow", "agent"]);
    let task_preview = pick_str(&["task", "prompt", "goal", "objective", "command", "instruction"])
        .map(|s| redact_tool_preview(&s, 140));

    let is_desktop_slot = explicit_slot.is_some()
        || lower.starts_with("desktop_")
        || lower.starts_with("osworld_")
        || lower.contains("hands_");
    let is_subagent = explicit_child.is_some()
        || lower.contains("subagent")
        || lower.contains("meeseeks")
        || lower.contains("spawn")
        || lower.contains("delegate")
        || lower.starts_with("agent.");
    let is_workflow = lower.starts_with("workflow") || lower.starts_with("task.");

    if !(is_desktop_slot || is_subagent || is_workflow) {
        return None;
    }

    let kind = if is_desktop_slot {
        "desktop_slot"
    } else if is_workflow {
        "workflow"
    } else if lower.contains("parallel") {
        "parallel_task"
    } else {
        "subagent"
    };

    let child_id = explicit_child
        .or_else(|| explicit_slot.as_ref().map(|s| format!("slot-{s}")))
        .or_else(|| explicit_role.as_ref().map(|r| format!("{kind}-{}", r.to_ascii_lowercase().replace(' ', "-"))))
        .unwrap_or_else(|| format!("{kind}-{call_id}"));

    let label = explicit_role
        .or_else(|| explicit_slot.as_ref().map(|s| format!("Desktop Slot {s}")))
        .unwrap_or_else(|| tool_name.to_string());

    Some(LiveChildMeta {
        child_id,
        label,
        kind: kind.to_string(),
        slot: explicit_slot,
        task_preview,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncBufReadExt;
    use tokio::net::UnixStream;

    async fn uds_http(socket: &Path, method: &str, path: &str, token: &str, body: Option<Value>) -> (u16, Value) {
        let mut s = UnixStream::connect(socket).await.expect("connect uds");
        let payload = body.map(|v| serde_json::to_vec(&v).unwrap()).unwrap_or_default();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: alex\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        if !payload.is_empty() {
            s.write_all(&payload).await.unwrap();
        }
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let pos = find_crlf_crlf(&resp).expect("http separator");
        let head = std::str::from_utf8(&resp[..pos]).unwrap();
        let code: u16 = head.lines().next().unwrap().split_whitespace().nth(1).unwrap().parse().unwrap();
        let json: Value = serde_json::from_slice(&resp[pos + 4..]).unwrap();
        (code, json)
    }

    async fn spawn_mock_sse(responses: Vec<String>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let q = Arc::new(Mutex::new(std::collections::VecDeque::from(responses)));
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break };
                let q = Arc::clone(&q);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65536];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let head = String::from_utf8_lossy(&buf[..n]);
                    if head.starts_with("GET ") {
                        let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.shutdown().await;
                        return;
                    }
                    let body = q.lock().await.pop_front().unwrap_or_else(|| {
                        "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n".into()
                    });
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n{body}");
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        format!("http://{addr}/v1")
    }

    /// Build a short unique temp dir so `<dir>/<subdir>/control.sock` stays well
    /// below macOS `SUN_LEN` (104 bytes including NUL) even with 5-digit PIDs.
    fn short_test_tmp(tag: &str) -> PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let base = {
            let td = std::env::temp_dir();
            #[cfg(unix)]
            {
                if td.as_os_str().len() > 60 {
                    PathBuf::from("/tmp")
                } else {
                    td
                }
            }
            #[cfg(not(unix))]
            {
                td
            }
        };
        let dir = base.join(format!("as-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[tokio::test]
    async fn daemon_uds_control_and_protocol_v2_observer_round_trip() {
        let tmp = short_test_tmp("uds");
        let ws = tmp.join("ws");
        std::fs::create_dir_all(&ws).unwrap();

        let sse = concat!(
            "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"thinking...\"},\"finish_reason\":null}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"Hello from \"},\"finish_reason\":null}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"Alex daemon!\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":42,\"completion_tokens\":8,\"total_tokens\":50}}\n\n",
            "data: [DONE]\n\n"
        );
        let base_url = spawn_mock_sse(vec![sse.into()]).await;

        let mut cfg = DaemonConfig::from_defaults(tmp.join("rt"), ws);
        cfg.base_url = base_url;
        cfg.allow_unauthenticated = true;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = start_daemon(cfg.clone(), shutdown_rx).await.unwrap();

        // 1. Unauthorized request refused with 401 token
        let (code, body) = uds_http(&cfg.socket_path, "GET", "/health", "wrong-token", None).await;
        assert_eq!(code, 401);
        assert_eq!(body["refused"], "token");

        // 2. Observer file published with literal loopback address
        let obs_text = std::fs::read_to_string(&cfg.observer_file).unwrap();
        assert_eq!(obs_text.trim(), handle.observer_addr.to_string());

        // 3. Connect protocol v2 observer (exact AgentdObserver handshake)
        let tcp = TcpStream::connect(handle.observer_addr).await.unwrap();
        let (r, mut w) = tcp.into_split();
        let mut reader = BufReader::new(r);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let hello: Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(hello["v"], 2);
        assert_eq!(hello["kind"], "hello");
        assert_eq!(hello["instance"]["session_id"], handle.session_id);

        let attach = json!({
            "v": 2, "id": "test:1", "producer": "test", "seq": 1, "t_ns": 1,
            "source": "host", "kind": "attach", "protocol": 2,
            "attachment_id": "test-a1", "role": "observer"
        });
        w.write_all(format!("{attach}\n").as_bytes()).await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        let ready: Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(ready["kind"], "ready");
        assert_eq!(ready["role"], "observer");

        // 4. GET/POST /answer-with matches unfold-session-dsh cleanFacts schema
        let (code, aw) = uds_http(&cfg.socket_path, "GET", "/answer-with", &handle.token, None).await;
        assert_eq!(code, 200);
        assert_eq!(aw["chosen"], "alex");
        assert_eq!(aw["effort"]["chosen"], "high");

        let (code, pick) = uds_http(
            &cfg.socket_path,
            "POST",
            "/answer-with",
            &handle.token,
            Some(json!({ "choice": "alex-eco", "effort": "low" })),
        )
        .await;
        assert_eq!(code, 200);
        assert_eq!(pick["rev"], 2);

        // 5. POST /submit streams command_admitted -> response_started -> agent_delta -> agent_done
        let (code, sub) = uds_http(
            &cfg.socket_path,
            "POST",
            "/submit",
            &handle.token,
            Some(json!({ "session": handle.session_id, "text": "Say hi" })),
        )
        .await;
        assert_eq!(code, 200);
        assert_eq!(sub["accepted"], true);
        let turn_id = sub["turn_id"].as_str().unwrap().to_string();

        let mut collected = String::new();
        let mut saw_admitted = false;
        let mut saw_started = false;
        let mut saw_done = false;
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !saw_done {
            line.clear();
            let n = tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0);
            let ev: Value = serde_json::from_str(line.trim()).unwrap();
            match ev["kind"].as_str() {
                Some("command_admitted") if ev["command_id"] == turn_id => saw_admitted = true,
                Some("response_started") if ev["request_id"] == turn_id => saw_started = true,
                Some("agent_delta") => collected.push_str(ev["text"].as_str().unwrap_or("")),
                Some("agent_done") => {
                    assert_eq!(ev["status"], "completed");
                    saw_done = true;
                }
                _ => {}
            }
        }
        assert!(saw_admitted && saw_started && saw_done);
        assert_eq!(collected, "Hello from Alex daemon!");

        // 6. GET /v1/status reports real live telemetry
        let (code, st) = uds_http(&cfg.socket_path, "GET", "/v1/status", &handle.token, None).await;
        assert_eq!(code, 200);
        assert_eq!(st["agent"]["model"], "alex-eco");
        assert_eq!(st["agent"]["thinking"], "low");
        assert_eq!(st["telemetry"]["turns"], 1);
        assert_eq!(st["telemetry"]["total_tokens"], 50);

        let _ = shutdown_tx.send(true);
        handle.wait().await;
        assert!(!cfg.socket_path.exists());
        assert!(!cfg.observer_file.exists());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn daemon_executes_workspace_tool_and_supports_live_cancel() {
        let tmp = short_test_tmp("tool");
        let ws = tmp.join("ws");
        std::fs::create_dir_all(&ws).unwrap();

        let sse_tool = concat!(
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_w1\",\"type\":\"function\",\"function\":{\"name\":\"write\",\"arguments\":\"{\\\"path\\\":\\\"note.txt\\\",\\\"content\\\":\\\"created by alex daemon\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
            "data: [DONE]\n\n"
        );
        let sse_done = concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"Wrote note.txt.\"},\"finish_reason\":\"stop\"}]}\n\n",
            "data: [DONE]\n\n"
        );
        let base_url = spawn_mock_sse(vec![sse_tool.into(), sse_done.into()]).await;

        let mut cfg = DaemonConfig::from_defaults(tmp.join("rt"), ws.clone());
        cfg.base_url = base_url;
        cfg.allow_unauthenticated = true;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = start_daemon(cfg.clone(), shutdown_rx).await.unwrap();

        // Attach protocol v2 observer
        let tcp = TcpStream::connect(handle.observer_addr).await.unwrap();
        let (r, mut w) = tcp.into_split();
        let mut reader = BufReader::new(r);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let attach = json!({
            "v": 2, "id": "t2:1", "producer": "t2", "seq": 1, "t_ns": 1,
            "source": "host", "kind": "attach", "protocol": 2,
            "attachment_id": "t2-a1", "role": "observer"
        });
        w.write_all(format!("{attach}\n").as_bytes()).await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();

        let (code, _) = uds_http(
            &cfg.socket_path,
            "POST",
            "/submit",
            &handle.token,
            Some(json!({ "session": handle.session_id, "text": "Write note.txt" })),
        )
        .await;
        assert_eq!(code, 200);

        let mut saw_tool_log = false;
        let mut saw_done = false;
        let mut reply = String::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !saw_done {
            line.clear();
            let n = tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0);
            let ev: Value = serde_json::from_str(line.trim()).unwrap();
            match ev["kind"].as_str() {
                Some("log") if ev["msg"].as_str().unwrap_or("").contains("alex tool done") => saw_tool_log = true,
                Some("agent_delta") => reply.push_str(ev["text"].as_str().unwrap_or("")),
                Some("agent_done") => {
                    assert_eq!(ev["status"], "completed");
                    saw_done = true;
                }
                _ => {}
            }
        }
        assert!(saw_tool_log);
        assert_eq!(reply, "Wrote note.txt.");
        assert_eq!(std::fs::read_to_string(ws.join("note.txt")).unwrap(), "created by alex daemon");

        // Cancel when idle returns 200 { cancelled: false }
        let (code, cancel_res) = uds_http(&cfg.socket_path, "POST", "/cancel", &handle.token, Some(json!({}))).await;
        assert_eq!(code, 200);
        assert_eq!(cancel_res["cancelled"], false);

        let _ = shutdown_tx.send(true);
        handle.wait().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    async fn tcp_http_raw(addr: SocketAddr, method: &str, path: &str, token: &str, body: Option<Value>) -> (u16, String) {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let payload = body.map(|v| serde_json::to_vec(&v).unwrap()).unwrap_or_default();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        if !payload.is_empty() {
            s.write_all(&payload).await.unwrap();
        }
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let split = find_crlf_crlf(&resp).unwrap();
        let head = std::str::from_utf8(&resp[..split]).unwrap();
        let code: u16 = head.lines().next().unwrap().split_whitespace().nth(1).unwrap().parse().unwrap();
        let body_str = String::from_utf8_lossy(&resp[split + 4..]).to_string();
        (code, body_str)
    }

    #[tokio::test]
    async fn app_server_native_openai_models_chat_completions_and_responses() {
        let tmp = short_test_tmp("oai");
        let ws = tmp.join("ws");
        std::fs::create_dir_all(&ws).unwrap();

        let sse_reply = |rc: &str, txt: &str| {
            format!(
                "data: {{\"choices\":[{{\"delta\":{{\"role\":\"assistant\",\"reasoning_content\":\"{rc}\",\"content\":\"{txt}\"}},\"finish_reason\":null}}]}}\n\n\
                 data: {{\"choices\":[{{\"delta\":{{}},\"finish_reason\":\"stop\"}}],\"usage\":{{\"prompt_tokens\":40,\"completion_tokens\":10,\"prompt_tokens_details\":{{\"cached_tokens\":20}},\"completion_tokens_details\":{{\"reasoning_tokens\":4}}}}}}\n\n\
                 data: [DONE]\n\n"
            )
        };
        let base_url = spawn_mock_sse(vec![
            sse_reply("step1", "Chat JSON ok"),
            sse_reply("step2", "Chat SSE ok"),
            sse_reply("step3", "Responses JSON ok"),
            sse_reply("step4", "Responses SSE ok"),
        ])
        .await;

        let mut cfg = DaemonConfig::from_defaults(tmp.join("rt"), ws);
        cfg.mode = ServerMode::AppServer;
        cfg.listen_addr = Some("127.0.0.1:0".parse().unwrap());
        cfg.base_url = base_url;
        cfg.allow_unauthenticated = true;
        cfg.enable_tools = false;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = start_daemon(cfg.clone(), shutdown_rx).await.unwrap();
        let http_addr = handle.listen_addr.expect("listen_addr bound");

        // 1. GET /v1/models lists the canonical 3 user tiers (plus any active custom model)
        let (code, body) = tcp_http_raw(http_addr, "GET", "/v1/models", &handle.token, None).await;
        assert_eq!(code, 200);
        let models: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(models["object"], "list");
        let ids: Vec<&str> = models["data"].as_array().unwrap().iter().filter_map(|m| m["id"].as_str()).collect();
        for want in ["alex", "alex-eco", "alex-free"] {
            assert!(ids.contains(&want), "missing canonical tier {want} in {ids:?}");
        }

        // 2. POST /v1/chat/completions (non-streaming JSON)
        let (code, body) = tcp_http_raw(
            http_addr,
            "POST",
            "/v1/chat/completions",
            &handle.token,
            Some(json!({ "model": "alex-code", "messages": [{ "role": "user", "content": "hi" }] })),
        )
        .await;
        assert_eq!(code, 200);
        let chat: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(chat["object"], "chat.completion");
        assert_eq!(chat["model"], "alex-code");
        assert_eq!(chat["choices"][0]["message"]["content"], "Chat JSON ok");
        assert_eq!(chat["choices"][0]["message"]["reasoning_content"], "step1");
        assert_eq!(chat["usage"]["prompt_tokens_details"]["cached_tokens"], 20);

        // 3. POST /v1/chat/completions (stream: true SSE)
        let (code, sse) = tcp_http_raw(
            http_addr,
            "POST",
            "/v1/chat/completions",
            &handle.token,
            Some(json!({ "model": "alex-fast", "stream": true, "messages": [{ "role": "user", "content": "hi" }] })),
        )
        .await;
        assert_eq!(code, 200);
        assert!(sse.contains("\"object\":\"chat.completion.chunk\""));
        assert!(sse.contains("Chat SSE ok"));
        assert!(sse.contains("step2"));
        assert!(sse.contains("data: [DONE]"));

        // 4. POST /v1/responses (non-streaming JSON)
        let (code, body) = tcp_http_raw(
            http_addr,
            "POST",
            "/v1/responses",
            &handle.token,
            Some(json!({ "model": "alex-swarm", "input": "ping" })),
        )
        .await;
        assert_eq!(code, 200);
        let resp: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(resp["object"], "response");
        assert_eq!(resp["status"], "completed");
        assert_eq!(resp["output_text"], "Responses JSON ok");
        assert_eq!(resp["usage"]["input_tokens"], 40);

        // 5. POST /v1/responses (stream: true SSE)
        let (code, sse) = tcp_http_raw(
            http_addr,
            "POST",
            "/v1/responses",
            &handle.token,
            Some(json!({ "model": "alex-swarm", "stream": true, "input": "ping" })),
        )
        .await;
        assert_eq!(code, 200);
        assert!(sse.contains("event: response.created"));
        assert!(sse.contains("event: response.reasoning_summary_text.delta"));
        assert!(sse.contains("event: response.output_text.delta"));
        assert!(sse.contains("Responses SSE ok"));
        assert!(sse.contains("event: response.completed"));
        assert!(sse.contains("data: [DONE]"));

        // 6. Health & status report runtime_mode = "app-server"
        let (code, body) = tcp_http_raw(http_addr, "GET", "/v1/status", &handle.token, None).await;
        assert_eq!(code, 200);
        let st: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(st["agent"]["runtime_mode"], "app-server");
        assert_eq!(st["telemetry"]["turns"], 4);

        let _ = shutdown_tx.send(true);
        handle.wait().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn arca_non_loopback_gate_unauthenticated_healthz_v1_and_authenticated_doctor_bundle() {
        let tmp = short_test_tmp("arca");
        let daemon_dir = tmp.join("daemon");
        let evo_dir = tmp.join("evolution");
        std::fs::create_dir_all(&evo_dir).unwrap();

        // 1. Non-loopback without allow_non_loopback MUST fail closed.
        let mut denied_cfg = DaemonConfig::from_defaults(daemon_dir.clone(), tmp.clone());
        denied_cfg.listen_addr = Some("0.0.0.0:0".parse().unwrap());
        let (_tx0, rx0) = watch::channel(false);
        assert!(start_daemon(denied_cfg, rx0).await.is_err());

        // 2. Non-loopback with allow_non_loopback but missing token file MUST fail closed.
        let token_path = tmp.join("alex_daemon_token");
        let mut missing_tok_cfg = DaemonConfig::from_defaults(daemon_dir.clone(), tmp.clone());
        missing_tok_cfg.listen_addr = Some("0.0.0.0:0".parse().unwrap());
        missing_tok_cfg.allow_non_loopback = true;
        missing_tok_cfg.token_file = token_path.clone();
        let (_tx1, rx1) = watch::channel(false);
        assert!(start_daemon(missing_tok_cfg, rx1).await.is_err());

        // 3. Pre-provision a 0400 Arca-style token file and valid active.json + gen-0001.json.
        let secret = "arca-test-daemon-token-0123456789abcdef";
        std::fs::write(&token_path, format!("{secret}\n")).unwrap();
        let _ = std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o400));

        let gen_bytes = serde_json::to_vec_pretty(&json!({
            "schema": "alex.evolution.gen.v1",
            "gen_id": "gen-0001",
            "parent_gen_id": "gen-0000",
            "created_at": "2026-12-08T12:00:00Z",
            "repo_commit": "3fbf335",
            "artifacts": {
                "alex_bin": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                "expert_cartridge": null,
                "ple_ngram_patch": null,
                "system1_models": {}
            },
            "shadow_proof": {
                "simworld_pass": true,
                "promotion_split_delta": 0.05,
                "compliance_regressions": 0,
                "anchor_canary_drop_pp": 0.0,
                "kv_hit_rate": 0.994
            }
        }))
        .unwrap();
        let gen_sha = sha256_prefixed(&gen_bytes);
        std::fs::write(evo_dir.join("gen-0001.json"), &gen_bytes).unwrap();
        std::fs::write(
            evo_dir.join("active.json"),
            serde_json::to_vec_pretty(&json!({
                "schema": "alex.evolution.active.v1",
                "gen_id": "gen-0001",
                "gen_sha256": gen_sha,
                "prev_gen_id": "gen-0000",
                "activated_at": "2026-12-08T12:00:00Z",
                "promoted_by": "operator",
                "canary_pct": 100
            }))
            .unwrap(),
        )
        .unwrap();

        let mut cfg = DaemonConfig::from_defaults(daemon_dir.clone(), tmp.clone());
        cfg.listen_addr = Some("0.0.0.0:0".parse().unwrap());
        cfg.allow_non_loopback = true;
        cfg.token_file = token_path.clone();
        cfg.evolution_dir = Some(evo_dir.clone());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = start_daemon(cfg, shutdown_rx).await.unwrap();
        let port = handle.listen_addr.unwrap().port();
        let probe_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

        // 4. Plain unauthenticated GET /_alex/healthz MUST return 200 OK + valid alex.healthz.v1!
        let mut s = TcpStream::connect(probe_addr).await.unwrap();
        s.write_all(b"GET /_alex/healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).await.unwrap();
        let raw_str = String::from_utf8_lossy(&raw);
        assert!(raw_str.starts_with("HTTP/1.1 200 OK\r\n"), "got: {raw_str}");
        let body = raw_str.split_once("\r\n\r\n").unwrap().1;
        let hz: HealthzReport = serde_json::from_str(body).unwrap();
        hz.validate().unwrap();
        assert_eq!(hz.status, HealthStatus::Ok);
        assert_eq!(hz.gen_id, "gen-0001");
        assert_eq!(hz.gen_sha256, gen_sha);
        assert_eq!(hz.boot_id, handle.boot_id);
        assert_eq!(hz.repo_commit, "3fbf335");

        // 5. Unauthenticated GET /_alex/doctor/bundle MUST be rejected (401)!
        let (code, _) = tcp_http_raw(probe_addr, "GET", "/_alex/doctor/bundle", "wrong-token", None).await;
        assert_eq!(code, 401);

        // 6. Authenticated GET /_alex/doctor/bundle MUST return 200 OK + valid redacted alex.doctor.bundle.v1!
        let (code, body) = tcp_http_raw(probe_addr, "GET", "/_alex/doctor/bundle", secret, None).await;
        assert_eq!(code, 200);
        let doc: DoctorBundle = serde_json::from_str(&body).unwrap();
        doc.validate().unwrap();
        assert!(doc.redacted);
        assert_eq!(doc.gen_id, "gen-0001");
        assert_eq!(doc.failure_taxonomy_code, FailureTaxonomyCode::None);
        assert!(doc.journal_bytes > 0);
        assert!(doc.journal_last_seq >= 1);

        // 7. Tampering with gen-0001.json MUST flip /_alex/healthz to HTTP 503 degraded!
        std::fs::write(evo_dir.join("gen-0001.json"), b"{}").unwrap();
        let mut s2 = TcpStream::connect(probe_addr).await.unwrap();
        s2.write_all(b"GET /_alex/healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut raw2 = Vec::new();
        s2.read_to_end(&mut raw2).await.unwrap();
        let raw2_str = String::from_utf8_lossy(&raw2);
        assert!(raw2_str.starts_with("HTTP/1.1 503 Service Unavailable\r\n"), "got: {raw2_str}");
        let hz2: HealthzReport = serde_json::from_str(raw2_str.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(hz2.status, HealthStatus::Degraded);

        let _ = shutdown_tx.send(true);
        handle.wait().await;
        let _ = std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn concurrent_stateless_chat_completions_do_not_cancel_each_other() {
        let tmp = short_test_tmp("conc");
        let ws = tmp.join("ws");
        std::fs::create_dir_all(&ws).unwrap();

        // Concurrent mock SSE server: holds each request open for 150ms so two overlapping
        // clients are guaranteed to be in flight simultaneously.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req_txt = String::from_utf8_lossy(&buf[..n]);
                    let tag = if req_txt.contains("visitor-alpha") {
                        "alpha-ok"
                    } else {
                        "beta-ok"
                    };
                    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(head.as_bytes()).await;
                    let chunk1 = format!(
                        "data: {{\"choices\":[{{\"delta\":{{\"content\":\"hello \"}},\"finish_reason\":null}}]}}\n\n"
                    );
                    let _ = sock.write_all(chunk1.as_bytes()).await;
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    let chunk2 = format!(
                        "data: {{\"choices\":[{{\"delta\":{{\"content\":\"{tag}\"}},\"finish_reason\":\"stop\"}}]}}\n\ndata: [DONE]\n\n"
                    );
                    let _ = sock.write_all(chunk2.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let mut cfg = DaemonConfig::from_defaults(tmp.join("rt"), ws);
        cfg.base_url = format!("http://{mock_addr}/v1");
        cfg.listen_addr = Some("127.0.0.1:0".parse().unwrap());
        cfg.allow_unauthenticated = true;
        cfg.enable_tools = false;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = start_daemon(cfg, shutdown_rx).await.unwrap();
        let http_addr = handle.listen_addr.unwrap();

        let body_a = json!({
            "model": "alex",
            "stream": true,
            "messages": [{ "role": "user", "content": "visitor-alpha" }]
        });
        let body_b = json!({
            "model": "alex",
            "stream": true,
            "messages": [{ "role": "user", "content": "visitor-beta" }]
        });
        let tok_a = handle.token.clone();
        let tok_b = handle.token.clone();
        let ((code_a, sse_a), (code_b, sse_b)) = tokio::join!(
            tcp_http_raw(http_addr, "POST", "/v1/chat/completions", &tok_a, Some(body_a)),
            async move {
                tokio::time::sleep(Duration::from_millis(25)).await;
                tcp_http_raw(http_addr, "POST", "/v1/chat/completions", &tok_b, Some(body_b)).await
            }
        );

        assert_eq!(code_a, 200, "visitor A failed: {sse_a}");
        assert_eq!(code_b, 200, "visitor B failed: {sse_b}");
        assert!(sse_a.contains("alpha-ok"), "visitor A lost stream: {sse_a}");
        assert!(sse_b.contains("beta-ok"), "visitor B lost stream: {sse_b}");
        assert!(sse_a.contains("\"finish_reason\":\"stop\""), "visitor A cancelled: {sse_a}");
        assert!(sse_b.contains("\"finish_reason\":\"stop\""), "visitor B cancelled: {sse_b}");
        assert!(!sse_a.contains("\"finish_reason\":\"cancelled\""), "visitor A cancelled: {sse_a}");
        assert!(!sse_b.contains("\"finish_reason\":\"cancelled\""), "visitor B cancelled: {sse_b}");

        let _ = shutdown_tx.send(true);
        handle.wait().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn no_journal_and_stateless_turns_write_zero_chat_bytes_to_disk() {
        let tmp = short_test_tmp("nj");
        let ws = tmp.join("w");
        let rt_ephemeral = tmp.join("r1");
        let rt_journaled = tmp.join("r2");
        std::fs::create_dir_all(&ws).unwrap();

        let sse = concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"SECRET_VISITOR_REPLY_ECHO_9911\"},\"finish_reason\":\"stop\"}]}\n\n",
            "data: [DONE]\n\n"
        );
        let base_url = spawn_mock_sse(vec![sse.into(), sse.into()]).await;

        // 1. Strict `--no-journal` mode: journal.jsonl MUST NOT even be created!
        let mut cfg1 = DaemonConfig::from_defaults(rt_ephemeral.clone(), ws.clone());
        cfg1.base_url = base_url.clone();
        cfg1.listen_addr = Some("127.0.0.1:0".parse().unwrap());
        cfg1.allow_unauthenticated = true;
        cfg1.enable_tools = false;
        cfg1.enable_journal = false;
        let (stx1, srx1) = watch::channel(false);
        let h1 = start_daemon(cfg1, srx1).await.unwrap();
        let (code1, body1) = tcp_http_raw(
            h1.listen_addr.unwrap(),
            "POST",
            "/v1/chat/completions",
            &h1.token,
            Some(json!({
                "model": "alex",
                "stream": true,
                "messages": [{ "role": "user", "content": "PRIVATE_VISITOR_PROMPT_7744" }]
            })),
        )
        .await;
        assert_eq!(code1, 200);
        assert!(body1.contains("SECRET_VISITOR_REPLY_ECHO_9911"));
        assert!(!rt_ephemeral.join("journal.jsonl").exists(), "journal.jsonl must not exist under --no-journal");
        let _ = stx1.send(true);
        h1.wait().await;

        // 2. Default journaled mode with stateless /v1/chat/completions (no `session`):
        //    journal.jsonl exists for lifecycle metadata, but MUST contain ZERO prompt or reply text!
        let mut cfg2 = DaemonConfig::from_defaults(rt_journaled.clone(), ws);
        cfg2.base_url = base_url;
        cfg2.listen_addr = Some("127.0.0.1:0".parse().unwrap());
        cfg2.allow_unauthenticated = true;
        cfg2.enable_tools = false;
        let (stx2, srx2) = watch::channel(false);
        let h2 = start_daemon(cfg2, srx2).await.unwrap();
        let (code2, body2) = tcp_http_raw(
            h2.listen_addr.unwrap(),
            "POST",
            "/v1/chat/completions",
            &h2.token,
            Some(json!({
                "model": "alex",
                "stream": true,
                "messages": [{ "role": "user", "content": "PRIVATE_VISITOR_PROMPT_7744" }]
            })),
        )
        .await;
        assert_eq!(code2, 200);
        assert!(body2.contains("SECRET_VISITOR_REPLY_ECHO_9911"));
        let journal_txt = std::fs::read_to_string(rt_journaled.join("journal.jsonl")).unwrap_or_default();
        assert!(!journal_txt.contains("PRIVATE_VISITOR_PROMPT_7744"), "prompt leaked to journal: {journal_txt}");
        assert!(!journal_txt.contains("SECRET_VISITOR_REPLY_ECHO_9911"), "reply leaked to journal: {journal_txt}");
        let _ = stx2.send(true);
        h2.wait().await;

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn http_identity_repo_and_jobs_sse_end_to_end() {
        let tmp = short_test_tmp("rfc7");
        let ws = tmp.join("w");
        let rt = tmp.join("r");
        std::fs::create_dir_all(&ws).unwrap();

        let mut cfg = DaemonConfig::from_defaults(rt.clone(), ws);
        cfg.alex_dir = tmp.join("alex");
        cfg.listen_addr = Some("127.0.0.1:0".parse().unwrap());
        cfg.allow_unauthenticated = true;
        cfg.enable_tools = false;
        let (stx, srx) = watch::channel(false);
        let h = start_daemon(cfg, srx).await.unwrap();
        let addr = h.listen_addr.unwrap();

        // 1. GET /_alex/identity returns primordial alex.identity.v1 backed by Git repo.
        let (c0, b0) = tcp_http_raw(addr, "GET", "/_alex/identity", &h.token, None).await;
        assert_eq!(c0, 200, "GET /_alex/identity failed: {b0}");
        let snap0: Value = serde_json::from_str(&b0).unwrap();
        assert_eq!(snap0["identity"]["schema"], "alex.identity.v1");
        assert_eq!(snap0["identity"]["name"], "Alex");
        assert_eq!(snap0["commit_count"], 1);

        // 2. PUT /_alex/identity rejects WCAG-failing palette (400) and commits valid update (200).
        let mut bad_id = snap0["identity"].clone();
        bad_id["day"]["fg"] = json!("#f5f2eb");
        let (c_bad, _) = tcp_http_raw(
            addr,
            "PUT",
            "/_alex/identity",
            &h.token,
            Some(json!({ "identity": bad_id })),
        )
        .await;
        assert_eq!(c_bad, 400);

        let mut good_id = snap0["identity"].clone();
        good_id["name"] = json!("Aria");
        let (c1, b1) = tcp_http_raw(
            addr,
            "PUT",
            "/_alex/identity",
            &h.token,
            Some(json!({
                "identity": good_id,
                "soul": "# Aria\nClear and calm.\n",
                "commit_message": "feat(identity): become Aria"
            })),
        )
        .await;
        assert_eq!(c1, 200, "PUT /_alex/identity failed: {b1}");
        let snap1: Value = serde_json::from_str(&b1).unwrap();
        assert_eq!(snap1["identity"]["name"], "Aria");
        assert_eq!(snap1["commit_count"], 2);

        // 3. POST /_alex/identity/revert restores Alex cleanly.
        let (c_rev, b_rev) = tcp_http_raw(addr, "POST", "/_alex/identity/revert", &h.token, None).await;
        assert_eq!(c_rev, 200, "revert failed: {b_rev}");
        let snap2: Value = serde_json::from_str(&b_rev).unwrap();
        assert_eq!(snap2["identity"]["name"], "Alex");
        assert_eq!(snap2["commit_count"], 3);

        // 4. POST /_alex/jobs -> GET /_alex/jobs -> SSE /_alex/jobs/events snapshot + live cancel!
        let (cj, bj) = tcp_http_raw(
            addr,
            "POST",
            "/_alex/jobs",
            &h.token,
            Some(json!({
                "kind": "agent.install",
                "title": "Install coding agent",
                "stage": "Checking runtime",
                "metadata": { "agent": "codex" }
            })),
        )
        .await;
        assert_eq!(cj, 201, "POST /_alex/jobs failed: {bj}");
        let created: Value = serde_json::from_str(&bj).unwrap();
        let job_id = created["job"]["id"].as_str().unwrap().to_string();

        // Connect live SSE client, verify snapshot includes job_id, then cancel and verify live SSE frame.
        let mut sse_sock = TcpStream::connect(addr).await.unwrap();
        let sse_req = format!(
            "GET /_alex/jobs/events HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {}\r\n\r\n",
            h.token
        );
        sse_sock.write_all(sse_req.as_bytes()).await.unwrap();
        let mut buf = vec![0u8; 8192];
        let n1 = tokio::time::timeout(Duration::from_secs(3), sse_sock.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let initial_chunk = String::from_utf8_lossy(&buf[..n1]).into_owned();
        assert!(initial_chunk.contains("event: snapshot"), "missing snapshot frame: {initial_chunk}");
        assert!(initial_chunk.contains(&job_id), "snapshot missing created job: {initial_chunk}");

        // Malformed double-cancel path MUST be rejected (400), NOT cancel the job!
        let (c_bad_cancel, _) = tcp_http_raw(
            addr,
            "POST",
            &format!("/_alex/jobs/{job_id}/cancel/cancel"),
            &h.token,
            None,
        )
        .await;
        assert_eq!(c_bad_cancel, 400);

        // Empty query filter MUST be rejected (400).
        let (c_empty_q, _) = tcp_http_raw(addr, "GET", "/_alex/jobs?kind=", &h.token, None).await;
        assert_eq!(c_empty_q, 400);

        // Second daemon attempting to claim the same /alex volume AND runtime dir MUST fail
        // BEFORE unlinking the running daemon's control socket or overwriting observer.addr!
        let orig_observer = std::fs::read_to_string(rt.join("observer.addr")).unwrap();
        let mut cfg_dup = DaemonConfig::from_defaults(rt.clone(), tmp.join("w"));
        cfg_dup.alex_dir = tmp.join("alex");
        cfg_dup.listen_addr = Some("127.0.0.1:0".parse().unwrap());
        cfg_dup.allow_unauthenticated = true;
        cfg_dup.enable_tools = false;
        let (_stx2, srx2) = watch::channel(false);
        assert!(start_daemon(cfg_dup, srx2).await.is_err(), "duplicate daemon on same /alex volume must fail");
        assert!(rt.join("control.sock").exists(), "duplicate daemon must not unlink live control.sock");
        assert_eq!(
            std::fs::read_to_string(rt.join("observer.addr")).unwrap(),
            orig_observer,
            "duplicate daemon must not overwrite live observer.addr"
        );

        let (cc, bc) = tcp_http_raw(
            addr,
            "POST",
            &format!("/_alex/jobs/{job_id}/cancel"),
            &h.token,
            None,
        )
        .await;
        assert_eq!(cc, 200, "cancel failed: {bc}");

        let n2 = tokio::time::timeout(Duration::from_secs(3), sse_sock.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let cancel_chunk = String::from_utf8_lossy(&buf[..n2]).into_owned();
        assert!(cancel_chunk.contains("event: job.cancelled"), "missing live cancel SSE: {cancel_chunk}");
        assert!(cancel_chunk.contains(&job_id));
        assert!(cancel_chunk.contains("\"seq\":"), "missing monotonic seq in SSE: {cancel_chunk}");

        // Percent-encoded query parameter MUST decode cleanly.
        let (cl, bl) = tcp_http_raw(addr, "GET", "/_alex/jobs?kind=agent%2Einstall&status=cancelled", &h.token, None).await;
        assert_eq!(cl, 200);
        let listed: Value = serde_json::from_str(&bl).unwrap();
        assert_eq!(listed["jobs"].as_array().unwrap().len(), 1);

        let _ = stx.send(true);
        h.wait().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    async fn tcp_http_custom(
        addr: SocketAddr,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> (u16, String, String) {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let bytes = body.unwrap_or(&[]);
        let mut req = format!("{method} {path} HTTP/1.1\r\n");
        let has_host = extra_headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host"));
        if !has_host {
            req.push_str(&format!("Host: {addr}\r\n"));
        }
        for (k, v) in extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        if !bytes.is_empty() {
            req.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n", bytes.len()));
        }
        req.push_str("\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        if !bytes.is_empty() {
            s.write_all(bytes).await.unwrap();
        }
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        (status, head.to_string(), resp_body.to_string())
    }

    #[tokio::test]
    async fn http_single_origin_spa_and_cookie_session_auth_e2e() {
        let tmp = short_test_tmp("p2a");
        let ws = tmp.join("w");
        let rt = tmp.join("r");
        let web = tmp.join("web");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(web.join("assets")).unwrap();
        std::fs::write(web.join("index.html"), "<!doctype html><div id='alex-app'></div>").unwrap();
        std::fs::write(web.join("assets/main-abc.js"), "console.log('alex');").unwrap();
        std::fs::write(web.join(".env"), "PRIVATE=1").unwrap();

        let mut cfg = DaemonConfig::from_defaults(rt.clone(), ws);
        cfg.alex_dir = tmp.join("alex");
        cfg.web_dir = Some(web.clone());
        cfg.listen_addr = Some("127.0.0.1:0".parse().unwrap());
        cfg.ws_auth_token = Some("ws-fixed-owner-token-1234567890".into());
        cfg.allow_unauthenticated = true;
        cfg.enable_tools = false;
        let (stx, srx) = watch::channel(false);
        let h = start_daemon(cfg, srx).await.unwrap();
        let addr = h.listen_addr.unwrap();

        // 1. Single-origin SPA serves /, HEAD /, /assets/*, SPA fallback, 404 on missing ext, 403 on dotfile/traversal.
        let (c_root, h_root, b_root) = tcp_http_custom(addr, "GET", "/", &[], None).await;
        assert_eq!(c_root, 200);
        assert!(h_root.contains("X-Content-Type-Options: nosniff"));
        assert!(b_root.contains("alex-app"));

        let (c_head, h_head, b_head) = tcp_http_custom(addr, "HEAD", "/", &[], None).await;
        assert_eq!(c_head, 200);
        assert!(h_head.contains("Content-Length:"));
        assert!(b_head.is_empty());

        let (c_js, h_js, b_js) = tcp_http_custom(addr, "GET", "/assets/main-abc.js", &[], None).await;
        assert_eq!(c_js, 200);
        assert!(h_js.contains("immutable"));
        assert!(b_js.contains("console.log"));

        let (c_spa, _, b_spa) = tcp_http_custom(addr, "GET", "/onboarding/beat-1", &[], None).await;
        assert_eq!(c_spa, 200);
        assert!(b_spa.contains("alex-app"));

        let (c_miss, _, _) = tcp_http_custom(addr, "GET", "/assets/missing.js", &[], None).await;
        assert_eq!(c_miss, 404);
        let (c_head_miss, _, b_head_miss) = tcp_http_custom(addr, "HEAD", "/assets/missing.js", &[], None).await;
        assert_eq!(c_head_miss, 404);
        assert!(b_head_miss.is_empty(), "HEAD 404 must not emit body");
        let (c_dot, _, _) = tcp_http_custom(addr, "GET", "/.env", &[], None).await;
        assert_eq!(c_dot, 403);
        let (c_head_dot, _, b_head_dot) = tcp_http_custom(addr, "HEAD", "/.env", &[], None).await;
        assert_eq!(c_head_dot, 403);
        assert!(b_head_dot.is_empty(), "HEAD 403 must not emit body");
        let (c_trav, _, _) = tcp_http_custom(addr, "GET", "/../etc/passwd", &[], None).await;
        assert_eq!(c_trav, 403);

        // Percent-encoded query-string token MUST be rejected centrally across API paths (400).
        let (c_enc_tok, _, _) = tcp_http_custom(addr, "GET", "/_alex/identity?%74oken=leak", &[], None).await;
        assert_eq!(c_enc_tok, 400);

        // 2. Protected API rejects unauthenticated; session check reports authenticated=false.
        let (c_unauth, _, _) = tcp_http_custom(addr, "GET", "/_alex/identity", &[], None).await;
        assert_eq!(c_unauth, 401);
        let (c_sess0, _, b_sess0) = tcp_http_custom(addr, "GET", "/_alex/auth/session", &[], None).await;
        assert_eq!(c_sess0, 200);
        assert_eq!(serde_json::from_str::<Value>(&b_sess0).unwrap()["authenticated"], false);

        // 3. Login rejects query token (400), cross-site origin (403), and wrong token (401).
        let (c_qtok, _, _) = tcp_http_custom(addr, "POST", "/_alex/auth/login?token=abc", &[], None).await;
        assert_eq!(c_qtok, 400);
        let login_body = serde_json::to_vec(&json!({ "token": h.token })).unwrap();
        let (c_xlogin, _, _) = tcp_http_custom(
            addr,
            "POST",
            "/_alex/auth/login",
            &[("Host", "alex.example.test"), ("Origin", "https://evil.test"), ("X-Forwarded-Proto", "https")],
            Some(&login_body),
        )
        .await;
        assert_eq!(c_xlogin, 403);
        let bad_login = serde_json::to_vec(&json!({ "token": "wrong-token" })).unwrap();
        let (c_bad, _, _) = tcp_http_custom(addr, "POST", "/_alex/auth/login", &[], Some(&bad_login)).await;
        assert_eq!(c_bad, 401);

        // 4. Valid HTTPS login mints Secure HttpOnly SameSite=Lax cookie + csrf_token.
        let (c_ok, h_ok, b_ok) = tcp_http_custom(
            addr,
            "POST",
            "/_alex/auth/login",
            &[("Host", "alex.example.test"), ("Origin", "https://alex.example.test"), ("X-Forwarded-Proto", "https")],
            Some(&login_body),
        )
        .await;
        assert_eq!(c_ok, 200, "login failed: {b_ok}");
        let set_cookie_line = h_ok
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
            .expect("missing Set-Cookie header");
        assert!(set_cookie_line.contains("HttpOnly"));
        assert!(set_cookie_line.contains("SameSite=Lax"));
        assert!(set_cookie_line.contains("Secure"));
        let cookie_pair = set_cookie_line
            .split_once(':')
            .unwrap()
            .1
            .trim()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let login_json: Value = serde_json::from_str(&b_ok).unwrap();
        let csrf_token = login_json["csrf_token"].as_str().unwrap().to_string();

        // 5. Cookie authenticates GET /_alex/identity (same-origin) and blocks cross-site reads (403).
        let (c_id_ok, _, b_id_ok) = tcp_http_custom(
            addr,
            "GET",
            "/_alex/identity",
            &[("Host", "alex.example.test"), ("Cookie", &cookie_pair), ("X-Forwarded-Proto", "https")],
            None,
        )
        .await;
        assert_eq!(c_id_ok, 200, "cookie GET /_alex/identity failed: {b_id_ok}");
        let (c_id_xs, _, _) = tcp_http_custom(
            addr,
            "GET",
            "/_alex/identity",
            &[("Host", "alex.example.test"), ("Cookie", &cookie_pair), ("Sec-Fetch-Site", "cross-site")],
            None,
        )
        .await;
        assert_eq!(c_id_xs, 403);

        // 6. Cookie-authenticated mutating POST blocks cross-site Origin & missing Origin/CSRF, accepts same-origin or X-Alex-Csrf.
        let job_body = serde_json::to_vec(&json!({ "kind": "pet.studio", "title": "compose pet" })).unwrap();
        let (c_csrf_miss, _, _) = tcp_http_custom(
            addr,
            "POST",
            "/_alex/jobs",
            &[("Host", "alex.example.test"), ("Cookie", &cookie_pair), ("X-Forwarded-Proto", "https")],
            Some(&job_body),
        )
        .await;
        assert_eq!(c_csrf_miss, 403);
        let (c_csrf_evil, _, _) = tcp_http_custom(
            addr,
            "POST",
            "/_alex/jobs",
            &[
                ("Host", "alex.example.test"),
                ("Cookie", &cookie_pair),
                ("Origin", "https://evil.test"),
                ("X-Forwarded-Proto", "https"),
            ],
            Some(&job_body),
        )
        .await;
        assert_eq!(c_csrf_evil, 403);
        let (c_csrf_ok, _, _) = tcp_http_custom(
            addr,
            "POST",
            "/_alex/jobs",
            &[
                ("Host", "alex.example.test"),
                ("Cookie", &cookie_pair),
                ("X-Alex-Csrf", &csrf_token),
                ("X-Forwarded-Proto", "https"),
            ],
            Some(&job_body),
        )
        .await;
        assert_eq!(c_csrf_ok, 201);

        // 7. WebSocket upgrade blocks query token (400), missing Origin (403), cross-site Origin (403), and allows cookie + same-origin (101).
        let ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
        let (c_ws_q, _, _) = tcp_http_custom(
            addr,
            "GET",
            "/v1/live?token=leak",
            &[("Upgrade", "websocket"), ("Connection", "Upgrade"), ("Sec-WebSocket-Key", ws_key)],
            None,
        )
        .await;
        assert_eq!(c_ws_q, 400);
        let (c_ws_no_orig, _, _) = tcp_http_custom(
            addr,
            "GET",
            "/v1/live",
            &[
                ("Host", "alex.example.test"),
                ("Cookie", &cookie_pair),
                ("X-Forwarded-Proto", "https"),
                ("Upgrade", "websocket"),
                ("Connection", "Upgrade"),
                ("Sec-WebSocket-Key", ws_key),
            ],
            None,
        )
        .await;
        assert_eq!(c_ws_no_orig, 403);
        let (c_ws_evil, _, _) = tcp_http_custom(
            addr,
            "GET",
            "/v1/live",
            &[
                ("Host", "alex.example.test"),
                ("Origin", "https://evil.test"),
                ("Cookie", &cookie_pair),
                ("X-Forwarded-Proto", "https"),
                ("Upgrade", "websocket"),
                ("Connection", "Upgrade"),
                ("Sec-WebSocket-Key", ws_key),
            ],
            None,
        )
        .await;
        assert_eq!(c_ws_evil, 403);

        // Cookie + matching HTTPS Origin succeeds with 101 Switching Protocols!
        let mut ws_sock = TcpStream::connect(addr).await.unwrap();
        let ws_req = format!(
            "GET /v1/live HTTP/1.1\r\nHost: alex.example.test\r\nOrigin: https://alex.example.test\r\nX-Forwarded-Proto: https\r\nCookie: {cookie_pair}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        ws_sock.write_all(ws_req.as_bytes()).await.unwrap();
        let mut ws_buf = vec![0u8; 512];
        let wn = tokio::time::timeout(Duration::from_secs(3), ws_sock.read(&mut ws_buf))
            .await
            .unwrap()
            .unwrap();
        let ws_resp = String::from_utf8_lossy(&ws_buf[..wn]);
        assert!(ws_resp.starts_with("HTTP/1.1 101"), "expected 101 WS upgrade with cookie, got: {ws_resp}");
        drop(ws_sock);

        // 8. Cross-site cookie-less logout MUST be refused (403) WITHOUT emitting Set-Cookie!
        let (c_xlogout_nocookie, h_xlogout_nocookie, _) = tcp_http_custom(
            addr,
            "POST",
            "/_alex/auth/logout",
            &[
                ("Host", "alex.example.test"),
                ("Origin", "https://evil.test"),
                ("Sec-Fetch-Site", "cross-site"),
            ],
            None,
        )
        .await;
        assert_eq!(c_xlogout_nocookie, 403);
        assert!(
            !h_xlogout_nocookie.to_ascii_lowercase().contains("set-cookie:"),
            "cross-site logout refusal must never emit Set-Cookie"
        );
        // Untrusted X-Forwarded-Proto: http on non-loopback host MUST NOT strip Secure from login cookie!
        let (c_proto_spoof, h_proto_spoof, _) = tcp_http_custom(
            addr,
            "POST",
            "/_alex/auth/login",
            &[
                ("Host", "alex.example.test"),
                ("Origin", "https://alex.example.test"),
                ("X-Forwarded-Proto", "http"),
            ],
            Some(&login_body),
        )
        .await;
        assert_eq!(c_proto_spoof, 200);
        assert!(
            h_proto_spoof.contains("Secure"),
            "X-Forwarded-Proto: http must not strip Secure on non-loopback host"
        );

        let (c_xlogout, _, _) = tcp_http_custom(
            addr,
            "POST",
            "/_alex/auth/logout",
            &[
                ("Host", "alex.example.test"),
                ("Origin", "https://evil.test"),
                ("Cookie", &cookie_pair),
                ("X-Forwarded-Proto", "https"),
            ],
            None,
        )
        .await;
        assert_eq!(c_xlogout, 403);
        let (c_logout, h_logout, _) = tcp_http_custom(
            addr,
            "POST",
            "/_alex/auth/logout",
            &[
                ("Host", "alex.example.test"),
                ("Origin", "https://alex.example.test"),
                ("Cookie", &cookie_pair),
                ("X-Forwarded-Proto", "https"),
            ],
            None,
        )
        .await;
        assert_eq!(c_logout, 200);
        assert!(h_logout.contains("Max-Age=0"));
        let (c_revoked, _, _) = tcp_http_custom(
            addr,
            "GET",
            "/_alex/identity",
            &[("Host", "alex.example.test"), ("Cookie", &cookie_pair), ("X-Forwarded-Proto", "https")],
            None,
        )
        .await;
        assert_eq!(c_revoked, 401);

        // 9. Loopback SPA mode with ws_auth_token=None MUST still require owner auth on browser WS upgrades!
        let mut cfg_lb = DaemonConfig::from_defaults(tmp.join("r_lb"), tmp.join("w"));
        cfg_lb.alex_dir = tmp.join("alex_lb");
        cfg_lb.web_dir = Some(web.clone());
        cfg_lb.listen_addr = Some("127.0.0.1:0".parse().unwrap());
        cfg_lb.ws_auth_token = None;
        cfg_lb.allow_unauthenticated = true;
        cfg_lb.enable_tools = false;
        let (stx_lb, srx_lb) = watch::channel(false);
        let h_lb = start_daemon(cfg_lb, srx_lb).await.unwrap();
        let addr_lb = h_lb.listen_addr.unwrap();
        let (c_lb_ws_unauth, _, _) = tcp_http_custom(
            addr_lb,
            "GET",
            "/v1/live",
            &[
                ("Host", &addr_lb.to_string()),
                ("Origin", &format!("http://{addr_lb}")),
                ("Upgrade", "websocket"),
                ("Connection", "Upgrade"),
                ("Sec-WebSocket-Key", ws_key),
            ],
            None,
        )
        .await;
        assert_eq!(c_lb_ws_unauth, 401, "loopback SPA browser WS without session must be 401");
        let _ = stx_lb.send(true);
        h_lb.wait().await;

        let _ = stx.send(true);
        h.wait().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn http_and_ws_coding_agents_oauth_relay_and_terminal_bridge_e2e() {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message;

        let tmp = short_test_tmp("p2d");
        let ws = tmp.join("w");
        let rt = tmp.join("r");
        std::fs::create_dir_all(&ws).unwrap();

        let mut cfg = DaemonConfig::from_defaults(rt.clone(), ws);
        cfg.alex_dir = tmp.join("alex");
        cfg.listen_addr = Some("127.0.0.1:0".parse().unwrap());
        cfg.allow_unauthenticated = true;
        cfg.enable_tools = false;
        let (stx, srx) = watch::channel(false);
        let h = start_daemon(cfg, srx).await.unwrap();
        let addr = h.listen_addr.unwrap();

        // 1. GET /_alex/agents reports claude, codex, agy with isolated /alex/runtime/auth/<agent> homes.
        let (ca, ba) = tcp_http_raw(addr, "GET", "/_alex/agents", &h.token, None).await;
        assert_eq!(ca, 200, "GET /_alex/agents failed: {ba}");
        let agents_json: Value = serde_json::from_str(&ba).unwrap();
        let arr = agents_json["agents"].as_array().unwrap();
        assert_eq!(arr.len(), 3);
        assert!(arr.iter().any(|a| a["id"] == "claude"));
        assert!(arr.iter().any(|a| a["id"] == "codex"));
        assert!(arr.iter().any(|a| a["id"] == "agy"));

        // 2. OAuth relay registration MUST fail (409) when no active sign-in session exists!
        let cb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cb_port = cb_listener.local_addr().unwrap().port();
        let (c_no_login, _) = tcp_http_raw(
            addr,
            "POST",
            "/_alex/agents/agy/oauth-relay/register",
            &h.token,
            Some(json!({ "port": cb_port, "path": "/cb", "state": "st-42" })),
        )
        .await;
        assert_eq!(c_no_login, 409, "oauth-relay register must require an active sign-in session");

        // 3. WSS /_alex/jobs/terminal/:id enforces auth (401) and routes BEFORE Codex WS (404 on unknown id).
        let ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
        let (c_ws_unauth, _, _) = tcp_http_custom(
            addr,
            "GET",
            "/_alex/jobs/terminal/job-missing",
            &[("Upgrade", "websocket"), ("Connection", "Upgrade"), ("Sec-WebSocket-Key", ws_key)],
            None,
        )
        .await;
        assert_eq!(c_ws_unauth, 401);

        let auth_hdr = format!("Bearer {}", h.token);
        let (c_ws_404, _, _) = tcp_http_custom(
            addr,
            "GET",
            "/_alex/jobs/terminal/job-missing",
            &[
                ("Authorization", &auth_hdr),
                ("Upgrade", "websocket"),
                ("Connection", "Upgrade"),
                ("Sec-WebSocket-Key", ws_key),
            ],
            None,
        )
        .await;
        assert_eq!(c_ws_404, 404, "terminal WS must route BEFORE generic Codex WS");

        // 4. Live end-to-end login + OAuth relay + delegation + WebSocket <-> isolated herdr-core PTY bridge!
        let layout = AlexVolumeLayout::new(tmp.join("alex"));
        let hc = HcRuntime::new(layout.clone());
        if hc.resolve_bin_no_download().await.is_some() {
            // Install tiny fake `agy` and `codex` CLIs inside `<alex>/runtime/tools/` for offline E2E.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let fake_agy = layout.tools_dir.join("agy");
                std::fs::write(&fake_agy, "#!/bin/sh\necho LOGIN_READY && cat\n").unwrap();
                std::fs::set_permissions(&fake_agy, std::fs::Permissions::from_mode(0o755)).unwrap();
                let fake_codex = layout.tools_dir.join("codex");
                std::fs::write(&fake_codex, "#!/bin/sh\necho ALEX_WS_BANNER && cat\n").unwrap();
                std::fs::set_permissions(&fake_codex, std::fs::Permissions::from_mode(0o755)).unwrap();
            }

            // Start a real auth_mode=true login session for `agy` -> unlocks OAuth relay for `agy`!
            let (c_login, b_login) = tcp_http_raw(addr, "POST", "/_alex/agents/agy/login", &h.token, None).await;
            assert_eq!(c_login, 201, "POST /_alex/agents/agy/login failed: {b_login}");
            let login_json: Value = serde_json::from_str(&b_login).unwrap();
            let login_job_id = login_json["job"]["id"].as_str().unwrap().to_string();
            let login_tid = login_json["job"]["terminal_id"].as_str().unwrap().to_string();

            // Custom job trying to attach to the active sign-in terminal MUST be refused (409)!
            let (c_spoof, _) = tcp_http_raw(
                addr,
                "POST",
                "/_alex/jobs",
                &h.token,
                Some(json!({
                    "kind": "code.delegate",
                    "title": "spoof auth",
                    "terminal_id": login_tid,
                    "metadata": { "auth_mode": false }
                })),
            )
            .await;
            assert_eq!(c_spoof, 409, "POST /_alex/jobs must refuse active sign-in terminal_id");

            // Registering Alex's own daemon port MUST fail (400).
            let (c_self_port, _) = tcp_http_raw(
                addr,
                "POST",
                "/_alex/agents/agy/oauth-relay/register",
                &h.token,
                Some(json!({ "port": addr.port(), "path": "/cb", "state": "st-42" })),
            )
            .await;
            assert_eq!(c_self_port, 400);

            // Malformed payload MUST NOT echo submitted secret text in error response!
            let (c_bad_json, b_bad_json) = tcp_http_raw(
                addr,
                "POST",
                "/_alex/agents/agy/oauth-relay/complete",
                &h.token,
                Some(json!({ "wrong": "TOP_SECRET_OAUTH_CODE_999" })),
            )
            .await;
            assert_eq!(c_bad_json, 400);
            assert!(
                !b_bad_json.contains("TOP_SECRET_OAUTH_CODE_999"),
                "error must never echo submitted OAuth payload"
            );

            // Valid registration + SSRF rejection + loopback relay + single-use replay rejection!
            let (cr, br) = tcp_http_raw(
                addr,
                "POST",
                "/_alex/agents/agy/oauth-relay/register",
                &h.token,
                Some(json!({ "port": cb_port, "path": "/cb", "state": "st-42" })),
            )
            .await;
            assert_eq!(cr, 201, "oauth-relay register failed: {br}");
            let relay_id = serde_json::from_str::<Value>(&br).unwrap()["relay_id"]
                .as_str()
                .unwrap()
                .to_string();

            let (c_ssrf, _) = tcp_http_raw(
                addr,
                "POST",
                "/_alex/agents/agy/oauth-relay/complete",
                &h.token,
                Some(json!({
                    "relay_id": relay_id,
                    "redirect_url": format!("http://169.254.169.254:{cb_port}/cb?state=st-42")
                })),
            )
            .await;
            assert_eq!(c_ssrf, 400);

            let cb_srv = tokio::spawn(async move {
                let (mut s, _) = cb_listener.accept().await.unwrap();
                let mut b = [0u8; 1024];
                let _ = s.read(&mut b).await.unwrap();
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    .await
                    .unwrap();
            });
            let (c_rel, b_rel) = tcp_http_raw(
                addr,
                "POST",
                "/_alex/agents/agy/oauth-relay/complete",
                &h.token,
                Some(json!({
                    "relay_id": relay_id,
                    "redirect_url": format!("http://127.0.0.1:{cb_port}/cb?code=secret&state=st-42")
                })),
            )
            .await;
            assert_eq!(c_rel, 200, "valid oauth relay failed: {b_rel}");
            assert!(!b_rel.contains("secret"), "relay response must never echo OAuth code");
            cb_srv.await.unwrap();

            let (c_replay, _) = tcp_http_raw(
                addr,
                "POST",
                "/_alex/agents/agy/oauth-relay/complete",
                &h.token,
                Some(json!({
                    "relay_id": relay_id,
                    "redirect_url": format!("http://127.0.0.1:{cb_port}/cb?code=secret&state=st-42")
                })),
            )
            .await;
            assert_eq!(c_replay, 404, "single-use OAuth relay must reject replay");

            // Cancel login job so its PTY cleans up cleanly.
            let _ = tcp_http_raw(
                addr,
                "POST",
                &format!("/_alex/jobs/{login_job_id}/cancel"),
                &h.token,
                None,
            )
            .await;

            // Delegate a real task to `codex` -> owns its terminal in `managed_terminals`!
            let (cd, bd) = tcp_http_raw(
                addr,
                "POST",
                "/_alex/agents/codex/delegate",
                &h.token,
                Some(json!({
                    "prompt": "inspect workspace",
                    "title": "Watch live delegation"
                })),
            )
            .await;
            assert_eq!(cd, 201, "POST /_alex/agents/codex/delegate failed: {bd}");
            let del_json: Value = serde_json::from_str(&bd).unwrap();
            let job_id = del_json["job"]["id"].as_str().unwrap().to_string();
            let tid = del_json["job"]["terminal_id"].as_str().unwrap().to_string();

            let mut ws_req = tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(
                format!("ws://{addr}/_alex/jobs/terminal/{job_id}"),
            )
            .unwrap();
            ws_req.headers_mut().insert(
                "Authorization",
                auth_hdr.parse().unwrap(),
            );
            let (mut ws_stream, resp) = tokio_tungstenite::connect_async(ws_req).await.expect("ws connect");
            assert_eq!(resp.status().as_u16(), 101);

            // First text frame MUST be attached with observe=true.
            let first = tokio::time::timeout(Duration::from_secs(5), ws_stream.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let first_json: Value = serde_json::from_str(first.to_text().unwrap()).unwrap();
            assert_eq!(first_json["type"], "attached");
            assert_eq!(first_json["observe"], true);

            // Attempt input while observe=true -> MUST be refused with error frame!
            ws_stream
                .send(Message::Text(json!({ "type": "input", "data": "blocked\n" }).to_string().into()))
                .await
                .unwrap();
            let mut saw_refusal = false;
            for _ in 0..8 {
                let m = tokio::time::timeout(Duration::from_secs(3), ws_stream.next())
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                if let Message::Text(t) = m
                    && t.contains("read-only observe mode")
                {
                    saw_refusal = true;
                    break;
                }
            }
            assert!(saw_refusal, "observe=true must refuse terminal input");

            // Take over -> observe becomes false -> send input -> receive echoed binary frame!
            ws_stream
                .send(Message::Text(json!({ "type": "take_over", "cols": 100, "rows": 30 }).to_string().into()))
                .await
                .unwrap();
            let mut took_over = false;
            for _ in 0..8 {
                let m = tokio::time::timeout(Duration::from_secs(3), ws_stream.next())
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                if let Message::Text(t) = m
                    && let Ok(v) = serde_json::from_str::<Value>(t.as_str())
                    && v["type"] == "attached"
                    && v["observe"] == false
                {
                    took_over = true;
                    break;
                }
            }
            assert!(took_over, "take_over must re-attach with observe=false");

            ws_stream
                .send(Message::Text(
                    json!({ "type": "input", "data": "ALEX_WS_TERMINAL_OK\n" }).to_string().into(),
                ))
                .await
                .unwrap();
            let mut echoed = String::new();
            for _ in 0..12 {
                let m = tokio::time::timeout(Duration::from_secs(3), ws_stream.next())
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                if let Message::Binary(b) = m {
                    echoed.push_str(&String::from_utf8_lossy(&b));
                    if echoed.contains("ALEX_WS_TERMINAL_OK") {
                        break;
                    }
                }
            }
            assert!(echoed.contains("ALEX_WS_TERMINAL_OK"), "missing terminal echo: {echoed}");

            // Close inspector WebSocket cleanly -> underlying herdr-core terminal MUST stay live!
            let _ = ws_stream.close(None).await;
            drop(ws_stream);
            tokio::time::sleep(Duration::from_millis(100)).await;
            let mut c = hc.connect_framed().await.unwrap();
            let st = c.call("terminal.get", json!({ "terminal": tid })).await.unwrap();
            assert_eq!(st["state"], "live", "closing WS inspector must not kill terminal");
            c.close().await;
            let _ = hc.kill_terminal(&tid).await;
            let _ = hc.stop_server().await;
        }

        let _ = stx.send(true);
        h.wait().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn flight_recorder_end_user_isolation_doctor_bundle_and_sse_auth_revocation_e2e() {
        let tmp = short_test_tmp("fr-e2e");
        let ws = tmp.join("w");
        let rt = tmp.join("r");
        std::fs::create_dir_all(&ws).unwrap();
        let secret = "fr-e2e-owner-secret-token";
        let mut cfg = DaemonConfig::from_defaults(rt, ws);
        cfg.listen_addr = Some("127.0.0.1:0".parse().unwrap());
        cfg.alex_dir = tmp.join("alex");
        cfg.evolution_dir = Some(tmp.join("evolution"));
        cfg.enable_journal = false;
        cfg.ws_auth_token = Some(secret.into());

        let (stx, srx) = watch::channel(false);
        let h = start_daemon(cfg, srx).await.unwrap();
        let addr = h.listen_addr.expect("listen addr");
        let secret = h.token.as_str();

        // 1. EndUser AND unknown/spoofed caller roles MUST fail closed with 403 on all diagnostic routes!
        for role in ["end_user", "operator", "superadmin"] {
            for path in [
                "/_alex/doctor/bundle",
                "/_alex/flight-recorder",
                "/_alex/flight-recorder/events",
            ] {
                let raw = format!(
                    "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {secret}\r\nX-Alex-Caller-Role: {role}\r\nConnection: close\r\n\r\n"
                );
                let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
                s.write_all(raw.as_bytes()).await.unwrap();
                let mut resp = Vec::new();
                s.read_to_end(&mut resp).await.unwrap();
                let resp_str = String::from_utf8_lossy(&resp);
                assert!(
                    resp_str.starts_with("HTTP/1.1 403 "),
                    "Role `{role}` must fail closed with 403 on {path}, got: {resp_str}"
                );
            }
        }

        // 2. Owner cookie login -> open SSE on /_alex/flight-recorder/events -> POST /_alex/auth/logout ->
        //    SSE stream MUST terminate immediately upon auth revocation!
        let login_body = json!({ "token": secret }).to_string();
        let login_raw = format!(
            "POST /_alex/auth/login HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            login_body.len(),
            login_body
        );
        let mut ls = tokio::net::TcpStream::connect(addr).await.unwrap();
        ls.write_all(login_raw.as_bytes()).await.unwrap();
        let mut lresp = Vec::new();
        ls.read_to_end(&mut lresp).await.unwrap();
        let lstr = String::from_utf8_lossy(&lresp);
        assert!(lstr.starts_with("HTTP/1.1 200 "), "login failed: {lstr}");
        let cookie_pair = lstr
            .lines()
            .find_map(|line| {
                let lower = line.to_ascii_lowercase();
                if lower.starts_with("set-cookie:") {
                    line.split_once(':')?.1.trim().split(';').next().map(str::to_string)
                } else {
                    None
                }
            })
            .expect("Set-Cookie alex_session");
        let lbody: Value = serde_json::from_str(lstr.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let csrf = lbody["csrf_token"].as_str().unwrap().to_string();

        // Open authenticated SSE stream on /_alex/flight-recorder/events
        let mut sse = tokio::net::TcpStream::connect(addr).await.unwrap();
        let sse_req = format!(
            "GET /_alex/flight-recorder/events HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\nCookie: {cookie_pair}\r\n\r\n"
        );
        sse.write_all(sse_req.as_bytes()).await.unwrap();
        let mut first_buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(3), sse.read(&mut first_buf))
            .await
            .unwrap()
            .unwrap();
        let first_chunk = String::from_utf8_lossy(&first_buf[..n]);
        assert!(first_chunk.contains("200 OK") && first_chunk.contains("event: snapshot"), "sse init: {first_chunk}");

        // Now revoke session via POST /_alex/auth/logout -> open SSE MUST close immediately!
        let logout_raw = format!(
            "POST /_alex/auth/logout HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\nCookie: {cookie_pair}\r\nX-Alex-Csrf: {csrf}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let mut out_s = tokio::net::TcpStream::connect(addr).await.unwrap();
        out_s.write_all(logout_raw.as_bytes()).await.unwrap();
        let mut out_resp = Vec::new();
        out_s.read_to_end(&mut out_resp).await.unwrap();
        assert!(String::from_utf8_lossy(&out_resp).starts_with("HTTP/1.1 200 "));

        // SSE stream must hit EOF cleanly within 2s (immediate revocation on auth change)!
        let mut tail = Vec::new();
        let eof_res = tokio::time::timeout(Duration::from_secs(2), sse.read_to_end(&mut tail)).await;
        assert!(eof_res.is_ok(), "SSE stream must terminate immediately on logout");
        assert!(
            !String::from_utf8_lossy(&tail).contains("fault."),
            "revoked stream must receive zero post-logout events"
        );

        // 3. Owner GET /_alex/flight-recorder returns 200 OK with alex.flight_recorder.v1 schema!
        let (code, body_raw) = tcp_http_raw(addr, "GET", "/_alex/flight-recorder", secret, None).await;
        assert_eq!(code, 200);
        let body: Value = serde_json::from_str(&body_raw).unwrap();
        assert_eq!(body["schema"], json!(crate::flight_recorder::FLIGHT_RECORDER_SCHEMA_V1));

        // 4. RFC 0008 PR 8B HTTP gates:
        //    - GET /_alex/diagnose/policy returns safe defaults (confirm, allow_external=false)
        //    - EndUser is 403 on GET/PUT /_alex/diagnose/policy & POST /_alex/diagnose/run
        //    - Owner PUT /_alex/diagnose/policy persists strictly at /alex/runtime/diagnose_policy.json (outside /alex/repo)
        //    - Raw POST /_alex/jobs refuses spoofed kind="diagnose.incident" (400)
        let (c_pol, b_pol) = tcp_http_raw(addr, "GET", "/_alex/diagnose/policy", secret, None).await;
        assert_eq!(c_pol, 200, "GET /_alex/diagnose/policy: {b_pol}");
        let pol_json: Value = serde_json::from_str(&b_pol).unwrap();
        assert_eq!(pol_json["policy"]["mode"], json!("confirm"));
        assert_eq!(pol_json["policy"]["allow_external_provider_analysis"], json!(false));

        let bearer_hdr = format!("Bearer {secret}");
        let (c_eu_pol, _, _) = tcp_http_custom(
            addr,
            "GET",
            "/_alex/diagnose/policy",
            &[("Authorization", &bearer_hdr), ("X-Alex-Caller-Role", "end_user")],
            None,
        )
        .await;
        assert_eq!(c_eu_pol, 403);

        let mut next_pol = pol_json["policy"].clone();
        next_pol["pinned_agent_repo"] = json!("acme-org/private-agent");
        let (c_put, b_put) = tcp_http_raw(addr, "PUT", "/_alex/diagnose/policy", secret, Some(next_pol)).await;
        assert_eq!(c_put, 200, "PUT /_alex/diagnose/policy: {b_put}");
        assert!(tmp.join("alex/runtime/diagnose_policy.json").is_file());
        assert!(!tmp.join("alex/repo/diagnose_policy.json").exists());

        let (c_spoof_diag, _) = tcp_http_raw(
            addr,
            "POST",
            "/_alex/jobs",
            secret,
            Some(json!({ "kind": "diagnose.incident", "title": "bypass" })),
        )
        .await;
        assert_eq!(c_spoof_diag, 400, "POST /_alex/jobs must refuse spoofed diagnose.incident");

        let (c_no_inc, _) = tcp_http_raw(addr, "POST", "/_alex/diagnose/run", secret, Some(json!({}))).await;
        assert_eq!(c_no_inc, 404);

        let _ = stx.send(true);
        h.wait().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn http_jobs_routes_enforce_privileged_scope_and_sse_logout_revocation() {
        let tmp = short_test_tmp("jobs-scope");
        let ws = tmp.join("w");
        let rt = tmp.join("r");
        std::fs::create_dir_all(&ws).unwrap();
        let secret_init = "jobs-scope-sse-secret-1234";
        let mut cfg = DaemonConfig::from_defaults(rt, ws);
        cfg.listen_addr = Some("127.0.0.1:0".parse().unwrap());
        cfg.alex_dir = tmp.join("alex");
        cfg.evolution_dir = Some(tmp.join("evolution"));
        cfg.enable_journal = false;
        cfg.ws_auth_token = Some(secret_init.into());

        let (stx, srx) = watch::channel(false);
        let h = start_daemon(cfg, srx).await.unwrap();
        let addr = h.listen_addr.expect("listen addr");
        let secret = h.token.as_str();

        // Owner creates a job to obtain a real job_id.
        let (c_create, b_create) = tcp_http_raw(
            addr,
            "POST",
            "/_alex/jobs",
            secret,
            Some(json!({ "kind": "agent.install", "title": "Scope gate probe" })),
        )
        .await;
        assert_eq!(c_create, 201, "owner POST /_alex/jobs failed: {b_create}");
        let job_id = serde_json::from_str::<Value>(&b_create).unwrap()["job"]["id"]
            .as_str()
            .unwrap()
            .to_string();

        // EndUser MUST get 403 on all 5 /_alex/jobs* endpoints.
        let bearer_hdr = format!("Bearer {secret}");
        let eu_hdrs = [
            ("Authorization", bearer_hdr.as_str()),
            ("X-Alex-Caller-Role", "end_user"),
        ];
        let post_payload = serde_json::to_vec(&json!({ "kind": "agent.install", "title": "eu denied" })).unwrap();
        for (method, path, body) in [
            ("POST", "/_alex/jobs".to_string(), Some(post_payload.as_slice())),
            ("GET", "/_alex/jobs".to_string(), None),
            ("GET", format!("/_alex/jobs/{job_id}"), None),
            ("GET", "/_alex/jobs/events".to_string(), None),
            ("POST", format!("/_alex/jobs/{job_id}/cancel"), None),
        ] {
            let (code, _, resp_body) = tcp_http_custom(addr, method, &path, &eu_hdrs, body).await;
            assert_eq!(
                code, 403,
                "EndUser must be forbidden on {method} {path}, got {code}: {resp_body}"
            );
        }

        // Owner cookie login -> open GET /_alex/jobs/events -> logout -> SSE MUST terminate immediately!
        let login_body = serde_json::to_vec(&json!({ "token": secret })).unwrap();
        let login_raw = format!(
            "POST /_alex/auth/login HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            login_body.len()
        );
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(login_raw.as_bytes()).await.unwrap();
        s.write_all(&login_body).await.unwrap();
        let mut lresp = Vec::new();
        s.read_to_end(&mut lresp).await.unwrap();
        let lstr = String::from_utf8_lossy(&lresp).to_string();
        let cookie_pair = lstr
            .lines()
            .find_map(|l| {
                let lower = l.to_ascii_lowercase();
                lower
                    .starts_with("set-cookie:")
                    .then(|| l.split_once(':').map(|(_, v)| v.trim().split(';').next().unwrap_or("").to_string()))
                    .flatten()
            })
            .expect("Set-Cookie alex_session");
        let lbody: Value = serde_json::from_str(lstr.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let csrf = lbody["csrf_token"].as_str().unwrap().to_string();

        let mut sse = tokio::net::TcpStream::connect(addr).await.unwrap();
        let sse_req = format!(
            "GET /_alex/jobs/events HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\nCookie: {cookie_pair}\r\n\r\n"
        );
        sse.write_all(sse_req.as_bytes()).await.unwrap();
        let mut first_buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(3), sse.read(&mut first_buf))
            .await
            .unwrap()
            .unwrap();
        let first_chunk = String::from_utf8_lossy(&first_buf[..n]);
        assert!(
            first_chunk.contains("200 OK") && first_chunk.contains("event: snapshot"),
            "jobs sse init: {first_chunk}"
        );

        let logout_raw = format!(
            "POST /_alex/auth/logout HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\nCookie: {cookie_pair}\r\nX-Alex-Csrf: {csrf}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let mut out_s = tokio::net::TcpStream::connect(addr).await.unwrap();
        out_s.write_all(logout_raw.as_bytes()).await.unwrap();
        let mut out_resp = Vec::new();
        out_s.read_to_end(&mut out_resp).await.unwrap();
        assert!(String::from_utf8_lossy(&out_resp).starts_with("HTTP/1.1 200 "));

        let mut tail = Vec::new();
        let eof_res = tokio::time::timeout(Duration::from_secs(2), sse.read_to_end(&mut tail)).await;
        assert!(eof_res.is_ok(), "jobs SSE stream must terminate immediately on logout");

        let _ = stx.send(true);
        h.wait().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn rfc0009_supervision_curator_isolation_dual_takeover_409_csp_icon_and_sse_revocation_e2e() {
        use crate::supervision::{ConversationBucket, ConversationMessage};

        let tmp = short_test_tmp("rfc9-e2e");
        let ws = tmp.join("w");
        let rt = tmp.join("r");
        let alex_dir = tmp.join("alex");
        std::fs::create_dir_all(ws.join(".alex/workflows/custom_clean")).unwrap();
        std::fs::create_dir_all(ws.join(".alex/workflows/custom_xss")).unwrap();
        std::fs::create_dir_all(alex_dir.join("repo")).unwrap();
        let soul_path = alex_dir.join("repo/SOUL.md");
        std::fs::write(&soul_path, "Immutable repo SOUL.md").unwrap();

        // Clean monochrome SVG manifest + malicious XSS SVG manifest.
        std::fs::write(
            ws.join(".alex/workflows/custom_clean/workflow.json"),
            r#"{"kind":"custom.clean","ui":{"icon":"activity","icon_file":"icon.svg","label":"Clean Flow","inspect":"job"}}"#,
        )
        .unwrap();
        std::fs::write(
            ws.join(".alex/workflows/custom_clean/icon.svg"),
            r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M4 12h16"/></svg>"#,
        )
        .unwrap();
        std::fs::write(
            ws.join(".alex/workflows/custom_xss/workflow.json"),
            r#"{"kind":"custom.xss","ui":{"icon":"activity","icon_file":"icon.svg","label":"Bad Flow","inspect":"job"}}"#,
        )
        .unwrap();
        std::fs::write(
            ws.join(".alex/workflows/custom_xss/icon.svg"),
            r#"<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>"#,
        )
        .unwrap();

        let secret = "rfc9-e2e-owner-secret-token";
        // Spin up a tiny mock OpenAI SSE backend so we prove REAL live AI inference ->
        // human takeover AI suspension (0 upstream LLM calls!) -> human delivery -> handback AI resume!
        let llm_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let llm_calls_srv = Arc::clone(&llm_calls);
        let llm_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let llm_addr = llm_listener.local_addr().unwrap();
        let llm_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = llm_listener.accept().await else {
                    break;
                };
                let calls = Arc::clone(&llm_calls_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let _ = s.read(&mut buf).await;
                    let n = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                    let body = format!(
                        "data: {{\"id\":\"cmpl-{n}\",\"object\":\"chat.completion.chunk\",\"choices\":[{{\"index\":0,\"delta\":{{\"role\":\"assistant\",\"content\":\"AI reply #{n}\"}},\"finish_reason\":null}}]}}\n\ndata: {{\"id\":\"cmpl-{n}\",\"object\":\"chat.completion.chunk\",\"choices\":[{{\"index\":0,\"delta\":{{}},\"finish_reason\":\"stop\"}}],\"usage\":{{\"prompt_tokens\":10,\"completion_tokens\":5,\"total_tokens\":15}}}}\n\ndata: [DONE]\n\n"
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.shutdown().await;
                });
            }
        });

        let mut cfg = DaemonConfig::from_defaults(rt, ws);
        cfg.listen_addr = Some("127.0.0.1:0".parse().unwrap());
        cfg.base_url = format!("http://{llm_addr}/v1");
        cfg.alex_dir = alex_dir.clone();
        cfg.evolution_dir = Some(tmp.join("evolution"));
        cfg.enable_journal = false;
        cfg.ws_auth_token = Some(secret.into());

        let (stx, srx) = watch::channel(false);
        let h = start_daemon(cfg, srx).await.unwrap();
        let addr = h.listen_addr.expect("listen addr");

        // Snapshot complete `/alex/repo/` tree (every file + SHA-256) to prove ZERO bytes mutated!
        fn snapshot_tree(root: &std::path::Path) -> std::collections::BTreeMap<String, String> {
            use sha2::{Digest, Sha256};
            fn walk(base: &std::path::Path, cur: &std::path::Path, out: &mut std::collections::BTreeMap<String, String>) {
                if let Ok(rd) = std::fs::read_dir(cur) {
                    for ent in rd.flatten() {
                        let p = ent.path();
                        if p.is_dir() {
                            walk(base, &p, out);
                        } else if p.is_file() {
                            let rel = p.strip_prefix(base).unwrap().to_string_lossy().into_owned();
                            let bytes = std::fs::read(&p).unwrap_or_default();
                            out.insert(rel, format!("{:x}", Sha256::digest(&bytes)));
                        }
                    }
                }
            }
            let mut m = std::collections::BTreeMap::new();
            walk(root, root, &mut m);
            m
        }
        let repo_snapshot_before = snapshot_tree(&alex_dir.join("repo"));

        // Mint distinct server-verified sessions: Curator Alice, Curator Bob, Trainer Dana.
        let (alice_tok, alice_info) = h
            .sessions
            .create_with_role(CallerRole::Curator, "Alice")
            .await;
        let (bob_tok, bob_info) = h
            .sessions
            .create_with_role(CallerRole::Curator, "Bob")
            .await;
        let (dana_tok, _dana_info) = h
            .sessions
            .create_with_role(
                CallerRole::Trainer {
                    allowed_sessions: vec!["*".into()],
                },
                "Dana",
            )
            .await;

        // Wire an in-memory delivery bridge so live customer replies verify outbound delivery cleanly.
        struct AcceptAllE2eBridge;
        impl crate::supervision::SupervisionDeliveryBridge for AcceptAllE2eBridge {
            fn deliver_supervisor_message<'a>(
                &'a self,
                _receipt: crate::supervision::OutboundDeliveryReceipt,
            ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
                Box::pin(async { Ok(()) })
            }
        }
        h.supervision
            .set_delivery_bridge(Some(Arc::new(AcceptAllE2eBridge)))
            .await;

        // Seed a live escalated conversation with an X-Ray telemetry payload on an AI message.
        h.supervision
            .upsert_conversation(
                "conv-live-1",
                ConversationBucket::NeedsHelp,
                "whatsapp",
                "Customer #91",
                Some("Asked for a human".into()),
                Some(ConversationMessage {
                    id: "msg-ai-1".into(),
                    conversation_id: "conv-live-1".into(),
                    ts_ms: utc_ms(),
                    sender_role: "assistant".into(),
                    sender_name: "Alex".into(),
                    text: "Let me connect you with someone who can help.".into(),
                    activity_pills: vec![],
                    xray: Some(json!({ "ttft_ms": 310, "model": "alex-talk" })),
                }),
            )
            .await
            .unwrap();

        async fn cookie_req(
            addr: SocketAddr,
            method: &str,
            path: &str,
            tok: &str,
            csrf: Option<&str>,
            extra_hdr: Option<(&str, &str)>,
            body: Option<&str>,
        ) -> (u16, String, String) {
            let mut hdrs = vec![
                ("Host", "127.0.0.1".to_string()),
                ("Origin", "http://127.0.0.1".to_string()),
                ("Cookie", format!("{SESSION_COOKIE_NAME}={tok}")),
            ];
            if let Some(c) = csrf {
                hdrs.push(("X-Alex-Csrf", c.to_string()));
            }
            if let Some((k, v)) = extra_hdr {
                hdrs.push((k, v.to_string()));
            }
            let b = body.unwrap_or("");
            let mut raw = format!("{method} {path} HTTP/1.1\r\n");
            for (k, v) in &hdrs {
                raw.push_str(&format!("{k}: {v}\r\n"));
            }
            if !b.is_empty() {
                raw.push_str(&format!(
                    "Content-Type: application/json\r\nContent-Length: {}\r\n",
                    b.len()
                ));
            } else if method == "POST" {
                raw.push_str("Content-Length: 0\r\n");
            }
            raw.push_str("Connection: close\r\n\r\n");
            raw.push_str(b);
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(raw.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).await.unwrap();
            let text = String::from_utf8_lossy(&resp).to_string();
            let status = text
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|n| n.parse::<u16>().ok())
                .unwrap_or(0);
            let (head, body_out) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
            (status, head.to_string(), body_out.to_string())
        }

        // 1. GET /_alex/auth/me returns exact role & capability matrix; escalation attempt fails closed!
        let (st, _, body) = cookie_req(addr, "GET", "/_alex/auth/me", &alice_tok, None, None, None).await;
        assert_eq!(st, 200);
        let me_alice: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(me_alice["role"], json!("curator"));
        assert_eq!(me_alice["display_name"], json!("Alice"));
        assert_eq!(me_alice["capabilities"]["supervise"], json!(true));
        assert_eq!(me_alice["capabilities"]["training_xray"], json!(false));
        assert_eq!(me_alice["capabilities"]["diagnose"], json!(false));
        assert_eq!(me_alice["capabilities"]["approve_issues"], json!(false));

        // Curator attempting header escalation to Owner MUST fail closed to end_user!
        let (st, _, body) = cookie_req(
            addr,
            "GET",
            "/_alex/auth/me",
            &alice_tok,
            None,
            Some(("X-Alex-Caller-Role", "owner")),
            None,
        )
        .await;
        assert_eq!(st, 200);
        let me_spoof: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(me_spoof["role"], json!("end_user"));
        assert_eq!(me_spoof["capabilities"]["supervise"], json!(false));

        // Trainer Dana has training_xray=true, approve_issues=false.
        let (st, _, body) = cookie_req(addr, "GET", "/_alex/auth/me", &dana_tok, None, None, None).await;
        assert_eq!(st, 200);
        let me_dana: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(me_dana["role"], json!("trainer"));
        assert_eq!(me_dana["capabilities"]["training_xray"], json!(true));
        assert_eq!(me_dana["capabilities"]["approve_issues"], json!(false));

        // 2. Curator Alice MUST get 403 fail-closed on FlightRecorder, DoctorBundle, Jobs, Jobs SSE,
        //    Coding Agents, AND Owner-only Identity mutations!
        for forbidden_path in [
            "/_alex/flight-recorder",
            "/_alex/flight-recorder/events",
            "/_alex/doctor/bundle",
            "/_alex/jobs",
            "/_alex/jobs/events",
            "/_alex/agents",
        ] {
            let (st, _, _) = cookie_req(addr, "GET", forbidden_path, &alice_tok, None, None, None).await;
            assert_eq!(st, 403, "Curator must be refused on GET {forbidden_path}");
        }
        let (st_id_put, _, _) = cookie_req(
            addr,
            "PUT",
            "/_alex/identity",
            &alice_tok,
            Some(&alice_info.csrf_token),
            None,
            Some(r#"{"name":"Hijacked","soul":"Modified by curator"}"#),
        )
        .await;
        assert_eq!(st_id_put, 403, "Curator MUST be refused on PUT /_alex/identity");
        let (st_id_rev, _, _) = cookie_req(
            addr,
            "POST",
            "/_alex/identity/revert",
            &alice_tok,
            Some(&alice_info.csrf_token),
            None,
            Some("{}"),
        )
        .await;
        assert_eq!(st_id_rev, 403, "Curator MUST be refused on POST /_alex/identity/revert");
        let (st_ag_post, _, _) = cookie_req(
            addr,
            "POST",
            "/_alex/agents/codex/discover",
            &alice_tok,
            Some(&alice_info.csrf_token),
            None,
            Some("{}"),
        )
        .await;
        assert_eq!(st_ag_post, 403, "Curator MUST be refused on POST /_alex/agents/*");

        // EndUser MUST get 403 fail-closed on supervision endpoints!
        for sup_path in [
            "/_alex/channels",
            "/_alex/conversations",
            "/_alex/assets/icons/custom.clean",
            "/_alex/curation/impact",
        ] {
            let (st, _, _) = cookie_req(
                addr,
                "GET",
                sup_path,
                &alice_tok,
                None,
                Some(("X-Alex-Caller-Role", "end_user")),
                None,
            )
            .await;
            assert_eq!(st, 403, "EndUser must be refused on {sup_path}");
        }

        // 3. Manifest icon registry: clean SVG serves with strict CSP sandbox; XSS SVG fails closed (400)!
        let (st, _, ch_body) = cookie_req(addr, "GET", "/_alex/channels", &alice_tok, None, None, None).await;
        assert_eq!(st, 200);
        assert!(ch_body.contains("custom.clean"));

        let (st, icon_head, icon_body) =
            cookie_req(addr, "GET", "/_alex/assets/icons/custom.clean", &alice_tok, None, None, None).await;
        assert_eq!(st, 200);
        assert!(icon_head.contains("Content-Type: image/svg+xml"));
        assert!(icon_head.contains("Content-Security-Policy: default-src 'none'; sandbox"));
        assert!(icon_head.contains("X-Content-Type-Options: nosniff"));
        assert!(icon_body.contains("<svg"));

        let (st_xss, _, _) =
            cookie_req(addr, "GET", "/_alex/assets/icons/custom.xss", &alice_tok, None, None, None).await;
        assert_eq!(st_xss, 400, "XSS icon.svg must fail closed");

        // 4. Messages strip xray for Curator Alice and preserve xray for Trainer Dana!
        let (st, _, msg_a) = cookie_req(
            addr,
            "GET",
            "/_alex/conversations/conv-live-1/messages",
            &alice_tok,
            None,
            None,
            None,
        )
        .await;
        assert_eq!(st, 200);
        let msg_a_val: Value = serde_json::from_str(&msg_a).unwrap();
        assert!(msg_a_val["messages"][0].get("xray").is_none());

        let (st, _, msg_d) = cookie_req(
            addr,
            "GET",
            "/_alex/conversations/conv-live-1/messages",
            &dana_tok,
            None,
            None,
            None,
        )
        .await;
        assert_eq!(st, 200);
        let msg_d_val: Value = serde_json::from_str(&msg_d).unwrap();
        assert_eq!(msg_d_val["messages"][0]["xray"]["ttft_ms"], json!(310));

        // 5. Read-only before takeover (409) -> Alice takeover (200) -> Bob takeover CONFLICT (409)
        //    -> Bob reply CONFLICT (409) -> Bob handback FORBIDDEN (403) -> Alice reply (201) -> Alice handback (200)!
        let (st_pre, _, _) = cookie_req(
            addr,
            "POST",
            "/_alex/conversations/conv-live-1/messages",
            &alice_tok,
            Some(&alice_info.csrf_token),
            None,
            Some(r#"{"text":"premature"}"#),
        )
        .await;
        assert_eq!(st_pre, 409);

        let (st_tk, _, tk_body) = cookie_req(
            addr,
            "POST",
            "/_alex/conversations/conv-live-1/takeover",
            &alice_tok,
            Some(&alice_info.csrf_token),
            None,
            Some("{}"),
        )
        .await;
        assert_eq!(st_tk, 200);
        assert_eq!(serde_json::from_str::<Value>(&tk_body).unwrap()["conversation"]["ai_paused"], json!(true));

        let (st_bob_409, _, bob_body) = cookie_req(
            addr,
            "POST",
            "/_alex/conversations/conv-live-1/takeover",
            &bob_tok,
            Some(&bob_info.csrf_token),
            None,
            Some("{}"),
        )
        .await;
        assert_eq!(st_bob_409, 409);
        assert_eq!(serde_json::from_str::<Value>(&bob_body).unwrap()["holder_display_name"], json!("Alice"));

        let (st_bob_hb, _, _) = cookie_req(
            addr,
            "POST",
            "/_alex/conversations/conv-live-1/handback",
            &bob_tok,
            Some(&bob_info.csrf_token),
            None,
            Some("{}"),
        )
        .await;
        assert_eq!(st_bob_hb, 403);

        let (st_send, _, _) = cookie_req(
            addr,
            "POST",
            "/_alex/conversations/conv-live-1/messages",
            &alice_tok,
            Some(&alice_info.csrf_token),
            None,
            Some(r#"{"text":"Hi! Alice stepping in now."}"#),
        )
        .await;
        assert_eq!(st_send, 201);

        let (st_hb, _, hb_body) = cookie_req(
            addr,
            "POST",
            "/_alex/conversations/conv-live-1/handback",
            &alice_tok,
            Some(&alice_info.csrf_token),
            None,
            Some("{}"),
        )
        .await;
        assert_eq!(st_hb, 200);
        assert_eq!(serde_json::from_str::<Value>(&hb_body).unwrap()["conversation"]["ai_paused"], json!(false));

        // 6. Feedback writes immutable CurationExampleV1 under runtime/curation/ (0 B repo diff!) + Practice start + Impact.
        let (st_fb, _, fb_body) = cookie_req(
            addr,
            "POST",
            "/_alex/conversations/conv-live-1/feedback",
            &alice_tok,
            Some(&alice_info.csrf_token),
            None,
            Some(r#"{"message_id":"msg-ai-1","verdict":"rewrite","suggested_reply":"Reach us without sharing 12345678901."}"#),
        )
        .await;
        assert_eq!(st_fb, 201);
        let fb_val: Value = serde_json::from_str(&fb_body).unwrap();
        assert_eq!(fb_val["example"]["pii_scrubbed"], json!(true));
        assert_eq!(std::fs::read_to_string(&soul_path).unwrap(), "Immutable repo SOUL.md");

        let (st_pr, _, pr_body) = cookie_req(
            addr,
            "POST",
            "/_alex/practice/start",
            &alice_tok,
            Some(&alice_info.csrf_token),
            None,
            Some(r#"{"channel_id":"whatsapp","scenario_id":"billing-question"}"#),
        )
        .await;
        assert_eq!(st_pr, 201);
        assert!(serde_json::from_str::<Value>(&pr_body).unwrap()["conversation_id"].as_str().unwrap().starts_with("prac-"));

        let (st_imp, _, imp_body) =
            cookie_req(addr, "GET", "/_alex/curation/impact", &alice_tok, None, None, None).await;
        assert_eq!(st_imp, 200);
        assert_eq!(serde_json::from_str::<Value>(&imp_body).unwrap()["submitted_count"], json!(1));

        // 7. Live /_alex/conversations/events SSE receives initial snapshot and terminates immediately on logout!
        let sse_raw = format!(
            "GET /_alex/conversations/events HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: {SESSION_COOKIE_NAME}={alice_tok}\r\nConnection: keep-alive\r\n\r\n"
        );
        let mut sse = tokio::net::TcpStream::connect(addr).await.unwrap();
        sse.write_all(sse_raw.as_bytes()).await.unwrap();
        let mut snap_buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(2), sse.read(&mut snap_buf))
            .await
            .unwrap()
            .unwrap();
        let snap_text = String::from_utf8_lossy(&snap_buf[..n]);
        assert!(snap_text.contains("event: snapshot"), "expected SSE snapshot, got: {snap_text}");
        assert!(snap_text.contains("conv-live-1"));

        let (st_out, _, _) = cookie_req(
            addr,
            "POST",
            "/_alex/auth/logout",
            &alice_tok,
            Some(&alice_info.csrf_token),
            None,
            None,
        )
        .await;
        assert_eq!(st_out, 200);

        let mut tail = Vec::new();
        let eof_res = tokio::time::timeout(Duration::from_secs(2), sse.read_to_end(&mut tail)).await;
        assert!(eof_res.is_ok(), "conversations SSE must terminate immediately on logout");

        // 8. Live runtime AI-pause bridge E2E with percent-encoded `wa%3Acust-7`:
        //    (a) Unpaused live customer `/v1/chat/completions` invokes AI (llm_calls: 0 -> 1) and populates SupervisionStore.
        let bearer_tok = h.token.clone();
        let send_customer_chat = |conv_id: &str, text: &str| {
            let conv_id = conv_id.to_string();
            let bearer_tok = bearer_tok.clone();
            let body = json!({
                "model": "test-model",
                "messages": [{ "role": "user", "content": text }]
            })
            .to_string();
            async move {
                let raw = format!(
                    "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {bearer_tok}\r\nX-Alex-Conversation-Id: {conv_id}\r\nX-Alex-Channel-Id: whatsapp\r\nX-Alex-Customer-Label: Customer 7\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
                s.write_all(raw.as_bytes()).await.unwrap();
                let mut resp = Vec::new();
                s.read_to_end(&mut resp).await.unwrap();
                let resp_str = String::from_utf8_lossy(&resp).to_string();
                let status = resp_str
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .and_then(|n| n.parse::<u16>().ok())
                    .unwrap_or(0);
                let (head, b) = resp_str.split_once("\r\n\r\n").unwrap_or((resp_str.as_str(), ""));
                (status, head.to_string(), b.to_string())
            }
        };

        let (st_c1, _, b_c1) = send_customer_chat("wa:cust-7", "Hello AI!").await;
        assert_eq!(st_c1, 200, "initial unpaused chat must run AI: {b_c1}");
        assert_eq!(llm_calls.load(std::sync::atomic::Ordering::SeqCst), 1);

        //    (b) Curator Bob takes over via percent-encoded `wa%3Acust-7` -> AI is now PAUSED!
        let (st_b_tk, _, _) = cookie_req(
            addr,
            "POST",
            "/_alex/conversations/wa%3Acust-7/takeover",
            &bob_tok,
            Some(&bob_info.csrf_token),
            None,
            Some("{}"),
        )
        .await;
        assert_eq!(st_b_tk, 200, "percent-encoded wa%3Acust-7 takeover must succeed");

        //    (c) Next live customer message while leased MUST suspend AI (HTTP 202 + X-Alex-Ai-Paused: true, ZERO LLM call)!
        let (st_c2, h_c2, b_c2) = send_customer_chat("wa:cust-7", "Are you still there?").await;
        assert_eq!(st_c2, 202, "paused conversation must suspend AI with 202: {b_c2}");
        assert!(h_c2.contains("X-Alex-Ai-Paused: true"), "missing X-Alex-Ai-Paused header: {h_c2}");
        assert_eq!(
            llm_calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "ZERO upstream LLM calls allowed while human holds takeover lease"
        );

        //    (d) Bob sends human reply -> outbound delivery bridge records receipt on whatsapp!
        let (st_b_msg, _, _) = cookie_req(
            addr,
            "POST",
            "/_alex/conversations/wa%3Acust-7/messages",
            &bob_tok,
            Some(&bob_info.csrf_token),
            None,
            Some(r#"{"text":"Bob here, handling your request directly!"}"#),
        )
        .await;
        assert_eq!(st_b_msg, 201);
        let deliveries = h.supervision.outbound_deliveries().await;
        assert!(
            deliveries.iter().any(|d| d.conversation_id == "wa:cust-7"
                && d.channel_id == "whatsapp"
                && d.text.contains("Bob here")),
            "outbound delivery receipt must record leased human reply: {deliveries:?}"
        );

        //    (e) Bob hands back -> next customer message RESUMES AI inference (llm_calls: 1 -> 2)!
        let (st_b_hb, _, _) = cookie_req(
            addr,
            "POST",
            "/_alex/conversations/wa%3Acust-7/handback",
            &bob_tok,
            Some(&bob_info.csrf_token),
            None,
            Some("{}"),
        )
        .await;
        assert_eq!(st_b_hb, 200);
        let (st_c3, _, b_c3) = send_customer_chat("wa:cust-7", "Thanks, one more question!").await;
        assert_eq!(st_c3, 200, "resumed conversation must invoke AI again: {b_c3}");
        assert_eq!(llm_calls.load(std::sync::atomic::Ordering::SeqCst), 2);

        // 9. SSE cookie-expiry termination test (no logout needed — deterministic expiry close!).
        let (short_tok, _) = h
            .sessions
            .create_with_role_and_ttl(CallerRole::Curator, "Ephemeral", 150)
            .await;
        let sse_exp_raw = format!(
            "GET /_alex/conversations/events HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: {SESSION_COOKIE_NAME}={short_tok}\r\nConnection: keep-alive\r\n\r\n"
        );
        let mut sse_exp = tokio::net::TcpStream::connect(addr).await.unwrap();
        sse_exp.write_all(sse_exp_raw.as_bytes()).await.unwrap();
        let mut exp_snap = vec![0u8; 4096];
        let n_exp = tokio::time::timeout(Duration::from_secs(2), sse_exp.read(&mut exp_snap))
            .await
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&exp_snap[..n_exp]).contains("event: snapshot"));
        let mut exp_tail = Vec::new();
        let exp_eof = tokio::time::timeout(Duration::from_secs(2), sse_exp.read_to_end(&mut exp_tail)).await;
        assert!(exp_eof.is_ok(), "conversations SSE MUST terminate deterministically on cookie expiry");

        // 10. Complete `/alex/repo/` tree snapshot MUST remain byte-identical across all Curator actions!
        let repo_snapshot_after = snapshot_tree(&alex_dir.join("repo"));
        assert_eq!(
            repo_snapshot_before, repo_snapshot_after,
            "Curator operations MUST NOT modify a single byte anywhere inside /alex/repo/"
        );

        llm_task.abort();
        let _ = stx.send(true);
        h.wait().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn test_rfc0009_r3_mid_generation_cancel_pre_fractal_cx_503_and_http_delivery_bridge() {
        use tokio::sync::Notify;

        // Use a short `/tmp/as9-*` root so UDS `control.sock` stays well under macOS 104-byte SUN_LEN.
        let tmp = PathBuf::from(format!(
            "/tmp/as9-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        ));
        let cwd = tmp.join("workspace");
        let alex_dir = tmp.join("alex");
        std::fs::create_dir_all(&cwd).unwrap();

        // 1. Barrier-held mock OpenAI upstream server so we can deterministically fire takeover
        //    WHILE an AI generation turn is mid-flight!
        let llm_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let llm_addr = llm_listener.local_addr().unwrap();
        let llm_entered = Arc::new(Notify::new());
        let llm_release = Arc::new(Notify::new());
        let llm_entered_srv = Arc::clone(&llm_entered);
        let llm_release_srv = Arc::clone(&llm_release);
        let llm_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = llm_listener.accept().await {
                let mut buf = vec![0u8; 8192];
                let _ = sock.read(&mut buf).await;
                llm_entered_srv.notify_one();
                // Hold the upstream LLM response open until released (or timeout) so takeover
                // must actively cancel the in-flight turn rather than racing completion!
                let _ = tokio::time::timeout(Duration::from_secs(5), llm_release_srv.notified())
                    .await;
                let sse = "data: {\"id\":\"cmpl-late\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"Late reply that must never land.\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                    sse.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        // 2. Mock external outbound delivery webhook (starts in 500 failure mode, then flips to 200 OK).
        let webhook_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let webhook_addr = webhook_listener.local_addr().unwrap();
        let webhook_status = Arc::new(std::sync::atomic::AtomicU16::new(500));
        let webhook_requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let ws_srv = Arc::clone(&webhook_status);
        let wr_srv = Arc::clone(&webhook_requests);
        let webhook_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = webhook_listener.accept().await {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                wr_srv
                    .lock()
                    .await
                    .push(String::from_utf8_lossy(&buf[..n]).to_string());
                let code = ws_srv.load(std::sync::atomic::Ordering::SeqCst);
                let reason = if code == 200 { "OK" } else { "Internal Server Error" };
                let resp = format!(
                    "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        let mut cfg = DaemonConfig::from_defaults(tmp.join("rt"), cwd);
        cfg.alex_dir = alex_dir.clone();
        cfg.base_url = format!("http://{llm_addr}/v1");
        cfg.allow_unauthenticated = true;
        cfg.enable_tools = false;
        cfg.enable_journal = false;
        cfg.listen_addr = Some("127.0.0.1:0".parse().unwrap());
        cfg.supervision_delivery_url = Some(format!("http://{webhook_addr}/deliver"));
        cfg.supervision_delivery_token = Some("test-delivery-auth".into());
        // Wire an unreachable FractalCx endpoint so any request that reaches FractalCx would fail
        // with 502 `fractal_cx_error` — proving supervision pause runs BEFORE FractalCx dispatch!
        cfg.fractal_cx = Some(FractalCxConfig {
            arca_endpoint: format!("unix://{}", tmp.join("nonexistent-arca.sock").display()),
            arca_token: "test-arca-auth".into(),
            tenant_id: "tenant-test".into(),
            pool: None,
            rootfs_ref: "ghcr.io/example/alex@sha256:0000000000000000000000000000000000000000000000000000000000000000".into(),
            evolution_dir: tmp.join("evo"),
            fallback_gen_id: "gen-0000".into(),
            fallback_gen_sha256: "sha256:0000000000000000000000000000000000000000000000000000000000000000".into(),
            hmac_pepper: b"test-pepper-bytes".to_vec(),
            resources: alex_protocol::fractal_cx::MicroVmResources::default(),
            network_policy: alex_protocol::fractal_cx::MicroVmNetworkPolicy::default(),
            secret_names: Vec::new(),
            request_timeout: Duration::from_secs(2),
        });

        let (stx, srx) = watch::channel(false);
        let h = start_daemon(cfg, srx).await.unwrap();
        let addr = h.listen_addr.unwrap();
        let bearer_tok = h.token.clone();
        let (alice_tok, alice_info) = h
            .sessions
            .create_with_role(CallerRole::Curator, "Alice")
            .await;

        async fn cookie_post(
            addr: SocketAddr,
            path: &str,
            cookie: &str,
            csrf: &str,
            body: &str,
        ) -> (u16, String) {
            let raw = format!(
                "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: {SESSION_COOKIE_NAME}={cookie}\r\nOrigin: http://127.0.0.1\r\nX-Alex-Csrf: {csrf}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(raw.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).await.unwrap();
            let text = String::from_utf8_lossy(&resp).to_string();
            let status = text
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|n| n.parse::<u16>().ok())
                .unwrap_or(0);
            let (_, b) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
            (status, b.to_string())
        }

        // A. Mid-generation takeover cancellation E2E!
        let inflight_body = json!({
            "model": "test-model",
            "messages": [{ "role": "user", "content": "Help me with my invoice" }]
        })
        .to_string();
        let inflight_raw = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {bearer_tok}\r\nX-Alex-Conversation-Id: wa:inflight-1\r\nX-Alex-Channel-Id: whatsapp\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{inflight_body}",
            inflight_body.len()
        );
        let inflight_task = tokio::spawn(async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(inflight_raw.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).await.unwrap();
            String::from_utf8_lossy(&resp).to_string()
        });

        // Wait until the upstream LLM call is genuinely in-flight, then take over!
        tokio::time::timeout(Duration::from_secs(3), llm_entered.notified())
            .await
            .expect("upstream LLM must be entered before takeover");
        let (st_tk, _) = cookie_post(
            addr,
            "/_alex/conversations/wa%3Ainflight-1/takeover",
            &alice_tok,
            &alice_info.csrf_token,
            "{}",
        )
        .await;
        assert_eq!(st_tk, 200);

        // In-flight HTTP turn MUST finish promptly (well under the 5s server hold) as paused/cancelled!
        let inflight_resp = tokio::time::timeout(Duration::from_secs(2), inflight_task)
            .await
            .expect("takeover MUST promptly cancel in-flight chat completion")
            .unwrap();
        assert!(
            inflight_resp.starts_with("HTTP/1.1 202 Accepted")
                && inflight_resp.contains("X-Alex-Ai-Paused: true"),
            "cancelled in-flight turn must return 202 paused immediately: {inflight_resp}"
        );
        let (_, inflight_json_str) = inflight_resp.split_once("\r\n\r\n").unwrap();
        let inflight_json: Value = serde_json::from_str(inflight_json_str).unwrap();
        assert_eq!(
            inflight_json["ai_paused"],
            json!(true),
            "cancelled turn must report ai_paused=true: {inflight_json}"
        );
        assert_eq!(
            inflight_json["choices"],
            json!([]),
            "cancelled turn must emit zero AI choices: {inflight_json}"
        );
        // Zero assistant message may land in wa:inflight-1!
        let (_, inflight_msgs) = h.supervision.get_messages("wa:inflight-1", false).await.unwrap();
        assert_eq!(inflight_msgs.len(), 1);
        assert_eq!(inflight_msgs[0].sender_role, "customer");
        llm_release.notify_waiters();

        // B. Pre-FractalCx takeover pause E2E!
        //    Seed & lease `wa:fcx-1`, then send `/v1/chat/completions` with BOTH `X-Alex-Person-Key`
        //    and `X-Alex-Conversation-Id: wa:fcx-1`. If FractalCx ran first, it would return 502!
        h.supervision
            .upsert_conversation(
                "wa:fcx-1",
                crate::supervision::ConversationBucket::NeedsHelp,
                "whatsapp",
                "Fractal Customer",
                Some("Needs human".into()),
                None,
            )
            .await
            .unwrap();
        let (st_fcx_tk, _) = cookie_post(
            addr,
            "/_alex/conversations/wa%3Afcx-1/takeover",
            &alice_tok,
            &alice_info.csrf_token,
            "{}",
        )
        .await;
        assert_eq!(st_fcx_tk, 200);

        let fcx_body = json!({
            "model": "test-model",
            "messages": [{ "role": "user", "content": "Hello via FractalCx" }]
        })
        .to_string();
        let fcx_raw = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {bearer_tok}\r\nX-Alex-Person-Key: person-fcx-1\r\nX-Alex-Conversation-Id: wa:fcx-1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{fcx_body}",
            fcx_body.len()
        );
        let mut s_fcx = tokio::net::TcpStream::connect(addr).await.unwrap();
        s_fcx.write_all(fcx_raw.as_bytes()).await.unwrap();
        let mut fcx_resp = Vec::new();
        s_fcx.read_to_end(&mut fcx_resp).await.unwrap();
        let fcx_text = String::from_utf8_lossy(&fcx_resp);
        assert!(
            fcx_text.starts_with("HTTP/1.1 202 Accepted"),
            "leased FractalCx request MUST pause with 202 BEFORE FractalCx dispatch, got: {fcx_text}"
        );
        assert!(fcx_text.contains("X-Alex-Ai-Paused: true"));

        // C. Ingestion failure while paused MUST return retryable 503 Service Unavailable (NEVER 202)!
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let sup_dir = alex_dir.join("runtime/supervision");
            std::fs::set_permissions(&sup_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
            let mut s_503 = tokio::net::TcpStream::connect(addr).await.unwrap();
            s_503.write_all(fcx_raw.as_bytes()).await.unwrap();
            let mut resp_503 = Vec::new();
            s_503.read_to_end(&mut resp_503).await.unwrap();
            // Always restore permissions immediately before asserting!
            std::fs::set_permissions(&sup_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            let text_503 = String::from_utf8_lossy(&resp_503);
            assert!(
                text_503.starts_with("HTTP/1.1 503 Service Unavailable"),
                "supervision ingestion failure while paused MUST return retryable 503 (never 202), got: {text_503}"
            );
            assert!(text_503.contains("Retry-After: 1"));
            assert!(text_503.contains("supervision_ingestion_unavailable"));
        }

        // D. Daemon-wired `HttpSupervisionDeliveryBridge` (`supervision_delivery_url`):
        //    500 webhook -> 502 Bad Gateway, ZERO persisted message, ZERO false delivery receipt!
        let (st_fail, _) = cookie_post(
            addr,
            "/_alex/conversations/wa%3Afcx-1/messages",
            &alice_tok,
            &alice_info.csrf_token,
            r#"{"text":"Attempt while webhook down"}"#,
        )
        .await;
        assert_eq!(st_fail, 502, "failed outbound HTTP delivery MUST return 502 Bad Gateway");
        assert!(
            h.supervision.outbound_deliveries().await.is_empty(),
            "failed outbound HTTP delivery MUST NOT record a false OutboundDeliveryReceipt"
        );
        let (_, fcx_msgs_after_fail) = h.supervision.get_messages("wa:fcx-1", false).await.unwrap();
        assert!(
            !fcx_msgs_after_fail
                .iter()
                .any(|m| m.text.contains("Attempt while webhook down")),
            "failed delivery MUST NOT persist phantom supervisor message"
        );

        //    Flip webhook to 200 OK -> 201 Created, Bearer auth received, persisted + receipt recorded!
        webhook_status.store(200, std::sync::atomic::Ordering::SeqCst);
        let (st_ok, ok_body) = cookie_post(
            addr,
            "/_alex/conversations/wa%3Afcx-1/messages",
            &alice_tok,
            &alice_info.csrf_token,
            r#"{"text":"Delivered via real HTTP bridge!"}"#,
        )
        .await;
        assert_eq!(st_ok, 201, "healthy HTTP delivery bridge must return 201: {ok_body}");
        let receipts = h.supervision.outbound_deliveries().await;
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0].conversation_id, "wa:fcx-1");
        assert!(receipts[0].text.contains("Delivered via real HTTP bridge!"));
        let reqs = webhook_requests.lock().await;
        assert!(reqs.len() >= 2);
        assert!(
            reqs.last()
                .unwrap()
                .to_ascii_lowercase()
                .contains("authorization: bearer test-delivery-auth")
        );
        drop(reqs);

        // E. Late-completion takeover race: LLM finishes with full 200 OK reply right as takeover
        //    commits BEFORE HTTP response write -> MUST return HTTP 202 + X-Alex-Ai-Paused: true,
        //    ZERO late AI text on the wire, and ZERO assistant message persisted!
        let (late_entered_tx, mut late_entered_rx) = watch::channel(false);
        let (late_release_tx, late_release_rx) = watch::channel(false);
        h.supervision
            .set_pre_reply_commit_barrier(Some((late_entered_tx, late_release_rx)))
            .await;
        let late_body = json!({
            "model": "test-model",
            "messages": [{ "role": "user", "content": "Late race turn" }]
        })
        .to_string();
        let late_raw = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {bearer_tok}\r\nX-Alex-Conversation-Id: wa:late-1\r\nX-Alex-Channel-Id: whatsapp\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{late_body}",
            late_body.len()
        );
        let late_task = tokio::spawn(async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(late_raw.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).await.unwrap();
            String::from_utf8_lossy(&resp).to_string()
        });
        // Release the mock LLM immediately so it produces a full completion and hits our barrier!
        tokio::time::timeout(Duration::from_secs(3), llm_entered.notified())
            .await
            .expect("late-race LLM must be entered");
        llm_release.notify_one();
        tokio::time::timeout(Duration::from_secs(3), async {
            while !*late_entered_rx.borrow_and_update() {
                late_entered_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("late-race must reach record_assistant_reply barrier");
        // Acquire takeover lease while the AI reply is paused right before commit!
        let (st_late_tk, _) = cookie_post(
            addr,
            "/_alex/conversations/wa%3Alate-1/takeover",
            &alice_tok,
            &alice_info.csrf_token,
            "{}",
        )
        .await;
        assert_eq!(st_late_tk, 200);
        let _ = late_release_tx.send(true);
        let late_resp = tokio::time::timeout(Duration::from_secs(3), late_task)
            .await
            .expect("late-race response must finish cleanly")
            .unwrap();
        assert!(
            late_resp.starts_with("HTTP/1.1 202 Accepted"),
            "late AI completion after takeover MUST return 202 paused, got: {late_resp}"
        );
        assert!(late_resp.contains("X-Alex-Ai-Paused: true"));
        assert!(
            !late_resp.contains("Late reply that must never land"),
            "late AI reply text MUST NOT escape on the wire after takeover: {late_resp}"
        );
        let (_, late_msgs) = h.supervision.get_messages("wa:late-1", false).await.unwrap();
        assert_eq!(late_msgs.len(), 1);
        assert_eq!(late_msgs[0].sender_role, "customer");

        llm_task.abort();
        webhook_task.abort();
        let _ = stx.send(true);
        h.wait().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn supervision_blocked_outbound_writes_and_failed_multistep_responses_cancel_cleanly() {
        // 1. Deterministic backpressured outbound write cancellation:
        //    A tiny 16-byte duplex buffer stalls `write_all_cancellable` and `write_http_json_cancellable`
        //    mid-write; triggering takeover cancellation MUST abort immediately without resuming writes!
        let (mut client_read, mut server_write) = tokio::io::duplex(16);
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        let large_payload = vec![b'X'; 4096];
        let write_task = tokio::spawn(async move {
            let wrote = write_all_cancellable(
                &mut server_write,
                &large_payload,
                Some(&mut cancel_rx),
            )
            .await
            .unwrap();
            let _ = server_write.shutdown().await;
            wrote
        });
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(!write_task.is_finished(), "backpressured write must be blocked before takeover");
        let _ = cancel_tx.send(true);
        let wrote = tokio::time::timeout(Duration::from_secs(2), write_task)
            .await
            .expect("cancelled backpressured write must abort promptly")
            .unwrap();
        assert!(!wrote, "cancelled backpressured write MUST return Ok(false) and stop writing");
        let mut drained = Vec::new();
        client_read.read_to_end(&mut drained).await.unwrap();
        assert!(
            drained.len() < 128,
            "aborted backpressured write must NOT resume flushing remaining 4 KiB payload, got {} bytes",
            drained.len()
        );

        // 2. Deterministic non-streaming `/v1/responses` multi-step turn where step 1 accumulates
        //    assistant content + reasoning + tool call and step 2 IMMEDIATELY fails with HTTP 500
        //    BEFORE takeover so `LiveTurnEvent::Finished { status: Failed, content, reasoning }`
        //    genuinely reaches `handle_responses`, pauses at `pre_nonstream_finish_barrier`,
        //    and then takeover commits -> ZERO accumulated content/reasoning escapes!
        //    PLUS (3) ordinary non-takeover cancellation (`POST /cancel`) on a supervised
        //    conversation MUST preserve HTTP 200 + `finish_reason: "cancelled"` (NOT `202 ai_paused`)!
        let tmp = std::path::PathBuf::from(format!(
            "/tmp/as9m-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        ));
        let ws = tmp.join("ws");
        std::fs::create_dir_all(&ws).unwrap();

        let step_counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let cancel_turn_entered = Arc::new(tokio::sync::Notify::new());
        let cancel_turn_release = Arc::new(tokio::sync::Notify::new());
        let step_counter_c = Arc::clone(&step_counter);
        let cancel_entered_c = Arc::clone(&cancel_turn_entered);
        let cancel_release_c = Arc::clone(&cancel_turn_release);

        let llm_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let llm_addr = llm_listener.local_addr().unwrap();
        let llm_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = llm_listener.accept().await else {
                    break;
                };
                let sc = Arc::clone(&step_counter_c);
                let c_entered = Arc::clone(&cancel_entered_c);
                let c_release = Arc::clone(&cancel_release_c);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let _ = s.read(&mut buf).await;
                    let step = sc.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if step == 0 {
                        // Step 1: accumulate partial reasoning + content + invoke a fast workspace tool
                        let sse = concat!(
                            "data: {\"id\":\"cmpl-step1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"reasoning_content\":\"Secret step1 reasoning that MUST NOT escape\",\"content\":\"Partial step1 answer that MUST NOT escape\",\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"glob\",\"arguments\":\"{\\\"pattern\\\":\\\"*\\\"}\"}}]},\"finish_reason\":null}]}\n\n",
                            "data: {\"id\":\"cmpl-step1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":5,\"total_tokens\":10}}\n\n",
                            "data: [DONE]\n\n"
                        );
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                            sse.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else if step == 1 {
                        // Step 2: IMMEDIATELY return non-retryable HTTP 400 so `run_turn` genuinely
                        // delivers `LiveTurnEvent::Finished { status: Failed, content, reasoning }`!
                        let body = r#"{"error":{"message":"upstream step2 failure"}}"#;
                        let resp = format!(
                            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else {
                        // Step 3 (ordinary `/cancel` test): hold open until released
                        c_entered.notify_waiters();
                        let _ = tokio::time::timeout(Duration::from_secs(5), c_release.notified()).await;
                        let sse = "data: {\"id\":\"cmpl-late\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"too late\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                            sse.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let mut cfg = DaemonConfig::from_defaults(tmp.join("rt"), ws.clone());
        cfg.alex_dir = tmp.join("alex");
        cfg.base_url = format!("http://{llm_addr}/v1");
        cfg.model = "test-model".into();
        cfg.allow_unauthenticated = true;
        cfg.enable_tools = true;
        cfg.enable_journal = false;
        cfg.listen_addr = Some("127.0.0.1:0".parse().unwrap());
        let (stx, srx) = watch::channel(false);
        let h = start_daemon(cfg, srx).await.unwrap();
        let addr = h.listen_addr.unwrap();
        let bearer_tok = h.token.clone();

        let (alice_tok, alice_info) = h
            .sessions
            .create_with_role(CallerRole::Curator, "Alice")
            .await;

        // Arm the pre-emit `Finished { status: Failed }` barrier BEFORE starting the request!
        let (fin_entered_tx, mut fin_entered_rx) = watch::channel(false);
        let (fin_release_tx, fin_release_rx) = watch::channel(false);
        *h.pre_nonstream_finish_barrier.lock().await = Some((fin_entered_tx, fin_release_rx));

        let req_body = json!({
            "model": "test-model",
            "input": "Check files and reply",
            "stream": false
        })
        .to_string();
        let raw_req = format!(
            "POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {bearer_tok}\r\nX-Alex-Conversation-Id: wa:fail-step2\r\nX-Alex-Channel-Id: whatsapp\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_body}",
            req_body.len()
        );
        let resp_task = tokio::spawn(async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(raw_req.as_bytes()).await.unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.unwrap();
            String::from_utf8_lossy(&out).to_string()
        });

        // Wait until `handle_responses` has GENUINELY received `LiveTurnEvent::Finished { status: Failed }`!
        tokio::time::timeout(Duration::from_secs(5), async {
            while !*fin_entered_rx.borrow_and_update() {
                fin_entered_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("handle_responses MUST reach Finished { status: Failed } barrier before takeover");

        // Now commit takeover while `Finished { status: Failed, content, reasoning }` is held at emission!
        let tk_raw = format!(
            "POST /_alex/conversations/wa%3Afail-step2/takeover HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: {SESSION_COOKIE_NAME}={alice_tok}\r\nOrigin: http://127.0.0.1\r\nX-Alex-Csrf: {}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
            alice_info.csrf_token
        );
        let mut tk_sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        tk_sock.write_all(tk_raw.as_bytes()).await.unwrap();
        let mut tk_resp = Vec::new();
        tk_sock.read_to_end(&mut tk_resp).await.unwrap();
        let tk_str = String::from_utf8_lossy(&tk_resp);
        assert!(tk_str.starts_with("HTTP/1.1 200 OK"), "takeover must succeed: {tk_str}");
        let _ = fin_release_tx.send(true);

        let resp_text = tokio::time::timeout(Duration::from_secs(5), resp_task)
            .await
            .expect("cancelled multi-step /v1/responses must finish promptly")
            .unwrap();
        assert!(
            resp_text.starts_with("HTTP/1.1 202 Accepted"),
            "takeover-paused failed multi-step /v1/responses MUST return 202 paused, got: {resp_text}"
        );
        assert!(
            !resp_text.contains("Partial step1 answer")
                && !resp_text.contains("Secret step1 reasoning"),
            "accumulated content & reasoning MUST be suppressed on cancelled failed turn: {resp_text}"
        );

        // 3. Ordinary non-takeover cancellation (`POST /cancel`) on a supervised conversation
        //    MUST preserve HTTP 200 + `finish_reason: "cancelled"` (NOT `202 ai_paused=true`)!
        let ord_body = json!({
            "model": "test-model",
            "session": "s-ord-cancel",
            "messages": [{ "role": "user", "content": "Ordinary cancel turn" }],
            "stream": false
        })
        .to_string();
        let ord_raw = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {bearer_tok}\r\nX-Alex-Conversation-Id: wa:ordinary-cancel\r\nX-Alex-Channel-Id: whatsapp\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ord_body}",
            ord_body.len()
        );
        let ord_task = tokio::spawn(async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(ord_raw.as_bytes()).await.unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.unwrap();
            String::from_utf8_lossy(&out).to_string()
        });
        tokio::time::timeout(Duration::from_secs(5), cancel_turn_entered.notified())
            .await
            .expect("ordinary cancel turn must enter upstream LLM");
        let cancel_raw = format!(
            "POST /cancel HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {bearer_tok}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        let mut c_sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        c_sock.write_all(cancel_raw.as_bytes()).await.unwrap();
        let mut c_resp = Vec::new();
        c_sock.read_to_end(&mut c_resp).await.unwrap();
        let ord_resp = tokio::time::timeout(Duration::from_secs(5), ord_task)
            .await
            .expect("ordinary /cancel must finish promptly")
            .unwrap();
        cancel_turn_release.notify_waiters();
        assert!(
            ord_resp.starts_with("HTTP/1.1 200 OK"),
            "ordinary non-takeover /cancel MUST preserve HTTP 200 cancelled contract (not 202 paused): {ord_resp}"
        );
        assert!(
            !ord_resp.contains("X-Alex-Ai-Paused: true"),
            "ordinary /cancel MUST NOT claim X-Alex-Ai-Paused: {ord_resp}"
        );
        let (_, ord_json_str) = ord_resp.split_once("\r\n\r\n").unwrap();
        let ord_json: Value = serde_json::from_str(ord_json_str).unwrap();
        assert_eq!(ord_json["choices"][0]["finish_reason"], json!("cancelled"));

        // 4. Pre-header ordinary streaming cancellation (`POST /cancel` BEFORE SSE headers are
        //    written on BOTH `/v1/chat/completions` and `/v1/responses`) MUST emit HTTP 200 SSE
        //    headers + cancelled terminal event + `data: [DONE]` (NEVER 0-byte drop or 202 paused)!
        for (path, payload, expected_marker) in [
            (
                "/v1/chat/completions",
                json!({
                    "model": "test-model",
                    "session": "s-prehdr-chat",
                    "messages": [{ "role": "user", "content": "Stream pre-header cancel" }],
                    "stream": true
                })
                .to_string(),
                "\"finish_reason\":\"cancelled\"",
            ),
            (
                "/v1/responses",
                json!({
                    "model": "test-model",
                    "session": "s-prehdr-resp",
                    "input": "Stream pre-header cancel",
                    "stream": true
                })
                .to_string(),
                "\"status\":\"cancelled\"",
            ),
        ] {
            let (hdr_entered_tx, mut hdr_entered_rx) = watch::channel(false);
            let (hdr_release_tx, hdr_release_rx) = watch::channel(false);
            *h.pre_stream_header_barrier.lock().await = Some((hdr_entered_tx, hdr_release_rx));
            let raw = format!(
                "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {bearer_tok}\r\nX-Alex-Conversation-Id: wa:prehdr-{}\r\nX-Alex-Channel-Id: whatsapp\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                if path.contains("chat") { "chat" } else { "resp" },
                payload.len()
            );
            let st_task = tokio::spawn(async move {
                let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
                s.write_all(raw.as_bytes()).await.unwrap();
                let mut out = Vec::new();
                s.read_to_end(&mut out).await.unwrap();
                String::from_utf8_lossy(&out).to_string()
            });
            tokio::time::timeout(Duration::from_secs(5), async {
                while !*hdr_entered_rx.borrow_and_update() {
                    hdr_entered_rx.changed().await.unwrap();
                }
            })
            .await
            .expect("streaming handler must pause before SSE headers");
            // Cancel via ordinary POST /cancel BEFORE releasing the pre-header barrier!
            let mut cs = tokio::net::TcpStream::connect(addr).await.unwrap();
            cs.write_all(cancel_raw.as_bytes()).await.unwrap();
            let mut cr = Vec::new();
            cs.read_to_end(&mut cr).await.unwrap();
            let _ = hdr_release_tx.send(true);
            let sse_resp = tokio::time::timeout(Duration::from_secs(5), st_task)
                .await
                .expect("pre-header ordinary streaming cancel must finish promptly")
                .unwrap();
            cancel_turn_release.notify_waiters();
            assert!(
                sse_resp.starts_with("HTTP/1.1 200 OK")
                    && sse_resp.contains("Content-Type: text/event-stream"),
                "pre-header ordinary streaming cancel on {path} MUST emit HTTP 200 SSE headers, got: {sse_resp}"
            );
            assert!(
                sse_resp.contains(expected_marker) && sse_resp.contains("data: [DONE]"),
                "pre-header ordinary streaming cancel on {path} MUST emit {expected_marker} + [DONE], got: {sse_resp}"
            );
            assert!(
                !sse_resp.contains("X-Alex-Ai-Paused: true"),
                "pre-header ordinary streaming cancel on {path} MUST NOT claim X-Alex-Ai-Paused: {sse_resp}"
            );
        }

        llm_task.abort();
        let _ = stx.send(true);
        h.wait().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn http_cards_repo_owner_csrf_and_crud_end_to_end() {
        let tmp = short_test_tmp("cards");
        let ws = tmp.join("w");
        let rt = tmp.join("r");
        std::fs::create_dir_all(&ws).unwrap();

        let mut cfg = DaemonConfig::from_defaults(rt.clone(), ws);
        cfg.alex_dir = tmp.join("alex");
        cfg.listen_addr = Some("127.0.0.1:0".parse().unwrap());
        cfg.enable_tools = false;
        let (stx, srx) = watch::channel(false);
        let h = start_daemon(cfg, srx).await.unwrap();
        let addr = h.listen_addr.unwrap();

        // 1. Unauthenticated GET /_alex/cards is refused (401).
        let (c_unauth, _, _) = tcp_http_custom(addr, "GET", "/_alex/cards", &[], None).await;
        assert_eq!(c_unauth, 401);

        let origin = format!("http://127.0.0.1:{}", addr.port());

        // 2. Owner cookie login mints session cookie + CSRF token.
        let login_body = json!({ "token": h.token }).to_string();
        let (c_login, login_hdrs, login_resp) = tcp_http_custom(
            addr,
            "POST",
            "/_alex/auth/login",
            &[("Origin", origin.as_str())],
            Some(login_body.as_bytes()),
        )
        .await;
        assert_eq!(c_login, 200, "login failed: {login_resp}");
        let login_json: Value = serde_json::from_str(&login_resp).unwrap();
        let csrf = login_json["csrf_token"].as_str().unwrap().to_string();
        let set_cookie = login_hdrs
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("set-cookie")
                    .then(|| v.trim().split(';').next().unwrap().to_string())
            })
            .expect("Set-Cookie header");

        // 3. GET /_alex/cards returns built-in templates with source = "builtin".
        let (c_get0, _, b_get0) = tcp_http_custom(
            addr,
            "GET",
            "/_alex/cards",
            &[("Cookie", &set_cookie), ("Sec-Fetch-Site", "same-origin")],
            None,
        )
        .await;
        assert_eq!(c_get0, 200, "GET /_alex/cards failed: {b_get0}");
        let snap0: Value = serde_json::from_str(&b_get0).unwrap();
        assert_eq!(snap0["schema"], json!("alex.cards.v1"));
        let cards0 = snap0["cards"].as_array().unwrap();
        assert!(cards0.iter().any(|c| c["template"]["id"] == "decision-desk" && c["source"] == "builtin"));
        assert!(cards0.iter().any(|c| c["template"]["id"] == "status-summary" && c["source"] == "builtin"));

        let custom_payload = json!({
            "schema": "alex.card.v1",
            "id": "deploy-gate",
            "title": "Deploy {{service}}",
            "description": "Release readiness for {{env}}",
            "tone": "success",
            "layout": [
                {
                    "type": "metrics",
                    "title": "SLO",
                    "items": [{ "label": "Latency", "value": "{{p95}}", "unit": "ms", "tone": "success" }]
                },
                {
                    "type": "fields",
                    "items": [{ "label": "Commit", "value": "{{sha}}", "mono": true }]
                }
            ],
            "actions": [
                { "label": "Ship", "prompt": "Ship {{service}} {{sha}}", "intent": "deploy.ship", "tone": "success" }
            ]
        })
        .to_string();

        // 4. PUT /_alex/cards/deploy-gate blocks missing Origin/CSRF, cross-origin, and wrong X-Alex-Csrf (403).
        let (c_no_csrf, _, _) = tcp_http_custom(
            addr,
            "PUT",
            "/_alex/cards/deploy-gate",
            &[("Cookie", &set_cookie)],
            Some(custom_payload.as_bytes()),
        )
        .await;
        assert_eq!(c_no_csrf, 403, "PUT without Origin or CSRF must be refused");

        let (c_evil_origin, _, _) = tcp_http_custom(
            addr,
            "PUT",
            "/_alex/cards/deploy-gate",
            &[("Cookie", &set_cookie), ("Origin", "http://evil.test")],
            Some(custom_payload.as_bytes()),
        )
        .await;
        assert_eq!(c_evil_origin, 403, "cross-origin PUT must be refused");

        let (c_bad_csrf, _, _) = tcp_http_custom(
            addr,
            "PUT",
            "/_alex/cards/deploy-gate",
            &[
                ("Cookie", &set_cookie),
                ("Origin", origin.as_str()),
                ("X-Alex-Csrf", "wrong-csrf"),
            ],
            Some(custom_payload.as_bytes()),
        )
        .await;
        assert_eq!(c_bad_csrf, 403, "PUT with wrong X-Alex-Csrf must be refused");

        // 5. Curator session WITH valid CSRF MUST be refused on PUT & DELETE (403 Owner-only).
        let (cur_tok, cur_info) = h
            .sessions
            .create_with_role(CallerRole::Curator, "Alice Curator")
            .await;
        let cur_cookie = format!("{SESSION_COOKIE_NAME}={cur_tok}");
        let (c_cur_put, _, _) = tcp_http_custom(
            addr,
            "PUT",
            "/_alex/cards/deploy-gate",
            &[
                ("Cookie", &cur_cookie),
                ("Origin", origin.as_str()),
                ("X-Alex-Csrf", &cur_info.csrf_token),
            ],
            Some(custom_payload.as_bytes()),
        )
        .await;
        assert_eq!(c_cur_put, 403, "Curator MUST be refused on PUT /_alex/cards/<id>");

        let (c_cur_del, _, _) = tcp_http_custom(
            addr,
            "DELETE",
            "/_alex/cards/decision-desk",
            &[
                ("Cookie", &cur_cookie),
                ("Origin", origin.as_str()),
                ("X-Alex-Csrf", &cur_info.csrf_token),
            ],
            None,
        )
        .await;
        assert_eq!(c_cur_del, 403, "Curator MUST be refused on DELETE /_alex/cards/<id>");

        // 6. Owner PUT /_alex/cards/..%2Fevil rejected (400).
        let (c_trav, _, _) = tcp_http_custom(
            addr,
            "PUT",
            "/_alex/cards/..%2Fevil",
            &[
                ("Cookie", &set_cookie),
                ("Origin", origin.as_str()),
                ("X-Alex-Csrf", &csrf),
            ],
            Some(custom_payload.as_bytes()),
        )
        .await;
        assert_eq!(c_trav, 400, "path traversal slug must be rejected");

        // 7. Owner PUT /_alex/cards/deploy-gate succeeds, writes repo file, git-commits cleanly.
        let (c_put, _, b_put) = tcp_http_custom(
            addr,
            "PUT",
            "/_alex/cards/deploy-gate",
            &[
                ("Cookie", &set_cookie),
                ("Origin", origin.as_str()),
                ("X-Alex-Csrf", &csrf),
            ],
            Some(custom_payload.as_bytes()),
        )
        .await;
        assert_eq!(c_put, 200, "Owner PUT /_alex/cards/deploy-gate failed: {b_put}");
        let snap1: Value = serde_json::from_str(&b_put).unwrap();
        assert!(
            snap1["cards"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["template"]["id"] == "deploy-gate" && c["source"] == "repo")
        );
        assert!(tmp.join("alex/repo/.alex/cards/deploy-gate.json").is_file());

        // 8. Owner DELETE built-in default refused (409).
        let (c_del_bi, _, _) = tcp_http_custom(
            addr,
            "DELETE",
            "/_alex/cards/decision-desk",
            &[
                ("Cookie", &set_cookie),
                ("Origin", origin.as_str()),
                ("X-Alex-Csrf", &csrf),
            ],
            None,
        )
        .await;
        assert_eq!(c_del_bi, 409, "deleting built-in card must return 409");

        // 9. Owner DELETE custom repo card succeeds (200) and removes file from repo.
        let (c_del_ok, _, b_del_ok) = tcp_http_custom(
            addr,
            "DELETE",
            "/_alex/cards/deploy-gate",
            &[
                ("Cookie", &set_cookie),
                ("Origin", origin.as_str()),
                ("X-Alex-Csrf", &csrf),
            ],
            None,
        )
        .await;
        assert_eq!(c_del_ok, 200, "deleting custom card failed: {b_del_ok}");
        let snap2: Value = serde_json::from_str(&b_del_ok).unwrap();
        assert!(
            snap2["cards"]
                .as_array()
                .unwrap()
                .iter()
                .all(|c| c["template"]["id"] != "deploy-gate")
        );
        assert!(!tmp.join("alex/repo/.alex/cards/deploy-gate.json").exists());

        let _ = stx.send(true);
        h.wait().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn single_origin_ui_connect_endpoints_and_extract_sse_revocation_e2e() {
        let tmp = short_test_tmp("ui-connect");
        let ws = tmp.join("w");
        let rt = tmp.join("r");
        let alex_dir = tmp.join("alex");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&rt).unwrap();
        let token_file = rt.join("daemon.tok");

        let (stx, srx) = watch::channel(false);
        let mut cfg = DaemonConfig::from_defaults(rt.clone(), ws.clone());
        cfg.base_url = "http://127.0.0.1:1".into();
        cfg.data_dir = rt.clone();
        cfg.alex_dir = alex_dir.clone();
        cfg.token_file = token_file;
        cfg.listen_addr = Some("127.0.0.1:0".parse().unwrap());
        cfg.enable_journal = false;

        let h = start_daemon(cfg, srx).await.unwrap();
        let addr = h.listen_addr.unwrap();
        let secret = h.token.as_str();

        // 1. Unauthenticated requests to all 4 endpoints return 401 (never 404).
        for path in [
            "/_alex/connect/session",
            "/_alex/connect/extract/events",
            "/_alex/connect/ontology/state",
            "/_alex/connect/datasets",
        ] {
            let (st, _) = tcp_http_raw(addr, "GET", path, "wrong-token", None).await;
            assert_eq!(st, 401, "unauthenticated GET {path} must return 401");
        }

        // 2. Owner cookie login -> verify all 4 endpoints return 200 OK with valid contracts.
        let login_body = json!({ "token": secret }).to_string();
        let login_raw = format!(
            "POST /_alex/auth/login HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{login_body}",
            login_body.len()
        );
        let mut ls = tokio::net::TcpStream::connect(addr).await.unwrap();
        ls.write_all(login_raw.as_bytes()).await.unwrap();
        let mut lresp = Vec::new();
        ls.read_to_end(&mut lresp).await.unwrap();
        let lstr = String::from_utf8_lossy(&lresp);
        assert!(lstr.starts_with("HTTP/1.1 200 "), "owner login failed: {lstr}");
        let cookie_pair = lstr
            .lines()
            .find_map(|l| {
                l.to_ascii_lowercase()
                    .starts_with("set-cookie:")
                    .then(|| l.split_once(':').map(|(_, v)| v.trim().split(';').next().unwrap_or("").to_string()))
                    .flatten()
            })
            .expect("Set-Cookie alex_session");
        let lbody: Value = serde_json::from_str(lstr.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let csrf = lbody["csrf_token"].as_str().unwrap().to_string();

        // GET /_alex/connect/session -> 200 { ok: true, session: null }
        let (st, body) = tcp_http_raw(addr, "GET", "/_alex/connect/session", secret, None).await;
        assert_eq!(st, 200, "GET /_alex/connect/session failed: {body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["ok"], json!(true));
        assert!(v["session"].is_null());

        // PUT /_alex/connect/session with cookie + CSRF persists session and strips secrets.
        let sess_payload = json!({
            "schema": "alex.ui.session.v1",
            "sessionId": "sess-0123456789abcdef01234567",
            "rev": 1,
            "purpose": "trainer",
            "trainer": { "active": true, "targetPlugin": "alex-sales" },
            "origin": null,
            "originChosen": false,
            "stepTwo": "none",
            "room": "conversation",
            "model": "alex",
            "sshPluginShown": false,
            "activeCards": [],
            "wizards": [],
            "extractTurns": [],
            "counters": { "turn": 1, "wire": 0 },
            "turns": [{ "id": "u-1", "role": "user", "text": "hi", "password": "secret" }],
            "wire": []
        })
        .to_string();
        let put_raw = format!(
            "PUT /_alex/connect/session HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\nCookie: {cookie_pair}\r\nX-Alex-Csrf: {csrf}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sess_payload}",
            sess_payload.len()
        );
        let mut ps = tokio::net::TcpStream::connect(addr).await.unwrap();
        ps.write_all(put_raw.as_bytes()).await.unwrap();
        let mut presp = Vec::new();
        ps.read_to_end(&mut presp).await.unwrap();
        let pstr = String::from_utf8_lossy(&presp);
        assert!(pstr.starts_with("HTTP/1.1 200 "), "PUT /_alex/connect/session failed: {pstr}");
        let pbody: Value = serde_json::from_str(pstr.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(pbody["ok"], json!(true));
        assert_eq!(pbody["session"]["purpose"], json!("trainer"));
        assert!(pbody["session"]["turns"][0].get("password").is_none());

        // GET /_alex/connect/session returns persisted session.
        let (st, body) = tcp_http_raw(addr, "GET", "/_alex/connect/session", secret, None).await;
        assert_eq!(st, 200);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["session"]["sessionId"], json!("sess-0123456789abcdef01234567"));

        // DELETE /_alex/connect/session resets persisted session.
        let del_raw = format!(
            "DELETE /_alex/connect/session HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\nCookie: {cookie_pair}\r\nX-Alex-Csrf: {csrf}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let mut ds = tokio::net::TcpStream::connect(addr).await.unwrap();
        ds.write_all(del_raw.as_bytes()).await.unwrap();
        let mut dresp = Vec::new();
        ds.read_to_end(&mut dresp).await.unwrap();
        assert!(String::from_utf8_lossy(&dresp).starts_with("HTTP/1.1 200 "));
        let (st, body) = tcp_http_raw(addr, "GET", "/_alex/connect/session", secret, None).await;
        assert_eq!(st, 200);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert!(v["session"].is_null());

        // GET /_alex/connect/ontology/state -> 200 OK with valid OntologyState.
        let (st, body) = tcp_http_raw(addr, "GET", "/_alex/connect/ontology/state", secret, None).await;
        assert_eq!(st, 200, "GET /_alex/connect/ontology/state failed: {body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["ok"], json!(true));
        assert!(v["cards"].is_array());

        // GET /_alex/connect/datasets -> 200 OK with built-in folders and datasets array.
        let (st, body) = tcp_http_raw(addr, "GET", "/_alex/connect/datasets", secret, None).await;
        assert_eq!(st, 200, "GET /_alex/connect/datasets failed: {body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["ok"], json!(true));
        assert!(v["datasets"].is_array());
        assert_eq!(v["folders"].as_array().unwrap().len(), 3);

        // GET /_alex/connect/extract/events -> 200 SSE with snapshot, terminates immediately on logout!
        let mut sse = tokio::net::TcpStream::connect(addr).await.unwrap();
        let sse_req = format!(
            "GET /_alex/connect/extract/events HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\nCookie: {cookie_pair}\r\n\r\n"
        );
        sse.write_all(sse_req.as_bytes()).await.unwrap();
        let mut first_buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(3), sse.read(&mut first_buf))
            .await
            .unwrap()
            .unwrap();
        let first_chunk = String::from_utf8_lossy(&first_buf[..n]);
        assert!(
            first_chunk.contains("200 OK")
                && first_chunk.contains("text/event-stream")
                && first_chunk.contains("event: snapshot")
                && first_chunk.contains("{\"jobs\":[]}"),
            "extract SSE init failed: {first_chunk}"
        );

        let logout_raw = format!(
            "POST /_alex/auth/logout HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\nCookie: {cookie_pair}\r\nX-Alex-Csrf: {csrf}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let mut out_s = tokio::net::TcpStream::connect(addr).await.unwrap();
        out_s.write_all(logout_raw.as_bytes()).await.unwrap();
        let mut out_resp = Vec::new();
        out_s.read_to_end(&mut out_resp).await.unwrap();
        assert!(String::from_utf8_lossy(&out_resp).starts_with("HTTP/1.1 200 "));

        let mut tail = Vec::new();
        let eof_res = tokio::time::timeout(Duration::from_secs(2), sse.read_to_end(&mut tail)).await;
        assert!(eof_res.is_ok(), "extract SSE stream must terminate immediately on logout");

        let _ = stx.send(true);
        h.wait().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn settings_ontology_http_sse_and_inner_ring_guards() {
        let tmp = short_test_tmp("set-ont");
        let ws = tmp.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let base_url = spawn_mock_sse(vec![]).await;

        let mut cfg = DaemonConfig::from_defaults(tmp.join("rt"), ws);
        cfg.base_url = base_url;
        cfg.allow_unauthenticated = true;
        cfg.listen_addr = Some("127.0.0.1:0".parse().unwrap());
        let (stx, srx) = watch::channel(false);
        let h = start_daemon(cfg, srx).await.unwrap();
        let addr = h.listen_addr.unwrap();

        // 1. GET /_alex/settings returns built-in ontology settings including stream-animation & observability.
        let (c0, b0) = tcp_http_raw(addr, "GET", "/_alex/settings", &h.token, None).await;
        assert_eq!(c0, 200, "GET /_alex/settings failed: {b0}");
        let snap0: Value = serde_json::from_str(&b0).unwrap();
        let ids: Vec<&str> = snap0["settings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["definition"]["id"].as_str())
            .collect();
        assert!(ids.contains(&"experience.stream-animation"));
        assert!(ids.contains(&"observability.tool-calls"));
        assert!(ids.contains(&"observability.spawned-children"));

        // 2. Connect to GET /_alex/settings/events SSE and confirm initial snapshot arrives.
        let mut sse_conn = tokio::net::TcpStream::connect(addr).await.unwrap();
        let sse_req = format!(
            "GET /_alex/settings/events HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {}\r\n\r\n",
            h.token
        );
        sse_conn.write_all(sse_req.as_bytes()).await.unwrap();
        let mut sse_reader = BufReader::new(sse_conn);
        let mut init_buf = String::new();
        for _ in 0..20 {
            let mut l = String::new();
            tokio::time::timeout(Duration::from_secs(2), sse_reader.read_line(&mut l))
                .await
                .unwrap()
                .unwrap();
            init_buf.push_str(&l);
            if init_buf.contains("event: snapshot") && init_buf.contains("\"alex.settings.v1\"") {
                break;
            }
        }
        assert!(init_buf.contains("event: snapshot"), "missing snapshot frame: {init_buf}");

        // 3. PATCH /_alex/settings/experience.stream-animation/value broadcasts live SSE update!
        let patch_body = json!({
            "value": {
                "mode": "syllable",
                "fade": true,
                "speed_limit": true,
                "units_per_sec": 32,
                "fade_ms": 200
            }
        });
        let (c_patch, b_patch) = tcp_http_raw(
            addr,
            "PATCH",
            "/_alex/settings/experience.stream-animation/value",
            &h.token,
            Some(patch_body),
        )
        .await;
        assert_eq!(c_patch, 200, "PATCH value failed: {b_patch}");
        assert!(b_patch.contains("\"syllable\""));

        let mut ev_buf = String::new();
        for _ in 0..10 {
            let mut l = String::new();
            tokio::time::timeout(Duration::from_secs(2), sse_reader.read_line(&mut l))
                .await
                .unwrap()
                .unwrap();
            ev_buf.push_str(&l);
            if ev_buf.contains("event: settings") && ev_buf.contains("experience.stream-animation") {
                break;
            }
        }
        assert!(ev_buf.contains("\"value_changed\""), "SSE missed live value_changed: {ev_buf}");

        // 4. PUT /_alex/settings/<id> creates a brand-new repo-backed setting & DELETE removes it cleanly.
        let put_body = json!({
            "definition": {
                "schema": "alex.setting.v1",
                "id": "appearance.column-width",
                "category": "appearance",
                "label": "Largura da coluna",
                "description": "Ajusta a largura máxima da coluna de conversa.",
                "scope": "owner",
                "control": { "kind": "range", "min": 600, "max": 1040, "step": 20, "unit": "px" },
                "default": 720,
                "bindings": [{ "target": "css_var", "name": "--column", "template": "{{value}}px" }]
            },
            "value": 860
        });
        let (c_put, b_put) = tcp_http_raw(
            addr,
            "PUT",
            "/_alex/settings/appearance.column-width",
            &h.token,
            Some(put_body),
        )
        .await;
        assert_eq!(c_put, 200, "PUT custom setting failed: {b_put}");
        assert!(b_put.contains("appearance.column-width") && b_put.contains("860"));

        // 5. Inner Ring rejects low-contrast colors with 400.
        let bad_colors = json!({
            "value": { "enabled": true, "ground": "#111111", "text": "#1e1e1e", "accent": "#222222" }
        });
        let (c_bad, _) = tcp_http_raw(
            addr,
            "PATCH",
            "/_alex/settings/appearance.colors/value",
            &h.token,
            Some(bad_colors),
        )
        .await;
        assert_eq!(c_bad, 400);

        let (c_del, b_del) = tcp_http_raw(
            addr,
            "DELETE",
            "/_alex/settings/appearance.column-width",
            &h.token,
            None,
        )
        .await;
        assert_eq!(c_del, 200, "DELETE custom setting failed: {b_del}");
        assert!(!b_del.contains("appearance.column-width"));

        let _ = stx.send(true);
        h.wait().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn web_chat_sse_emits_redacted_tool_events_child_meta_and_paragraph_separator() {
        let tmp = short_test_tmp("sse-tool");
        let ws = tmp.join("ws");
        std::fs::create_dir_all(&ws).unwrap();

        let sse_step1 = concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"Inspecting files:\"},\"finish_reason\":null}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_t1\",\"type\":\"function\",\"function\":{\"name\":\"write\",\"arguments\":\"{\\\"path\\\":\\\"check.txt\\\",\\\"content\\\":\\\"Bearer supersecrettoken123\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
            "data: [DONE]\n\n"
        );
        let sse_step2 = concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"Registry ready.\"},\"finish_reason\":\"stop\"}]}\n\n",
            "data: [DONE]\n\n"
        );
        let base_url = spawn_mock_sse(vec![sse_step1.into(), sse_step2.into()]).await;

        let mut cfg = DaemonConfig::from_defaults(tmp.join("rt"), ws);
        cfg.base_url = base_url;
        cfg.allow_unauthenticated = true;
        cfg.listen_addr = Some("127.0.0.1:0".parse().unwrap());
        let (stx, srx) = watch::channel(false);
        let h = start_daemon(cfg, srx).await.unwrap();
        let addr = h.listen_addr.unwrap();

        let payload = json!({
            "model": "alex",
            "stream": true,
            "messages": [{ "role": "user", "content": "check files" }]
        })
        .to_string();
        let req = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            h.token,
            payload.len()
        );
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        let raw_sse = String::from_utf8_lossy(&out).to_string();

        let mut saw_started = false;
        let mut saw_finished = false;
        let mut combined_prose = String::new();
        for line in raw_sse.lines() {
            let Some(data) = line.strip_prefix("data: ") else { continue };
            if data == "[DONE]" { continue; }
            let Ok(v) = serde_json::from_str::<Value>(data) else { continue };
            if let Some(ev) = v.get("alex_event") {
                match ev["type"].as_str() {
                    Some("tool_started") => {
                        saw_started = true;
                        assert_eq!(ev["call_id"], "call_t1");
                        assert_eq!(ev["tool"], "write");
                        assert!(!ev["args_preview"].as_str().unwrap_or("").contains("supersecrettoken123"));
                    }
                    Some("tool_finished") => {
                        saw_finished = true;
                        assert_eq!(ev["call_id"], "call_t1");
                        assert_eq!(ev["tool"], "write");
                        assert_eq!(ev["ok"], true);
                        assert!(ev["duration_ms"].is_u64());
                    }
                    _ => {}
                }
            }
            if let Some(c) = v["choices"][0]["delta"]["content"].as_str() {
                combined_prose.push_str(c);
            }
        }
        assert!(saw_started, "missing tool_started alex_event in SSE: {raw_sse}");
        assert!(saw_finished, "missing tool_finished alex_event in SSE: {raw_sse}");
        assert_eq!(combined_prose, "Inspecting files:\n\nRegistry ready.");

        // Also verify spawned child / Meeseeks / desktop slot metadata extraction.
        let slot_child = extract_child_meta(
            "osworld_prepare_slot",
            r#"{"slot":"slot-2","task":"Open LibreOffice Calc"}"#,
            None,
            "c9",
        )
        .expect("desktop slot child");
        assert_eq!(slot_child.kind, "desktop_slot");
        assert_eq!(slot_child.slot.as_deref(), Some("slot-2"));

        let meeseeks = extract_child_meta(
            "spawn_subagent",
            r#"{"role":"Browser Scout","task":"Verify login flow"}"#,
            Some(r#"{"child_id":"msx-42"}"#),
            "c10",
        )
        .expect("meeseeks child");
        assert_eq!(meeseeks.kind, "subagent");
        assert_eq!(meeseeks.child_id, "msx-42");
        assert_eq!(meeseeks.label, "Browser Scout");

        let _ = stx.send(true);
        h.wait().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn commit_turn_session_state_commits_active_and_ignores_stale_or_nonpersistent_turns() {
        let mut state = SessionState {
            model: "alex-pro".into(),
            thinking: ThinkingLevel::High,
            answer_rev: 1,
            catalog: Vec::new(),
            messages: vec![ChatMessage::user_text("newer turn prompt")],
            busy: true,
            active_turn_id: Some("turn-2".into()),
            active_response_id: Some("resp-2".into()),
            telemetry: TelemetryState::default(),
        };

        // 1. Stale/cancelled turn (`turn-1`) MUST NOT overwrite `turn-2`'s messages or clear active slot!
        let stale_cleared = commit_turn_session_state(
            &mut state,
            "turn-1",
            vec![ChatMessage::user_text("stale cancelled turn")],
            true,
        );
        assert!(!stale_cleared);
        assert!(state.busy);
        assert_eq!(state.active_turn_id.as_deref(), Some("turn-2"));
        assert_eq!(state.active_response_id.as_deref(), Some("resp-2"));
        assert_eq!(state.messages.len(), 1);
        assert!(matches!(
            &state.messages[0],
            ChatMessage::User { parts } if matches!(parts.first(), Some(alex_agentd::alex_llm::ContentPart::Text(t)) if t == "newer turn prompt")
        ));

        // 2. Non-persistent turn (`persist_messages = false`) MUST NOT mutate session state even with matching id!
        let nonpersist_cleared = commit_turn_session_state(
            &mut state,
            "turn-2",
            vec![ChatMessage::user_text("visitor message")],
            false,
        );
        assert!(!nonpersist_cleared);
        assert!(state.busy);
        assert_eq!(state.active_turn_id.as_deref(), Some("turn-2"));
        assert_eq!(state.messages.len(), 1);

        // 3. Active persistent turn (`turn-2`) commits messages and clears busy + active ids!
        let active_cleared = commit_turn_session_state(
            &mut state,
            "turn-2",
            vec![
                ChatMessage::user_text("newer turn prompt"),
                ChatMessage::Assistant {
                    content: Some("completed answer".into()),
                    reasoning_content: None,
                    tool_calls: Vec::new(),
                },
            ],
            true,
        );
        assert!(active_cleared);
        assert!(!state.busy);
        assert!(state.active_turn_id.is_none());
        assert!(state.active_response_id.is_none());
        assert_eq!(state.messages.len(), 2);

        // 4. Subsequent late stale finish after slot is idle MUST NOT overwrite committed messages!
        let late_cleared = commit_turn_session_state(
            &mut state,
            "turn-1",
            vec![ChatMessage::user_text("late overwrite attempt")],
            true,
        );
        assert!(!late_cleared);
        assert_eq!(state.messages.len(), 2);

        // 5. Journal write+flush MUST succeed before advancing `journal_last_seq`; write error leaves seq unchanged!
        let tmp_j = std::env::temp_dir().join(format!("alex-journal-seq-{}.jsonl", uuid::Uuid::new_v4()));
        let writable = OpenOptions::new().create(true).append(true).open(&tmp_j).unwrap();
        let j_mutex = std::sync::Mutex::new(Some(writable));
        let j_seq = AtomicU64::new(0);
        record_journal_line(&j_mutex, &j_seq, 7, "{\"seq\":7}\n").expect("writable journal succeeds");
        assert_eq!(j_seq.load(Ordering::Acquire), 7);
        assert_eq!(std::fs::read_to_string(&tmp_j).unwrap(), "{\"seq\":7}\n");

        // Replace with read-only handle so write_all fails fail-closed without advancing journal_last_seq.
        let readonly = std::fs::File::open(&tmp_j).unwrap();
        *j_mutex.lock().unwrap() = Some(readonly);
        let err = record_journal_line(&j_mutex, &j_seq, 8, "{\"seq\":8}\n")
            .expect_err("read-only journal must return fault");
        assert!(err.contains("journal write failed at seq 8"), "{err}");
        assert_eq!(j_seq.load(Ordering::Acquire), 7, "journal_last_seq must NOT advance on write failure");
        let _ = std::fs::remove_file(&tmp_j);
    }

    #[tokio::test]
    async fn commit_turn_session_state_stamp_and_publish_and_owner_core_skills_parity() {
        let tmp = short_test_tmp("ev-t1");
        let ws = tmp.join("ws");
        std::fs::create_dir_all(ws.join(".alex/skills/custom-check")).unwrap();
        std::fs::write(
            ws.join(".alex/skills/custom-check/SKILL.md"),
            "---\nname: custom-check\ndescription: Verify live Escape Velocity skill discovery.\n---\nRun checks.\n",
        )
        .unwrap();

        let received_bodies = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let bodies_c = Arc::clone(&received_bodies);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let llm_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let b = Arc::clone(&bodies_c);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65536];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    b.lock().await.push(String::from_utf8_lossy(&buf[..n]).to_string());
                    let sse = concat!(
                        "data: {\"choices\":[{\"delta\":{\"content\":\"Core loop parity ok.\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":30,\"completion_tokens\":6,\"total_tokens\":36}}\n\n",
                        "data: [DONE]\n\n"
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        sse.len(),
                        sse
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let mut cfg = DaemonConfig::from_defaults(tmp.join("rt"), ws.clone());
        cfg.base_url = format!("http://{llm_addr}/v1");
        cfg.allow_unauthenticated = true;
        cfg.listen_addr = Some("127.0.0.1:0".parse().unwrap());
        let (stx, srx) = watch::channel(false);
        let h = start_daemon(cfg, srx).await.expect("start daemon");
        let addr = h.listen_addr.unwrap();
        let req_body = serde_json::json!({
            "model": "alex-pro",
            "stream": false,
            "messages": [{"role": "user", "content": "Check discovered skills."}]
        })
        .to_string();
        let req = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            h.token,
            req_body.len(),
            req_body
        );
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        let raw = String::from_utf8_lossy(&out).to_string();
        assert!(raw.contains("Core loop parity ok."), "unexpected reply: {raw}");

        // Verify Owner turn received Core's discovered `<available_skills>` AND `task` tool definition!
        let seen = received_bodies.lock().await;
        assert!(!seen.is_empty());
        assert!(
            seen[0].contains("custom-check"),
            "Owner turn must include Core-discovered skill in prompt: {}",
            seen[0]
        );
        assert!(
            seen[0].contains("\"name\":\"task\""),
            "Owner turn must include Core `task` subagent tool: {}",
            seen[0]
        );

        let _ = stx.send(true);
        h.wait().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn privileged_owner_receives_subagent_and_mcp_tools_while_non_privileged_stays_locked_out() {
        let tmp = short_test_tmp("owner-tools-rbac");
        let ws = tmp.join("ws");
        std::fs::create_dir_all(&ws).unwrap();

        let captured_bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_c = Arc::clone(&captured_bodies);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((mut s, _)) = listener.accept().await else { break };
                let cap = Arc::clone(&captured_c);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let header_end;
                    loop {
                        let n = s.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = find_crlf_crlf(&buf) {
                            header_end = pos;
                            break;
                        }
                    }
                    let head = String::from_utf8_lossy(&buf[..header_end]);
                    let content_len: usize = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while buf.len() < header_end + 4 + content_len {
                        let n = s.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    if let Ok(val) =
                        serde_json::from_slice::<Value>(&buf[header_end + 4..header_end + 4 + content_len])
                    {
                        cap.lock().await.push(val);
                    }
                    let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                        sse.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let mut cfg = DaemonConfig::from_defaults(tmp.join("rt"), ws);
        cfg.base_url = format!("http://{mock_addr}/v1");
        cfg.allow_unauthenticated = true;
        cfg.listen_addr = Some("127.0.0.1:0".parse().unwrap());
        let (stx, srx) = watch::channel(false);
        let h = start_daemon(cfg, srx).await.unwrap();
        let addr = h.listen_addr.unwrap();

        async fn send_chat(addr: SocketAddr, token: &str, role_hdr: Option<&str>) -> String {
            let payload = json!({
                "model": "alex",
                "stream": false,
                "messages": [{ "role": "user", "content": "hi" }]
            })
            .to_string();
            let extra = role_hdr
                .map(|r| format!("X-Alex-Caller-Role: {r}\r\n"))
                .unwrap_or_default();
            let req = format!(
                "POST /v1/chat/completions HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n{extra}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                payload.len()
            );
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(req.as_bytes()).await.unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.unwrap();
            String::from_utf8_lossy(&out).to_string()
        }

        // 1. Privileged Owner turn
        let r_owner = send_chat(addr, &h.token, None).await;
        assert!(r_owner.starts_with("HTTP/1.1 200"), "owner chat failed: {r_owner}");
        // 2. Non-privileged Curator turn (narrowed via X-Alex-Caller-Role)
        let r_curator = send_chat(addr, &h.token, Some("curator")).await;
        assert!(r_curator.starts_with("HTTP/1.1 200"), "curator chat failed: {r_curator}");
        // 3. Non-privileged EndUser turn (unknown role fails closed to EndUser)
        let r_enduser = send_chat(addr, &h.token, Some("end_user")).await;
        assert!(r_enduser.starts_with("HTTP/1.1 200"), "end_user chat failed: {r_enduser}");

        let bodies = captured_bodies.lock().await;
        assert_eq!(bodies.len(), 3);

        let tool_names = |idx: usize| -> Vec<String> {
            bodies[idx]["tools"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|t| t["function"]["name"].as_str().map(str::to_string))
                .collect()
        };

        let owner_tools = tool_names(0);
        for required in ["task", "unlock_plugin", "tool_search", "tool_call", "self_diagnose"] {
            assert!(
                owner_tools.iter().any(|t| t == required),
                "Owner turn missing `{required}` in tools: {owner_tools:?}"
            );
        }
        let owner_sys = bodies[0]["messages"][0]["content"].as_str().unwrap_or("");
        assert!(
            !owner_sys.trim().is_empty(),
            "Owner system prompt must be populated (canonical SOUL.md or Core default)"
        );

        for (label, idx) in [("Curator", 1usize), ("EndUser", 2usize)] {
            let names = tool_names(idx);
            for forbidden in [
                "task",
                "spawn_agent",
                "unlock_plugin",
                "tool_search",
                "tool_call",
                "self_diagnose",
            ] {
                assert!(
                    !names.iter().any(|t| t == forbidden),
                    "{label} turn MUST NOT receive `{forbidden}`: {names:?}"
                );
            }
            let sys = bodies[idx]["messages"][0]["content"].as_str().unwrap_or("");
            assert!(
                !sys.contains("Situational delegation (`task`)"),
                "{label} system prompt MUST NOT enable subagents"
            );
        }

        let _ = stx.send(true);
        h.wait().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn owner_spawn_agent_runs_parallel_meeseeks_and_streams_full_child_session_sse() {
        let tmp = short_test_tmp("owner-spawn-sse");
        let ws = tmp.join("ws");
        std::fs::create_dir_all(&ws).unwrap();

        let child_tool_schemas: Arc<Mutex<Vec<Vec<String>>>> = Arc::new(Mutex::new(Vec::new()));
        let child_schemas_c = Arc::clone(&child_tool_schemas);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else { break };
                let schemas_sink = Arc::clone(&child_schemas_c);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let header_end;
                    loop {
                        let n = s.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = find_crlf_crlf(&buf) {
                            header_end = pos;
                            break;
                        }
                    }
                    let head = String::from_utf8_lossy(&buf[..header_end]);
                    let content_len: usize = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while buf.len() < header_end + 4 + content_len {
                        let n = s.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    let req_json: Value =
                        serde_json::from_slice(&buf[header_end + 4..header_end + 4 + content_len])
                            .unwrap_or_default();
                    let msgs = req_json["messages"].as_array().cloned().unwrap_or_default();
                    let has_tool_result = msgs.iter().any(|m| m["role"] == "tool");
                    let all_text = serde_json::to_string(&msgs).unwrap_or_default();
                    let is_child = all_text.contains("<task_identity");

                    if is_child {
                        let names: Vec<String> = req_json["tools"]
                            .as_array()
                            .unwrap_or(&vec![])
                            .iter()
                            .filter_map(|t| t["function"]["name"].as_str().map(str::to_string))
                            .collect();
                        schemas_sink.lock().await.push(names);
                    }

                    let sse = if is_child && all_text.contains("id=\\\"alpha\\\"") {
                        if !has_tool_result {
                            concat!(
                                "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"Planning alpha file write.\"},\"finish_reason\":null}]}\n\n",
                                "data: {\"choices\":[{\"delta\":{\"content\":\"Alpha starting work.\"},\"finish_reason\":null}]}\n\n",
                                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"a_w1\",\"type\":\"function\",\"function\":{\"name\":\"write\",\"arguments\":\"{\\\"path\\\":\\\"alpha.txt\\\",\\\"content\\\":\\\"alpha-ok\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                                "data: [DONE]\n\n"
                            )
                        } else {
                            "data: {\"choices\":[{\"delta\":{\"content\":\"Alpha wrote alpha.txt.\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"
                        }
                    } else if is_child && all_text.contains("id=\\\"beta\\\"") {
                        if !has_tool_result {
                            concat!(
                                "data: {\"choices\":[{\"delta\":{\"content\":\"Beta starting work.\"},\"finish_reason\":null}]}\n\n",
                                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"b_w1\",\"type\":\"function\",\"function\":{\"name\":\"write\",\"arguments\":\"{\\\"path\\\":\\\"beta.txt\\\",\\\"content\\\":\\\"beta-ok\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                                "data: [DONE]\n\n"
                            )
                        } else {
                            "data: {\"choices\":[{\"delta\":{\"content\":\"Beta wrote beta.txt.\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"
                        }
                    } else if !has_tool_result {
                        concat!(
                            "data: {\"choices\":[{\"delta\":{\"content\":\"Spawning two parallel Meeseeks.\"},\"finish_reason\":null}]}\n\n",
                            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"sp_parent_1\",\"type\":\"function\",\"function\":{\"name\":\"spawn_agent\",\"arguments\":\"{\\\"tasks\\\":[{\\\"id\\\":\\\"alpha\\\",\\\"label\\\":\\\"Alpha Runner\\\",\\\"slot_id\\\":\\\"slot-1\\\",\\\"objective\\\":\\\"Write alpha.txt\\\"},{\\\"id\\\":\\\"beta\\\",\\\"label\\\":\\\"Beta Runner\\\",\\\"slot_id\\\":\\\"slot-2\\\",\\\"objective\\\":\\\"Write beta.txt\\\"}]}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                            "data: [DONE]\n\n"
                        )
                    } else {
                        "data: {\"choices\":[{\"delta\":{\"content\":\"Both Meeseeks finished cleanly.\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"
                    };

                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                        sse.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let mut cfg = DaemonConfig::from_defaults(tmp.join("rt"), ws.clone());
        cfg.base_url = format!("http://{mock_addr}/v1");
        cfg.allow_unauthenticated = true;
        cfg.listen_addr = Some("127.0.0.1:0".parse().unwrap());
        let (stx, srx) = watch::channel(false);
        let h = start_daemon(cfg, srx).await.unwrap();
        let addr = h.listen_addr.unwrap();

        let payload = json!({
            "model": "alex",
            "stream": true,
            "messages": [{ "role": "user", "content": "Run two parallel Meeseeks" }]
        })
        .to_string();
        let req = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            h.token,
            payload.len()
        );
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        let raw_sse = String::from_utf8_lossy(&out).to_string();

        assert_eq!(std::fs::read_to_string(ws.join("alpha.txt")).unwrap(), "alpha-ok");
        assert_eq!(std::fs::read_to_string(ws.join("beta.txt")).unwrap(), "beta-ok");

        let schemas = child_tool_schemas.lock().await;
        assert!(!schemas.is_empty(), "expected child LLM calls");
        for child_tools in schemas.iter() {
            assert!(child_tools.iter().any(|t| t == "tool_search"));
            assert!(child_tools.iter().any(|t| t == "tool_call"));
            assert!(!child_tools.iter().any(|t| t == "task" || t == "spawn_agent"));
        }

        let mut started_ids = std::collections::HashSet::new();
        let mut finished_ids = std::collections::HashSet::new();
        let mut saw_alpha_reasoning = false;
        let mut saw_alpha_text = false;
        let mut saw_beta_text = false;
        let mut saw_child_tool_started = 0usize;
        let mut saw_child_tool_finished = 0usize;
        let mut parent_prose = String::new();

        for line in raw_sse.lines() {
            let Some(data) = line.strip_prefix("data: ") else { continue };
            if data == "[DONE]" { continue; }
            let Ok(v) = serde_json::from_str::<Value>(data) else { continue };
            if let Some(c) = v["choices"][0]["delta"]["content"].as_str() {
                parent_prose.push_str(c);
            }
            let Some(ev) = v.get("alex_event") else { continue };
            match ev["type"].as_str() {
                Some("child_started") => {
                    let cid = ev["child_id"].as_str().unwrap().to_string();
                    assert_eq!(ev["kind"], "subagent");
                    if cid == "subagent-alpha" {
                        assert_eq!(ev["label"], "Alpha Runner");
                        assert_eq!(ev["slot_id"], "slot-1");
                        assert_eq!(ev["task"], "Write alpha.txt");
                    } else if cid == "subagent-beta" {
                        assert_eq!(ev["label"], "Beta Runner");
                        assert_eq!(ev["slot_id"], "slot-2");
                        assert_eq!(ev["task"], "Write beta.txt");
                    }
                    started_ids.insert(cid);
                }
                Some("child_delta") => {
                    let cid = ev["child_id"].as_str().unwrap_or("");
                    if cid == "subagent-alpha" {
                        if ev["reasoning_delta"].as_str().unwrap_or("").contains("Planning alpha") {
                            saw_alpha_reasoning = true;
                        }
                        if ev["text_delta"].as_str().unwrap_or("").contains("Alpha wrote alpha.txt") {
                            saw_alpha_text = true;
                        }
                    } else if cid == "subagent-beta"
                        && ev["text_delta"].as_str().unwrap_or("").contains("Beta wrote beta.txt")
                    {
                        saw_beta_text = true;
                    }
                }
                Some("child_tool_started") => {
                    saw_child_tool_started += 1;
                    assert_eq!(ev["tool"], "write");
                }
                Some("child_tool_finished") => {
                    saw_child_tool_finished += 1;
                    assert_eq!(ev["tool"], "write");
                    assert_eq!(ev["ok"], true);
                    assert!(ev["duration_ms"].is_u64());
                }
                Some("child_finished") => {
                    assert_eq!(ev["ok"], true);
                    assert_eq!(ev["status"], "completed");
                    assert!(ev["duration_ms"].is_u64());
                    finished_ids.insert(ev["child_id"].as_str().unwrap().to_string());
                }
                _ => {}
            }
        }

        assert!(started_ids.contains("subagent-alpha"), "missing subagent-alpha child_started");
        assert!(started_ids.contains("subagent-beta"), "missing subagent-beta child_started");
        assert!(finished_ids.contains("subagent-alpha"), "missing subagent-alpha child_finished");
        assert!(finished_ids.contains("subagent-beta"), "missing subagent-beta child_finished");
        assert!(saw_alpha_reasoning, "missing alpha reasoning_delta");
        assert!(saw_alpha_text, "missing alpha text_delta");
        assert!(saw_beta_text, "missing beta text_delta");
        assert_eq!(saw_child_tool_started, 2);
        assert_eq!(saw_child_tool_finished, 2);
        assert_eq!(
            parent_prose,
            "Spawning two parallel Meeseeks.\n\nBoth Meeseeks finished cleanly."
        );

        let _ = stx.send(true);
        h.wait().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn canonical_session_multi_subscriber_live_sync_restart_reset_and_logout_e2e() {
        let tmp = short_test_tmp("canon-e2e");
        let ws = tmp.join("w");
        let rt = tmp.join("r");
        let alex_dir = tmp.join("alex");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&rt).unwrap();
        std::fs::write(ws.join("note.txt"), "canonical-live-note").unwrap();

        let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_listener.local_addr().unwrap();
        let mock_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = mock_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65536];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let body = if req.contains("Audit note.txt in child") && !req.contains("canonical-live-note") {
                        concat!(
                            "data: {\"id\":\"cmpl-c1\",\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"child thinking\"},\"finish_reason\":null}]}\n\n",
                            "data: {\"id\":\"cmpl-c1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Child audit complete.\"},\"finish_reason\":null}]}\n\n",
                            "data: {\"id\":\"cmpl-c1\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
                            "data: [DONE]\n\n"
                        )
                    } else if req.contains("ping from api") {
                        concat!(
                            "data: {\"id\":\"cmpl-api\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"From API!\"},\"finish_reason\":null}]}\n\n",
                            "data: {\"id\":\"cmpl-api\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
                            "data: [DONE]\n\n"
                        )
                    } else if req.contains("ping from attached tui") {
                        concat!(
                            "data: {\"id\":\"cmpl-tui\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"From Attached TUI!\"},\"finish_reason\":null}]}\n\n",
                            "data: {\"id\":\"cmpl-tui\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
                            "data: [DONE]\n\n"
                        )
                    } else if !req.contains("canonical-live-note") {
                        concat!(
                            "data: {\"id\":\"cmpl-1\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"tool_calls\":[{\"index\":0,\"id\":\"call_read_1\",\"type\":\"function\",\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"path\\\":\\\"note.txt\\\"}\"}}]},\"finish_reason\":null}]}\n\n",
                            "data: {\"id\":\"cmpl-1\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
                            "data: [DONE]\n\n"
                        )
                    } else if !req.contains("Child audit complete.") {
                        concat!(
                            "data: {\"id\":\"cmpl-2\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"tool_calls\":[{\"index\":0,\"id\":\"call_spawn_1\",\"type\":\"function\",\"function\":{\"name\":\"spawn_agent\",\"arguments\":\"{\\\"tasks\\\":[{\\\"id\\\":\\\"m1\\\",\\\"label\\\":\\\"Audit Meeseeks\\\",\\\"slot_id\\\":\\\"slot-1\\\",\\\"objective\\\":\\\"Audit note.txt in child\\\"}]}\"}}]},\"finish_reason\":null}]}\n\n",
                            "data: {\"id\":\"cmpl-2\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
                            "data: [DONE]\n\n"
                        )
                    } else {
                        concat!(
                            "data: {\"id\":\"cmpl-3\",\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"checking note\"},\"finish_reason\":null}]}\n\n",
                            "data: {\"id\":\"cmpl-3\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hello \"},\"finish_reason\":null}]}\n\n",
                            "data: {\"id\":\"cmpl-3\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"world!\"},\"finish_reason\":null}]}\n\n",
                            "data: {\"id\":\"cmpl-3\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
                            "data: [DONE]\n\n"
                        )
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.flush().await;
                });
            }
        });

        async fn read_sse_until(
            stream: &mut tokio::net::TcpStream,
            acc: &mut String,
            needle: &str,
        ) {
            let mut buf = vec![0u8; 4096];
            let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
            while !acc.contains(needle) {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                assert!(!remaining.is_zero(), "timed out waiting for `{needle}` in SSE:\n{acc}");
                let n = tokio::time::timeout(remaining, stream.read(&mut buf))
                    .await
                    .unwrap_or_else(|_| panic!("timeout waiting for `{needle}` in SSE:\n{acc}"))
                    .unwrap();
                assert!(n > 0, "unexpected SSE EOF waiting for `{needle}`:\n{acc}");
                acc.push_str(&String::from_utf8_lossy(&buf[..n]));
            }
        }

        // Boot daemon #1.
        let (stx1, srx1) = watch::channel(false);
        let mut cfg1 = DaemonConfig::from_defaults(rt.clone(), ws.clone());
        cfg1.base_url = format!("http://{mock_addr}");
        cfg1.data_dir = rt.clone();
        cfg1.alex_dir = alex_dir.clone();
        cfg1.token_file = rt.join("daemon.tok");
        cfg1.listen_addr = Some("127.0.0.1:0".parse().unwrap());
        cfg1.enable_journal = false;
        cfg1.enable_tools = true;
        let h1 = start_daemon(cfg1, srx1).await.unwrap();
        let addr1 = h1.listen_addr.unwrap();
        let secret1 = h1.token.clone();

        // 1. Unauthenticated requests rejected with 401; non-Owner rejected with 403.
        for (method, path) in [
            ("GET", "/_alex/session/stream"),
            ("POST", "/_alex/session/message"),
            ("POST", "/_alex/session/stop"),
            ("POST", "/_alex/session/reset"),
        ] {
            let (st, _) = tcp_http_raw(addr1, method, path, "wrong-token", None).await;
            assert_eq!(st, 401, "unauth {method} {path} must be 401");
            let bearer_hdr = format!("Bearer {secret1}");
            let (st_cur, _, _) = tcp_http_custom(
                addr1,
                method,
                path,
                &[
                    ("Authorization", bearer_hdr.as_str()),
                    ("X-Alex-Caller-Role", "curator"),
                ],
                Some(b"{}"),
            )
            .await;
            assert_eq!(st_cur, 403, "curator {method} {path} must be 403");
        }

        // 2. Owner cookie login.
        let login_body = json!({ "token": secret1 }).to_string();
        let (c_login, login_hdrs, login_resp) = tcp_http_custom(
            addr1,
            "POST",
            "/_alex/auth/login",
            &[("Origin", &format!("http://127.0.0.1:{}", addr1.port()))],
            Some(login_body.as_bytes()),
        )
        .await;
        assert_eq!(c_login, 200, "login failed: {login_resp}");
        let login_json: Value = serde_json::from_str(&login_resp).unwrap();
        let csrf = login_json["csrf_token"].as_str().unwrap().to_string();
        let cookie_pair = login_hdrs
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("set-cookie")
                    .then(|| v.trim().split(';').next().unwrap_or("").to_string())
            })
            .expect("Set-Cookie");
        let origin = format!("http://127.0.0.1:{}", addr1.port());

        // Cookie POST without X-Alex-Csrf MUST be refused with 403.
        let (c_nocsrf, _, _) = tcp_http_custom(
            addr1,
            "POST",
            "/_alex/session/message",
            &[("Origin", origin.as_str()), ("Cookie", cookie_pair.as_str())],
            Some(br#"{"message":"no csrf"}"#),
        )
        .await;
        assert_eq!(c_nocsrf, 403, "cookie POST /_alex/session/message without X-Alex-Csrf must be 403");

        // 3. Open 2 concurrent SSE subscribers on GET /_alex/session/stream (sub1 cookie=Web, sub2 bearer=TUI).
        let mut sub1 = tokio::net::TcpStream::connect(addr1).await.unwrap();
        sub1.write_all(
            format!(
                "GET /_alex/session/stream HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: {origin}\r\nCookie: {cookie_pair}\r\n\r\n",
                addr1.port()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut sub2 = tokio::net::TcpStream::connect(addr1).await.unwrap();
        sub2.write_all(
            format!(
                "GET /_alex/session/stream HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {secret1}\r\n\r\n",
                addr1.port()
            )
            .as_bytes(),
        )
        .await
        .unwrap();

        let mut s1_buf = String::new();
        let mut s2_buf = String::new();
        read_sse_until(&mut sub1, &mut s1_buf, "event: session.snapshot").await;
        read_sse_until(&mut sub2, &mut s2_buf, "event: session.snapshot").await;
        assert!(s1_buf.contains("alex.canonical_session.v1"));
        assert!(s2_buf.contains("alex.canonical_session.v1"));

        // 4. POST /_alex/session/message (Web cookie) -> 202 Accepted, BOTH subscribers receive live events!
        let msg_body = json!({ "message": "read note.txt and greet me" }).to_string();
        let (c_msg, _, b_msg) = tcp_http_custom(
            addr1,
            "POST",
            "/_alex/session/message",
            &[
                ("Origin", origin.as_str()),
                ("Cookie", cookie_pair.as_str()),
                ("X-Alex-Csrf", csrf.as_str()),
            ],
            Some(msg_body.as_bytes()),
        )
        .await;
        assert_eq!(c_msg, 202, "POST /_alex/session/message failed: {b_msg}");
        let msg_json: Value = serde_json::from_str(&b_msg).unwrap();
        assert_eq!(msg_json["ok"], json!(true));
        let orig_session_id = msg_json["session_id"].as_str().unwrap().to_string();
        assert!(msg_json["turn_id"].as_str().is_some());
        assert!(msg_json["response_id"].as_str().is_some());

        read_sse_until(&mut sub1, &mut s1_buf, "event: turn.done").await;
        read_sse_until(&mut sub2, &mut s2_buf, "event: turn.done").await;
        for (label, buf) in [("sub1", &s1_buf), ("sub2", &s2_buf)] {
            assert!(buf.contains("event: turn.user"), "{label} missing turn.user:\n{buf}");
            assert!(buf.contains("event: turn.tool_started"), "{label} missing turn.tool_started:\n{buf}");
            assert!(buf.contains("\"read\""), "{label} missing tool name:\n{buf}");
            assert!(buf.contains("event: turn.tool_finished"), "{label} missing turn.tool_finished:\n{buf}");
            assert!(buf.contains("event: turn.child_started"), "{label} missing turn.child_started:\n{buf}");
            assert!(buf.contains("Audit Meeseeks"), "{label} missing child label:\n{buf}");
            assert!(buf.contains("event: turn.child_delta"), "{label} missing turn.child_delta:\n{buf}");
            assert!(buf.contains("Child audit complete."), "{label} missing child delta text:\n{buf}");
            assert!(buf.contains("event: turn.child_finished"), "{label} missing turn.child_finished:\n{buf}");
            assert!(buf.contains("event: turn.reasoning"), "{label} missing turn.reasoning:\n{buf}");
            assert!(buf.contains("event: turn.delta"), "{label} missing turn.delta:\n{buf}");
            assert!(buf.contains("Hello "), "{label} missing delta text:\n{buf}");
            assert!(buf.contains("world!"), "{label} missing second delta text:\n{buf}");
            assert!(buf.contains("event: turn.done"), "{label} missing turn.done:\n{buf}");
        }

        // 4b. Bearer-token POST /_alex/session/message (simulating `alex tui --attach`) broadcasts to BOTH!
        let tui_msg = json!({ "message": "ping from attached tui", "source": "tui" });
        let (c_tui, b_tui) =
            tcp_http_raw(addr1, "POST", "/_alex/session/message", &secret1, Some(tui_msg)).await;
        assert_eq!(c_tui, 202, "bearer POST /_alex/session/message failed: {b_tui}");
        read_sse_until(&mut sub1, &mut s1_buf, "From Attached TUI!").await;
        read_sse_until(&mut sub2, &mut s2_buf, "From Attached TUI!").await;
        assert!(s1_buf.contains("\"source\":\"tui\""));

        // 5. Persistent /v1/chat/completions turn also broadcasts onto the SAME canonical stream!
        let api_body = json!({
            "model": "test-model",
            "session": "default",
            "messages": [{ "role": "user", "content": "ping from api" }],
            "stream": false
        });
        let (c_api, b_api) =
            tcp_http_raw(addr1, "POST", "/v1/chat/completions", &secret1, Some(api_body)).await;
        assert_eq!(c_api, 200, "API chat completions failed: {b_api}");
        read_sse_until(&mut sub1, &mut s1_buf, "From API!").await;
        read_sse_until(&mut sub2, &mut s2_buf, "From API!").await;

        // Verify persisted file mode 0600 on Unix.
        let canon_file = alex_dir.join("runtime/session/canonical.json");
        assert!(canon_file.exists(), "canonical.json must be persisted");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&canon_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "canonical.json must be 0600, got {mode:04o}");
        }

        // Shutdown daemon #1 and restart daemon #2 against the SAME alex_dir.
        drop(sub1);
        drop(sub2);
        let _ = stx1.send(true);
        h1.wait().await;

        let (stx2, srx2) = watch::channel(false);
        let mut cfg2 = DaemonConfig::from_defaults(rt.clone(), ws.clone());
        cfg2.base_url = format!("http://{mock_addr}");
        cfg2.data_dir = rt.clone();
        cfg2.alex_dir = alex_dir.clone();
        cfg2.token_file = rt.join("daemon.tok");
        cfg2.listen_addr = Some("127.0.0.1:0".parse().unwrap());
        cfg2.enable_journal = false;
        let h2 = start_daemon(cfg2, srx2).await.unwrap();
        let addr2 = h2.listen_addr.unwrap();
        let secret2 = h2.token.clone();

        // Login on daemon #2.
        let origin2 = format!("http://127.0.0.1:{}", addr2.port());
        let login2_body = json!({ "token": secret2 }).to_string();
        let (c_l2, l2_hdrs, l2_resp) = tcp_http_custom(
            addr2,
            "POST",
            "/_alex/auth/login",
            &[("Origin", origin2.as_str())],
            Some(login2_body.as_bytes()),
        )
        .await;
        assert_eq!(c_l2, 200, "login2 failed: {l2_resp}");
        let csrf2 = serde_json::from_str::<Value>(&l2_resp).unwrap()["csrf_token"]
            .as_str()
            .unwrap()
            .to_string();
        let cookie2 = l2_hdrs
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("set-cookie")
                    .then(|| v.trim().split(';').next().unwrap_or("").to_string())
            })
            .expect("Set-Cookie 2");

        // 6. Open 2 subscribers after restart -> snapshot preserves continuous session_id & turns!
        let mut rsub1 = tokio::net::TcpStream::connect(addr2).await.unwrap();
        rsub1
            .write_all(
                format!(
                    "GET /_alex/session/stream HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: {origin2}\r\nCookie: {cookie2}\r\n\r\n",
                    addr2.port()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut rsub2 = tokio::net::TcpStream::connect(addr2).await.unwrap();
        rsub2
            .write_all(
                format!(
                    "GET /_alex/session/stream HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {secret2}\r\n\r\n",
                    addr2.port()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut r1_buf = String::new();
        let mut r2_buf = String::new();
        read_sse_until(&mut rsub1, &mut r1_buf, "Hello world!").await;
        read_sse_until(&mut rsub2, &mut r2_buf, "Hello world!").await;
        assert!(r1_buf.contains(&orig_session_id), "restart must preserve session_id: {r1_buf}");
        assert!(r1_buf.contains("From Attached TUI!"), "restart must preserve TUI turn: {r1_buf}");
        assert!(r1_buf.contains("From API!"), "restart must preserve API turn: {r1_buf}");

        // 6b. Submitting a new message AFTER restart MUST mint a unique turn_id (never collide with daemon #1's IDs!).
        let first_boot_turn_id = msg_json["turn_id"].as_str().unwrap().to_string();
        let post_restart_msg = json!({ "message": "ping from api", "source": "web" });
        let (c_post, b_post) =
            tcp_http_raw(addr2, "POST", "/_alex/session/message", &secret2, Some(post_restart_msg)).await;
        assert_eq!(c_post, 202, "post-restart message failed: {b_post}");
        let post_json: Value = serde_json::from_str(&b_post).unwrap();
        let post_turn_id = post_json["turn_id"].as_str().unwrap().to_string();
        assert!(
            post_turn_id.starts_with("alex-cmd-"),
            "post-restart turn_id must retain alex-cmd- prefix: {post_turn_id}"
        );
        assert_ne!(
            post_turn_id, first_boot_turn_id,
            "post-restart turn_id MUST NOT collide with pre-restart turn_id"
        );
        read_sse_until(&mut rsub1, &mut r1_buf, &post_turn_id).await;
        read_sse_until(&mut rsub1, &mut r1_buf, "event: turn.done").await;

        // 7. POST /_alex/session/reset (via bearer token, simulating TUI `/new`) clears BOTH subscribers with event: session.reset!
        let (c_rst, b_rst) =
            tcp_http_raw(addr2, "POST", "/_alex/session/reset", &secret2, Some(json!({}))).await;
        assert_eq!(c_rst, 200, "bearer reset failed: {b_rst}");
        read_sse_until(&mut rsub1, &mut r1_buf, "event: session.reset").await;
        read_sse_until(&mut rsub2, &mut r2_buf, "event: session.reset").await;

        // 8. Logout revokes cookie SSE stream (rsub1) immediately with session.revoked + EOF!
        let (c_out, _, _) = tcp_http_custom(
            addr2,
            "POST",
            "/_alex/auth/logout",
            &[
                ("Origin", origin2.as_str()),
                ("Cookie", cookie2.as_str()),
                ("X-Alex-Csrf", csrf2.as_str()),
            ],
            None,
        )
        .await;
        assert_eq!(c_out, 200);
        let mut tail = Vec::new();
        let eof_res = tokio::time::timeout(Duration::from_secs(2), rsub1.read_to_end(&mut tail)).await;
        assert!(eof_res.is_ok(), "canonical session SSE must terminate immediately on logout");
        let tail_str = String::from_utf8_lossy(&tail);
        assert!(
            tail_str.contains("event: session.revoked"),
            "expected session.revoked frame on logout, got: {tail_str}"
        );

        drop(rsub2);
        mock_task.abort();
        let _ = stx2.send(true);
        h2.wait().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
