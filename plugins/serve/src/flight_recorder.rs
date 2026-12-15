//! RFC 0008 §4–§5: Session-scoped in-memory Flight Recorder (`alex.flight_recorder.v1`),
//! overlapping 6-stage live voice waterfall, proactive fault detection (`0 B` on healthy turns),
//! typed late-fault SSE events, and read-only `self_diagnose` tool (Owner/Operator only).
//!
//! Hard invariants:
//! - `0 B` Core bloat (`crates/` and `Cargo.lock` untouched).
//! - Hard `~128 KiB` bounded memory cap across all rings with deterministic oldest-first eviction.
//! - Five-boundary allowlisted schema: numeric/enum/bounded-error-code fields only (zero raw
//!   audio, zero raw transcripts, zero secrets/PII).
//! - Strict `(principal_id, session_id)` isolation + `Owner` / `Operator` / `EndUser` matrix.
//! - Only `provenance == SpanProvenance::UserTurn` can trip automatic fault notices/incidents.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use alex_agentd::alex_llm::ToolDef;
use alex_protocol::evolution::{DoctorErrorEntry, DoctorSubsystem};
use alex_protocol::utc_ms;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, broadcast};

pub const FLIGHT_RECORDER_SCHEMA_V1: &str = "alex.flight_recorder.v1";
pub const MAX_FLIGHT_RECORDER_BYTES: usize = 128 * 1024;
pub const MAX_VOICE_TURNS: usize = 20;
pub const MAX_LLM_TURNS: usize = 20;
pub const MAX_ERROR_EVENTS: usize = 50;
pub const MAX_CLIENT_AUDIO_SAMPLES: usize = 30;
pub const MAX_INCIDENTS: usize = 16;
pub const MAX_PENDING_NOTICES: usize = 64;
pub const MAX_PROBE_PRINCIPALS: usize = 64;
pub const MAX_DATAGUARD_SAMPLES: usize = 200;
pub const PROBE_COOLDOWN_MS: u64 = 30_000;
pub const TOOL_ERROR_BURST_WINDOW_MS: u64 = 60_000;

/// Strict capability matrix roles per RFC 0008 §2.4 & RFC 0009 §4.1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallerRole {
    Owner,
    Operator {
        #[serde(default)]
        allowed_sessions: Vec<String>,
    },
    Trainer {
        #[serde(default)]
        allowed_sessions: Vec<String>,
    },
    Curator,
    EndUser,
}

/// Authenticated caller scope bound to `(principal_id, session_id, role)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionScope {
    pub principal_id: String,
    pub session_id: String,
    pub role: CallerRole,
}

impl SessionScope {
    pub fn owner(principal_id: impl Into<String>, session_id: impl Into<String>) -> Self {
        Self {
            principal_id: principal_id.into(),
            session_id: session_id.into(),
            role: CallerRole::Owner,
        }
    }

    pub fn operator(
        principal_id: impl Into<String>,
        session_id: impl Into<String>,
        allowed_sessions: Vec<String>,
    ) -> Self {
        Self {
            principal_id: principal_id.into(),
            session_id: session_id.into(),
            role: CallerRole::Operator { allowed_sessions },
        }
    }

    pub fn trainer(
        principal_id: impl Into<String>,
        session_id: impl Into<String>,
        allowed_sessions: Vec<String>,
    ) -> Self {
        Self {
            principal_id: principal_id.into(),
            session_id: session_id.into(),
            role: CallerRole::Trainer { allowed_sessions },
        }
    }

    pub fn curator(principal_id: impl Into<String>, session_id: impl Into<String>) -> Self {
        Self {
            principal_id: principal_id.into(),
            session_id: session_id.into(),
            role: CallerRole::Curator,
        }
    }

    pub fn end_user(principal_id: impl Into<String>, session_id: impl Into<String>) -> Self {
        Self {
            principal_id: principal_id.into(),
            session_id: session_id.into(),
            role: CallerRole::EndUser,
        }
    }

    /// Whether this caller is authorized for technical telemetry, `Training X-Ray`, `self_diagnose`,
    /// `FlightRecorder`, `DoctorBundle`, and raw sandbox terminals.
    /// `Curator` and `EndUser` strictly return `false` (RFC 0009 §4.1).
    pub fn is_privileged(&self) -> bool {
        matches!(
            self.role,
            CallerRole::Owner | CallerRole::Operator { .. } | CallerRole::Trainer { .. }
        )
    }

    /// Whether this caller may access human supervision cockpit endpoints (`Curator+`).
    pub fn can_supervise(&self) -> bool {
        !matches!(self.role, CallerRole::EndUser)
    }

    pub fn can_training_xray(&self) -> bool {
        self.is_privileged()
    }

    pub fn can_override_lease(&self) -> bool {
        matches!(self.role, CallerRole::Owner | CallerRole::Operator { .. })
    }

    pub fn can_approve_issues(&self) -> bool {
        matches!(self.role, CallerRole::Owner)
    }

    pub fn role_str(&self) -> &'static str {
        match self.role {
            CallerRole::Owner => "owner",
            CallerRole::Operator { .. } => "operator",
            CallerRole::Trainer { .. } => "trainer",
            CallerRole::Curator => "curator",
            CallerRole::EndUser => "end_user",
        }
    }

    pub fn capabilities(&self) -> crate::supervision::CallerCapabilities {
        crate::supervision::CallerCapabilities {
            supervise: self.can_supervise(),
            practice: self.can_supervise(),
            training_xray: self.can_training_xray(),
            diagnose: self.is_privileged(),
            approve_issues: self.can_approve_issues(),
        }
    }

    /// Strict resource-isolation check for a record owned by `(record_principal, record_session)`.
    pub fn can_read_record(&self, record_principal: &str, record_session: &str) -> bool {
        match &self.role {
            CallerRole::Owner => {
                self.principal_id == record_principal && self.session_id == record_session
            }
            CallerRole::Operator { allowed_sessions }
            | CallerRole::Trainer { allowed_sessions } => {
                allowed_sessions.iter().any(|s| s == "*" || s == record_session)
            }
            CallerRole::Curator | CallerRole::EndUser => false,
        }
    }

    pub fn can_probe(&self) -> bool {
        self.is_privileged()
    }
}

/// Span provenance prevents recursive self-diagnosis (`max_depth = 1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SpanProvenance {
    UserTurn,
    DiagnoseWorkflow { depth: u8 },
}

impl SpanProvenance {
    pub fn may_trigger_auto_fault(self) -> bool {
        matches!(self, SpanProvenance::UserTurn)
    }
}

/// Configurable fault detection thresholds (RFC 0008 §4.2 defaults).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FaultThresholds {
    pub stt_ms_max: u64,
    pub stt_retries_max: u32,
    pub tts_rtf_max: f64,
    pub tts_ttfb_ms_max: u64,
    pub llm_ttft_ms_max: u64,
    pub voice_reasoning_tokens_max: u64,
    pub echo_gate_drops_max: u32,
    pub clip_pct_max: f64,
    pub playback_underruns_max: u32,
    pub tool_error_burst_max: u32,
}

impl Default for FaultThresholds {
    fn default() -> Self {
        Self {
            stt_ms_max: 3_500,
            stt_retries_max: 2,
            tts_rtf_max: 0.95,
            tts_ttfb_ms_max: 3_000,
            llm_ttft_ms_max: 4_000,
            voice_reasoning_tokens_max: 250,
            echo_gate_drops_max: 3,
            clip_pct_max: 2.0,
            playback_underruns_max: 2,
            tool_error_burst_max: 3,
        }
    }
}

/// Stage 1: Mic / VAD metrics (explicit `None` -> JSON `null` when unmeasured).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MicVadStage {
    pub start_ms: Option<u64>,
    pub end_ms: Option<u64>,
    pub rms_dbfs: Option<f64>,
    pub snr_db: Option<f64>,
    pub clip_pct: Option<f64>,
    pub echo_gate_drops: Option<u32>,
    pub vad_eos_wait_ms: Option<u64>,
    pub false_barge_ins: Option<u32>,
    pub measurement_source: Option<String>,
}

/// Stage 2: Speech-to-Text metrics.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SttStage {
    pub start_ms: Option<u64>,
    pub end_ms: Option<u64>,
    pub audio_ms: Option<u64>,
    pub stt_ms: Option<u64>,
    pub http_status: Option<u16>,
    pub retries: Option<u32>,
    pub empty_transcript: Option<bool>,
    pub model_alias: Option<String>,
}

/// Stage 3: DataGuard System-1 compliance/PII metrics.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DataGuardStage {
    pub start_ms: Option<u64>,
    pub end_ms: Option<u64>,
    pub system1_ms: Option<f64>,
    pub verdict: Option<String>,
    pub blocked: Option<bool>,
}

/// Stage 4: LLM Mouth/Brain metrics.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LlmStage {
    pub start_ms: Option<u64>,
    pub end_ms: Option<u64>,
    pub ttft_ms: Option<u64>,
    pub llm_ms: Option<u64>,
    pub decode_tok_s: Option<f64>,
    pub reasoning_tokens: Option<u64>,
    pub kv_hit_rate: Option<f64>,
    pub base_model: Option<String>,
    pub route_tier: Option<String>,
    pub http_status: Option<u16>,
    pub retries: Option<u32>,
}

/// Stage 5: TTS synthesis metrics (includes `http_status` per RFC 0008 §4.1).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TtsStage {
    pub start_ms: Option<u64>,
    pub end_ms: Option<u64>,
    pub tts_ttfb_ms: Option<u64>,
    pub tts_total_ms: Option<u64>,
    pub audio_duration_ms: Option<u64>,
    pub rtf: Option<f64>,
    pub sample_rate_hz: Option<u32>,
    pub model_alias: Option<String>,
    pub http_status: Option<u16>,
    pub chunks_dropped: Option<u32>,
    pub retries: Option<u32>,
}

/// Stage 6: Transport / browser playback metrics.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TransportStage {
    pub ws_rtt_ms: Option<u64>,
    pub playback_underruns: Option<u32>,
    pub reconnects: Option<u32>,
}

/// Six-stage overlapping voice turn waterfall (RFC 0008 §4.1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoiceTurnRecord {
    pub seq: u64,
    pub ts_ms: u64,
    pub turn_t0_monotonic_ms: u64,
    pub principal_id: String,
    pub session_id: String,
    pub turn_id: String,
    pub provenance: SpanProvenance,
    pub mic_vad: MicVadStage,
    pub stt: SttStage,
    pub dataguard: DataGuardStage,
    pub llm: LlmStage,
    pub tts: TtsStage,
    pub transport: TransportStage,
}

/// LLM turn telemetry record (RFC 0008 §4).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmTurnRecord {
    pub seq: u64,
    pub ts_ms: u64,
    pub principal_id: String,
    pub session_id: String,
    pub turn_id: String,
    pub provenance: SpanProvenance,
    pub voice_turn: bool,
    pub ttft_ms: Option<u64>,
    pub total_ms: Option<u64>,
    pub decode_tok_s: Option<f64>,
    pub prompt_tokens: Option<u64>,
    pub cached_tokens: Option<u64>,
    pub kv_hit_rate: Option<f64>,
    pub reasoning_tokens: Option<u64>,
    pub model: Option<String>,
    pub base_model: Option<String>,
    pub route_tier: Option<String>,
    pub retries: Option<u32>,
    pub http_status: Option<u16>,
}

/// Redacted error event (populates `DoctorBundle.last_errors`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorEvent {
    pub seq: u64,
    pub ts_ms: u64,
    pub principal_id: String,
    pub session_id: String,
    pub turn_id: Option<String>,
    pub provenance: SpanProvenance,
    pub subsystem: String,
    pub code: String,
    pub http_status: Option<u16>,
    pub retries: u32,
    pub message_redacted: String,
}

/// Opt-in browser client audio telemetry frame over `/v1/live` (allowlisted fields only).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientAudioSample {
    pub seq: u64,
    pub ts_ms: u64,
    pub principal_id: String,
    pub session_id: String,
    pub turn_id: Option<String>,
    pub client_seq: u64,
    pub mic_rms_dbfs: Option<f64>,
    pub noise_floor_dbfs: Option<f64>,
    pub clip_pct: Option<f64>,
    pub echo_gate_drops: Option<u32>,
    pub playback_underruns: Option<u32>,
    pub ws_rtt_ms: Option<u64>,
    pub device_kind: Option<String>,
}

/// Frozen host-computed incident snapshot keyed by canonical `fault_fingerprint`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncidentSnapshot {
    pub incident_id: String,
    pub fault_fingerprint: String,
    pub seq: u64,
    pub ts_ms: u64,
    pub principal_id: String,
    pub session_id: String,
    pub turn_id: Option<String>,
    pub subsystem: String,
    pub primary_code: String,
    pub http_status: Option<u16>,
    pub model_route: Option<String>,
    pub metrics_summary: String,
    pub late_fault: bool,
}

/// Typed event pushed over `GET /_alex/flight-recorder/events` SSE.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlightRecorderEvent {
    pub seq: u64,
    pub ts_ms: u64,
    pub event: String,
    pub principal_id: String,
    pub session_id: String,
    pub payload: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeTargetResult {
    pub target: String,
    pub configured: bool,
    pub ok: bool,
    pub latency_ms: Option<u64>,
    pub http_status: Option<u16>,
    pub code: String,
}

pub type ProbeExecutor = Arc<
    dyn Fn() -> Pin<Box<dyn Future<Output = Vec<ProbeTargetResult>> + Send>> + Send + Sync,
>;

pub type WorkflowTriggerExecutor = Arc<
    dyn Fn(SessionScope, IncidentSnapshot) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send>>
        + Send
        + Sync,
>;

/// Canonical allowlisted error subsystems (RFC 0008 §2.3 & §4).
fn allowlisted_subsystem(raw: &str) -> &'static str {
    match raw.trim() {
        "voice" => "voice",
        "llm" => "llm",
        "tool" => "tool",
        "dataguard" => "dataguard",
        "system1" => "system1",
        "auth" => "auth",
        "storage" => "storage",
        "transport" => "transport",
        _ => "runtime",
    }
}

/// Canonical allowlisted error codes (RFC 0008 §2.3 & §4).
fn allowlisted_error_code(raw: &str) -> &'static str {
    match raw.trim() {
        "stt_http_error" => "stt_http_error",
        "stt_transport_error" => "stt_transport_error",
        "stt_error" => "stt_error",
        "llm_http_error" => "llm_http_error",
        "llm_http_5xx" => "llm_http_5xx",
        "voice_llm_error" => "voice_llm_error",
        "tts_http_error" => "tts_http_error",
        "tts_transport_error" => "tts_transport_error",
        "tts_timeout" => "tts_timeout",
        "tool_exec_failed" => "tool_exec_failed",
        "turn_failed" => "turn_failed",
        "context_overflow" => "context_overflow",
        "media_bad_request" => "media_bad_request",
        "stream_incomplete" => "stream_incomplete",
        "auth_error" => "auth_error",
        "not_found" => "not_found",
        "rate_limited" => "rate_limited",
        _ => "unknown_error",
    }
}

/// Build a strictly allowlisted static error summary from `(subsystem, code, http_status)`.
/// NEVER ingests raw upstream error response text, transcripts, URLs, or PII.
pub fn allowlisted_error_summary(subsystem: &str, code: &str, http_status: Option<u16>) -> String {
    let sub_clean = allowlisted_subsystem(subsystem);
    let code_clean = allowlisted_error_code(code);
    match http_status {
        Some(status) => format!("{sub_clean}:{code_clean} http={status}"),
        None => format!("{sub_clean}:{code_clean}"),
    }
}

/// Sanitize a short enum/identifier label (device kind, subsystem, code, model alias).
pub fn sanitize_label(raw: &str, max_len: usize) -> String {
    let out: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | ':'))
        .take(max_len)
        .collect();
    out
}

/// Compute host-canonical fault fingerprint BEFORE any LLM/workflow inference (RFC 0008 §4.2):
/// `sha256(subsystem || primary_code || http_status_bucket || model_route || binary_sha256_short)`
pub fn compute_fault_fingerprint(
    subsystem: &str,
    primary_code: &str,
    http_status: Option<u16>,
    model_route: Option<&str>,
    binary_sha256_short: &str,
) -> String {
    let bucket = match http_status {
        None => "none",
        Some(200..=299) => "2xx",
        Some(300..=399) => "3xx",
        Some(400..=499) => "4xx",
        Some(500..=599) => "5xx",
        Some(_) => "other",
    };
    let route = model_route.unwrap_or("none");
    let mut h = Sha256::new();
    h.update(subsystem.as_bytes());
    h.update(b"|");
    h.update(primary_code.as_bytes());
    h.update(b"|");
    h.update(bucket.as_bytes());
    h.update(b"|");
    h.update(route.as_bytes());
    h.update(b"|");
    h.update(binary_sha256_short.as_bytes());
    format!("{:x}", h.finalize())
}

fn estimate_json_bytes<T: Serialize>(v: &T) -> usize {
    // Include conservative per-entry heap overhead so total memory stays strictly under 128 KiB.
    serde_json::to_vec(v).map(|b| b.len()).unwrap_or(256).saturating_add(64)
}

fn format_utc_rfc3339(ts_ms: u64) -> String {
    let secs = (ts_ms / 1000) as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    // Civil date from days since 1970-01-01 (Howard Hinnant algorithm).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if m <= 2 { y + 1 } else { y };
    format!("{yr:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

#[derive(Default)]
struct RecorderInner {
    voice_turns: VecDeque<(VoiceTurnRecord, usize)>,
    llm_turns: VecDeque<(LlmTurnRecord, usize)>,
    errors: VecDeque<(ErrorEvent, usize)>,
    client_audio: VecDeque<(ClientAudioSample, usize)>,
    incidents: VecDeque<(IncidentSnapshot, usize)>,
    /// Scoped DataGuard samples `(principal_id, session_id, system1_ms, blocked)` for P95 + block rate.
    dataguard_samples: VecDeque<(String, String, f64, bool)>,
    /// Bounded pending 1-line `[runtime_fault ...]` notice per `(principal_id, session_id)` (cap 64).
    pending_notices: HashMap<(String, String), (u64, String)>,
    /// Bounded last probe timestamp per `principal_id` (30s rate limit, cap 64).
    last_probe_ms: HashMap<String, u64>,
    total_bytes: usize,
}

impl RecorderInner {
    fn map_overhead_bytes(&self) -> usize {
        let notices_bytes: usize = self
            .pending_notices
            .iter()
            .map(|((p, s), (_, n))| p.len() + s.len() + n.len() + 64)
            .sum();
        let probe_bytes: usize = self.last_probe_ms.keys().map(|k| k.len() + 32).sum();
        let dg_bytes: usize = self
            .dataguard_samples
            .iter()
            .map(|(p, s, _, _)| p.len() + s.len() + 32)
            .sum();
        notices_bytes + probe_bytes + dg_bytes
    }

    fn effective_total_bytes(&self) -> usize {
        self.total_bytes.saturating_add(self.map_overhead_bytes())
    }

    fn enforce_byte_cap(&mut self) {
        while self.effective_total_bytes() > MAX_FLIGHT_RECORDER_BYTES {
            // Evict oldest across telemetry rings first, keeping incidents longest.
            if let Some((_, sz)) = self.client_audio.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(sz);
            } else if let Some((_, sz)) = self.errors.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(sz);
            } else if let Some((_, sz)) = self.llm_turns.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(sz);
            } else if let Some((_, sz)) = self.voice_turns.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(sz);
            } else if self.dataguard_samples.pop_front().is_some() {
                // shrinks map_overhead_bytes
            } else if let Some((_, sz)) = self.incidents.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(sz);
            } else if let Some(oldest_k) = self
                .pending_notices
                .iter()
                .min_by_key(|(_, (seq, _))| *seq)
                .map(|(k, _)| k.clone())
            {
                self.pending_notices.remove(&oldest_k);
            } else {
                self.total_bytes = 0;
                break;
            }
        }
    }
}

/// Bounded in-memory Flight Recorder (`alex.flight_recorder.v1`) owned by `alex-serve`.
pub struct FlightRecorder {
    boot_monotonic: Instant,
    boot_utc_ms: u64,
    binary_sha256_short: String,
    thresholds: FaultThresholds,
    seq: AtomicU64,
    inner: Mutex<RecorderInner>,
    events_tx: broadcast::Sender<FlightRecorderEvent>,
}

impl FlightRecorder {
    pub fn new(binary_sha256: &str) -> Self {
        Self::with_thresholds(binary_sha256, FaultThresholds::default())
    }

    pub fn with_thresholds(binary_sha256: &str, thresholds: FaultThresholds) -> Self {
        let short: String = binary_sha256.chars().take(12).collect();
        let (events_tx, _) = broadcast::channel(128);
        Self {
            boot_monotonic: Instant::now(),
            boot_utc_ms: utc_ms(),
            binary_sha256_short: if short.is_empty() {
                "unknown".to_string()
            } else {
                short
            },
            thresholds,
            seq: AtomicU64::new(1),
            inner: Mutex::new(RecorderInner::default()),
            events_tx,
        }
    }

    pub fn monotonic_ms(&self) -> u64 {
        self.boot_monotonic.elapsed().as_millis() as u64
    }

    pub fn boot_utc_ms(&self) -> u64 {
        self.boot_utc_ms
    }

    pub fn next_seq(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::Relaxed)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<FlightRecorderEvent> {
        self.events_tx.subscribe()
    }

    pub async fn total_bytes(&self) -> usize {
        self.inner.lock().await.effective_total_bytes()
    }

    /// Record a scoped DataGuard System-1 latency + block observation (feeds `DoctorBundle` metrics).
    pub async fn record_dataguard_sample(
        &self,
        principal_id: impl Into<String>,
        session_id: impl Into<String>,
        system1_ms: f64,
        blocked: bool,
    ) {
        if !system1_ms.is_finite() || system1_ms < 0.0 {
            return;
        }
        let mut g = self.inner.lock().await;
        if g.dataguard_samples.len() >= MAX_DATAGUARD_SAMPLES {
            g.dataguard_samples.pop_front();
        }
        g.dataguard_samples
            .push_back((principal_id.into(), session_id.into(), system1_ms, blocked));
        g.enforce_byte_cap();
    }

    /// Real P95 System-1 latency in ms (returns `0.0` only when no samples have been recorded).
    pub async fn system1_p95_ms(&self) -> f64 {
        let g = self.inner.lock().await;
        Self::compute_p95(g.dataguard_samples.iter().map(|(_, _, ms, _)| *ms))
    }

    /// Scoped P95 System-1 latency strictly filtered by `scope` (zero cross-session leakage).
    pub async fn system1_p95_ms_for_scope(&self, scope: &SessionScope) -> f64 {
        if !scope.is_privileged() {
            return 0.0;
        }
        let g = self.inner.lock().await;
        Self::compute_p95(
            g.dataguard_samples
                .iter()
                .filter(|(p, s, _, _)| scope.can_read_record(p, s))
                .map(|(_, _, ms, _)| *ms),
        )
    }

    fn compute_p95(iter: impl Iterator<Item = f64>) -> f64 {
        let mut vals: Vec<f64> = iter.collect();
        if vals.is_empty() {
            return 0.0;
        }
        vals.sort_by(|a, b| a.total_cmp(b));
        let idx = ((vals.len() as f64 * 0.95).ceil() as usize)
            .saturating_sub(1)
            .min(vals.len() - 1);
        (vals[idx] * 100.0).round() / 100.0
    }

    /// Real DataGuard compliance block rate in `[0.0, 1.0]`.
    pub async fn compliance_block_rate(&self) -> f64 {
        let g = self.inner.lock().await;
        Self::compute_block_rate(g.dataguard_samples.iter().map(|(_, _, _, b)| *b))
    }

    /// Scoped DataGuard compliance block rate strictly filtered by `scope`.
    pub async fn compliance_block_rate_for_scope(&self, scope: &SessionScope) -> f64 {
        if !scope.is_privileged() {
            return 0.0;
        }
        let g = self.inner.lock().await;
        Self::compute_block_rate(
            g.dataguard_samples
                .iter()
                .filter(|(p, s, _, _)| scope.can_read_record(p, s))
                .map(|(_, _, _, b)| *b),
        )
    }

    fn compute_block_rate(iter: impl Iterator<Item = bool>) -> f64 {
        let mut total = 0usize;
        let mut blocked = 0usize;
        for b in iter {
            total += 1;
            if b {
                blocked += 1;
            }
        }
        if total == 0 {
            0.0
        } else {
            ((blocked as f64) / (total as f64)).clamp(0.0, 1.0)
        }
    }

    /// Redacted recent errors aggregated into `DoctorErrorEntry` strictly filtered by `scope`.
    pub async fn recent_errors_for_doctor_scoped(
        &self,
        scope: &SessionScope,
        max_entries: usize,
    ) -> Vec<DoctorErrorEntry> {
        if !scope.is_privileged() {
            return Vec::new();
        }
        let g = self.inner.lock().await;
        let mut counts: Vec<(DoctorSubsystem, String, u64, u64)> = Vec::new();
        for (ev, _) in g.errors.iter().rev() {
            if !scope.can_read_record(&ev.principal_id, &ev.session_id) {
                continue;
            }
            let sub = match ev.subsystem.as_str() {
                "llm" => DoctorSubsystem::Llm,
                "dataguard" | "system1" => DoctorSubsystem::System1,
                "mcp" => DoctorSubsystem::Mcp,
                "storage" => DoctorSubsystem::Storage,
                _ => DoctorSubsystem::Plugin,
            };
            if let Some(existing) = counts
                .iter_mut()
                .find(|(s, c, _, _)| *s == sub && c == &ev.code)
            {
                existing.2 += 1;
            } else if counts.len() < max_entries {
                counts.push((sub, ev.code.clone(), 1, ev.ts_ms));
            }
        }
        counts
            .into_iter()
            .map(|(subsystem, code, count, ts_ms)| DoctorErrorEntry {
                ts: format_utc_rfc3339(ts_ms),
                subsystem,
                code,
                count,
            })
            .collect()
    }

    /// Record a redacted error event and check tool-error burst threshold (`>= 3` in 60s).
    #[allow(clippy::too_many_arguments)]
    pub async fn record_error(
        &self,
        principal_id: impl Into<String>,
        session_id: impl Into<String>,
        turn_id: Option<String>,
        provenance: SpanProvenance,
        subsystem: &str,
        code: &str,
        http_status: Option<u16>,
        retries: u32,
        message: &str,
    ) -> ErrorEvent {
        let now = utc_ms();
        let sub_allow = allowlisted_subsystem(subsystem);
        let code_allow = allowlisted_error_code(code);
        let ev = ErrorEvent {
            seq: self.next_seq(),
            ts_ms: now,
            principal_id: principal_id.into(),
            session_id: session_id.into(),
            turn_id,
            provenance,
            subsystem: sub_allow.to_string(),
            code: code_allow.to_string(),
            http_status,
            retries,
            // Strictly allowlisted code summary — NEVER persists free-form upstream bodies!
            message_redacted: allowlisted_error_summary(sub_allow, code_allow, http_status),
        };
        let _ = message;
        let sz = estimate_json_bytes(&ev);
        let mut trigger_incident = None;
        {
            let mut g = self.inner.lock().await;
            if g.errors.len() >= MAX_ERROR_EVENTS
                && let Some((_, old_sz)) = g.errors.pop_front()
            {
                g.total_bytes = g.total_bytes.saturating_sub(old_sz);
            }
            g.errors.push_back((ev.clone(), sz));
            g.total_bytes += sz;
            g.enforce_byte_cap();

            if provenance.may_trigger_auto_fault() && ev.subsystem == "tool" {
                let cutoff = now.saturating_sub(TOOL_ERROR_BURST_WINDOW_MS);
                let burst = g
                    .errors
                    .iter()
                    .filter(|(e, _)| {
                        e.provenance.may_trigger_auto_fault()
                            && e.subsystem == "tool"
                            && e.principal_id == ev.principal_id
                            && e.session_id == ev.session_id
                            && e.ts_ms >= cutoff
                    })
                    .count() as u32;
                if burst >= self.thresholds.tool_error_burst_max {
                    trigger_incident = Some((
                        "tool".to_string(),
                        "tool_error_burst".to_string(),
                        ev.http_status,
                        None::<String>,
                        format!("tool_error_burst={burst}"),
                    ));
                }
            } else if provenance.may_trigger_auto_fault()
                && ev.subsystem == "voice"
                && ev.http_status.is_none()
                && matches!(
                    ev.code.as_str(),
                    "stt_transport_error"
                        | "stt_error"
                        | "voice_llm_error"
                        | "tts_transport_error"
                )
            {
                trigger_incident = Some((
                    "voice".to_string(),
                    ev.code.clone(),
                    None,
                    None::<String>,
                    format!("code={}", ev.code),
                ));
            } else if provenance.may_trigger_auto_fault()
                && ev.subsystem == "llm"
                && ev.http_status.is_none()
                && ev.code == "turn_failed"
            {
                trigger_incident = Some((
                    "llm".to_string(),
                    ev.code.clone(),
                    None,
                    None::<String>,
                    format!("code={}", ev.code),
                ));
            }
        }
        if let Some((sub, primary, status, route, summary)) = trigger_incident {
            self.register_incident(
                &ev.principal_id,
                &ev.session_id,
                ev.turn_id.clone(),
                &sub,
                &primary,
                status,
                route.as_deref(),
                &summary,
                false,
            )
            .await;
        }
        ev
    }

    /// Record a 6-stage overlapping `VoiceTurnRecord` and evaluate fault thresholds (`UserTurn` only).
    pub async fn record_voice_turn(&self, mut record: VoiceTurnRecord) -> Option<IncidentSnapshot> {
        if record.seq == 0 {
            record.seq = self.next_seq();
        }
        if record.ts_ms == 0 {
            record.ts_ms = utc_ms();
        }
        if let Some(ms) = record.dataguard.system1_ms {
            self.record_dataguard_sample(
                record.principal_id.clone(),
                record.session_id.clone(),
                ms,
                record.dataguard.blocked.unwrap_or(false),
            )
            .await;
        }
        {
            let mut g = self.inner.lock().await;
            // Reconcile any early client.audio_telemetry frames that arrived before turn commit.
            for (sample, _) in g.client_audio.iter() {
                if sample.principal_id == record.principal_id
                    && sample.session_id == record.session_id
                    && sample.turn_id.as_deref() == Some(record.turn_id.as_str())
                {
                    if let Some(v) = sample.mic_rms_dbfs {
                        record.mic_vad.rms_dbfs = Some(v);
                        record.mic_vad.measurement_source = Some("browser".to_string());
                    }
                    if let Some(v) = sample.clip_pct {
                        record.mic_vad.clip_pct = Some(v);
                    }
                    if let Some(v) = sample.echo_gate_drops {
                        record.mic_vad.echo_gate_drops = Some(v);
                    }
                    if let Some(v) = sample.playback_underruns {
                        record.transport.playback_underruns = Some(v);
                    }
                    if let Some(v) = sample.ws_rtt_ms {
                        record.transport.ws_rtt_ms = Some(v);
                    }
                }
            }
            let sz = estimate_json_bytes(&record);
            if g.voice_turns.len() >= MAX_VOICE_TURNS
                && let Some((_, old_sz)) = g.voice_turns.pop_front()
            {
                g.total_bytes = g.total_bytes.saturating_sub(old_sz);
            }
            g.voice_turns.push_back((record.clone(), sz));
            g.total_bytes += sz;
            g.enforce_byte_cap();
        }

        if !record.provenance.may_trigger_auto_fault() {
            return None;
        }
        self.evaluate_voice_fault(&record, false).await
    }

    /// Record an `LlmTurnRecord` and evaluate LLM latency/HTTP/reasoning thresholds (`UserTurn` only).
    pub async fn record_llm_turn(&self, mut record: LlmTurnRecord) -> Option<IncidentSnapshot> {
        if record.seq == 0 {
            record.seq = self.next_seq();
        }
        if record.ts_ms == 0 {
            record.ts_ms = utc_ms();
        }
        let sz = estimate_json_bytes(&record);
        {
            let mut g = self.inner.lock().await;
            if g.llm_turns.len() >= MAX_LLM_TURNS
                && let Some((_, old_sz)) = g.llm_turns.pop_front()
            {
                g.total_bytes = g.total_bytes.saturating_sub(old_sz);
            }
            g.llm_turns.push_back((record.clone(), sz));
            g.total_bytes += sz;
            g.enforce_byte_cap();
        }

        if !record.provenance.may_trigger_auto_fault() {
            return None;
        }

        let mut parts = Vec::new();
        let mut primary = None;
        if let Some(status) = record.http_status
            && status >= 400
        {
            primary.get_or_insert(if status >= 500 {
                "llm_http_5xx"
            } else {
                "llm_http_error"
            });
            parts.push(format!("http_status={status}"));
        }
        if let Some(ttft) = record.ttft_ms
            && ttft > self.thresholds.llm_ttft_ms_max
        {
            primary.get_or_insert("llm_slow_ttft");
            parts.push(format!("llm_ttft_ms={ttft}"));
        }
        if record.voice_turn
            && let Some(rt) = record.reasoning_tokens
            && rt > self.thresholds.voice_reasoning_tokens_max
        {
            primary.get_or_insert("voice_reasoning_leak");
            parts.push(format!("reasoning_tokens={rt}"));
        }
        if let Some(retries) = record.retries
            && retries > 0
            && primary.is_some()
        {
            parts.push(format!("retries={retries}"));
        }
        let primary_code = primary?;
        let route = record.route_tier.as_deref().or(record.model.as_deref());
        Some(
            self.register_incident(
                &record.principal_id,
                &record.session_id,
                Some(record.turn_id.clone()),
                if record.voice_turn { "voice" } else { "llm" },
                primary_code,
                record.http_status,
                route,
                &parts.join(" "),
                false,
            )
            .await,
        )
    }

    /// Ingest an opt-in browser `client.audio_telemetry` frame over `/v1/live`.
    /// Updates any matching stored `VoiceTurnRecord` and emits a typed `fault.late` SSE event
    /// if a late post-turn playback/mic fault trips — without mutating prior prompt history.
    pub async fn record_client_audio_telemetry(
        &self,
        principal_id: &str,
        session_id: &str,
        frame: &Value,
    ) -> Option<IncidentSnapshot> {
        let bounded_f64 = |key: &str, min: f64, max: f64| -> Option<f64> {
            frame
                .get(key)
                .and_then(Value::as_f64)
                .filter(|v| v.is_finite() && *v >= min && *v <= max)
        };
        let bounded_u32 = |key: &str, max: u32| -> Option<u32> {
            frame
                .get(key)
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .filter(|v| *v <= max)
        };
        let bounded_u64 = |key: &str, max: u64| -> Option<u64> {
            frame
                .get(key)
                .and_then(Value::as_u64)
                .filter(|v| *v <= max)
        };

        // Extract raw browser turn_id candidate — NEVER persisted unless it matches an existing
        // server-recorded VoiceTurnRecord in this `(principal_id, session_id)` scope!
        let requested_turn_id = frame
            .get("turn_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 64);
        let client_seq = frame
            .get("client_seq")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let device_kind = frame
            .get("device_kind")
            .and_then(Value::as_str)
            .map(|raw| {
                match raw.trim().to_ascii_lowercase().as_str() {
                    "built-in" | "builtin" => "built-in",
                    "usb-headset" => "usb-headset",
                    "bluetooth" => "bluetooth",
                    "headset" => "headset",
                    "speakerphone" => "speakerphone",
                    "external" => "external",
                    _ => "unknown",
                }
                .to_string()
            });

        let mut sample = ClientAudioSample {
            seq: self.next_seq(),
            ts_ms: utc_ms(),
            principal_id: principal_id.to_string(),
            session_id: session_id.to_string(),
            turn_id: None,
            client_seq,
            mic_rms_dbfs: bounded_f64("mic_rms_dbfs", -120.0, 0.0),
            noise_floor_dbfs: bounded_f64("noise_floor_dbfs", -120.0, 0.0),
            clip_pct: bounded_f64("clip_pct", 0.0, 100.0),
            echo_gate_drops: bounded_u32("echo_gate_drops", 10_000),
            playback_underruns: bounded_u32("playback_underruns", 10_000),
            ws_rtt_ms: bounded_u64("ws_rtt_ms", 60_000),
            device_kind,
        };

        let mut updated_turn: Option<VoiceTurnRecord> = None;
        let matched_turn_id: Option<String>;
        {
            let mut g = self.inner.lock().await;
            // Verify `requested_turn_id` strictly against server-recorded VoiceTurnRecords
            // BEFORE storing `sample.turn_id` so arbitrary browser strings (e.g. `vt_Jane_Doe`)
            // can NEVER enter `client_audio` or `self_diagnose(scope="voice")`!
            let mut size_delta: Option<(usize, usize)> = None;
            if let Some(req_tid) = requested_turn_id {
                for (vt, vt_sz) in g.voice_turns.iter_mut().rev() {
                    if vt.principal_id == principal_id
                        && vt.session_id == session_id
                        && vt.turn_id == req_tid
                    {
                        sample.turn_id = Some(vt.turn_id.clone());
                        if let Some(v) = sample.mic_rms_dbfs {
                            vt.mic_vad.rms_dbfs = Some(v);
                            vt.mic_vad.measurement_source = Some("browser".to_string());
                        }
                        if let Some(v) = sample.clip_pct {
                            vt.mic_vad.clip_pct = Some(v);
                        }
                        if let Some(v) = sample.echo_gate_drops {
                            vt.mic_vad.echo_gate_drops = Some(v);
                        }
                        if let Some(v) = sample.playback_underruns {
                            vt.transport.playback_underruns = Some(v);
                        }
                        if let Some(v) = sample.ws_rtt_ms {
                            vt.transport.ws_rtt_ms = Some(v);
                        }
                        let old_sz = *vt_sz;
                        let new_sz = estimate_json_bytes(vt);
                        *vt_sz = new_sz;
                        size_delta = Some((old_sz, new_sz));
                        updated_turn = Some(vt.clone());
                        break;
                    }
                }
            }
            matched_turn_id = sample.turn_id.clone();
            let sz = estimate_json_bytes(&sample);
            if g.client_audio.len() >= MAX_CLIENT_AUDIO_SAMPLES
                && let Some((_, old_sz)) = g.client_audio.pop_front()
            {
                g.total_bytes = g.total_bytes.saturating_sub(old_sz);
            }
            g.client_audio.push_back((sample.clone(), sz));
            g.total_bytes += sz;
            if let Some((old_sz, new_sz)) = size_delta {
                g.total_bytes = g.total_bytes.saturating_sub(old_sz) + new_sz;
            }
            g.enforce_byte_cap();
        }

        // Evaluate ONLY the newly-arrived browser telemetry fields (never re-triggering
        // historical STT/LLM/TTS faults), and require verified `UserTurn` provenance!
        let provenance_allowed = match updated_turn.as_ref() {
            Some(vt) => vt.provenance.may_trigger_auto_fault(),
            None => {
                // Reject unmatched turn_ids for late-fault triggering so unverified frames
                // cannot bypass provenance exclusion.
                false
            }
        };
        if !provenance_allowed {
            return None;
        }
        let mut parts = Vec::new();
        let mut primary = None;
        if let Some(u) = sample.playback_underruns
            && u >= self.thresholds.playback_underruns_max
        {
            primary.get_or_insert("playback_underruns");
            parts.push(format!("playback_underruns={u}"));
        }
        if let Some(d) = sample.echo_gate_drops
            && d >= self.thresholds.echo_gate_drops_max
        {
            primary.get_or_insert("echo_gate_drops");
            parts.push(format!("echo_gate_drops={d}"));
        }
        if let Some(c) = sample.clip_pct
            && c > self.thresholds.clip_pct_max
        {
            primary.get_or_insert("mic_clipping");
            parts.push(format!("clip_pct={c:.1}"));
        }
        let primary_code = primary?;
        Some(
            self.register_incident(
                principal_id,
                session_id,
                matched_turn_id,
                "voice",
                primary_code,
                None,
                None,
                &parts.join(" "),
                true,
            )
            .await,
        )
    }

    async fn evaluate_voice_fault(
        &self,
        record: &VoiceTurnRecord,
        late_fault: bool,
    ) -> Option<IncidentSnapshot> {
        let mut parts = Vec::new();
        let mut primary: Option<&str> = None;
        let mut fault_http: Option<u16> = None;

        if let Some(ms) = record.stt.stt_ms
            && ms > self.thresholds.stt_ms_max
        {
            primary.get_or_insert("stt_slow");
            parts.push(format!("stt_ms={ms}"));
        }
        if let Some(st) = record.stt.http_status
            && st >= 400
        {
            primary.get_or_insert("stt_http_error");
            fault_http = fault_http.or(Some(st));
            parts.push(format!("stt_http={st}"));
        }
        if let Some(r) = record.stt.retries
            && r >= self.thresholds.stt_retries_max
        {
            primary.get_or_insert("stt_retries");
            parts.push(format!("stt_retries={r}"));
        }
        if let Some(rtf) = record.tts.rtf
            && rtf > self.thresholds.tts_rtf_max
        {
            primary.get_or_insert("tts_slow_rtf");
            parts.push(format!("tts_rtf={rtf:.2}"));
        }
        if let Some(ttfb) = record.tts.tts_ttfb_ms
            && ttfb > self.thresholds.tts_ttfb_ms_max
        {
            primary.get_or_insert("tts_slow_ttfb");
            parts.push(format!("tts_ttfb_ms={ttfb}"));
        }
        if let Some(st) = record.tts.http_status
            && st >= 400
        {
            primary.get_or_insert("tts_http_error");
            fault_http = fault_http.or(Some(st));
            parts.push(format!("tts_http={st}"));
        }
        if let Some(ttft) = record.llm.ttft_ms
            && ttft > self.thresholds.llm_ttft_ms_max
        {
            primary.get_or_insert("llm_slow_ttft");
            parts.push(format!("llm_ttft_ms={ttft}"));
        }
        if let Some(st) = record.llm.http_status
            && st >= 400
        {
            primary.get_or_insert(if st >= 500 {
                "llm_http_5xx"
            } else {
                "llm_http_error"
            });
            fault_http = fault_http.or(Some(st));
            parts.push(format!("llm_http={st}"));
        }
        if let Some(rt) = record.llm.reasoning_tokens
            && rt > self.thresholds.voice_reasoning_tokens_max
        {
            primary.get_or_insert("voice_reasoning_leak");
            parts.push(format!("reasoning_tokens={rt}"));
        }
        if let Some(drops) = record.mic_vad.echo_gate_drops
            && drops >= self.thresholds.echo_gate_drops_max
        {
            primary.get_or_insert("echo_gate_drops");
            parts.push(format!("echo_gate_drops={drops}"));
        }
        if let Some(clip) = record.mic_vad.clip_pct
            && clip > self.thresholds.clip_pct_max
        {
            primary.get_or_insert("mic_clipping");
            parts.push(format!("clip_pct={clip:.1}"));
        }
        if let Some(underruns) = record.transport.playback_underruns
            && underruns >= self.thresholds.playback_underruns_max
        {
            primary.get_or_insert("playback_underruns");
            parts.push(format!("playback_underruns={underruns}"));
        }

        let primary_code = primary?;
        let route = record
            .llm
            .route_tier
            .as_deref()
            .or(record.llm.base_model.as_deref())
            .or(record.tts.model_alias.as_deref())
            .or(record.stt.model_alias.as_deref());
        Some(
            self.register_incident(
                &record.principal_id,
                &record.session_id,
                Some(record.turn_id.clone()),
                "voice",
                primary_code,
                fault_http,
                route,
                &parts.join(" "),
                late_fault,
            )
            .await,
        )
    }

    #[allow(clippy::too_many_arguments)]
    async fn register_incident(
        &self,
        principal_id: &str,
        session_id: &str,
        turn_id: Option<String>,
        subsystem: &str,
        primary_code: &str,
        http_status: Option<u16>,
        model_route: Option<&str>,
        metrics_summary: &str,
        late_fault: bool,
    ) -> IncidentSnapshot {
        let fp = compute_fault_fingerprint(
            subsystem,
            primary_code,
            http_status,
            model_route,
            &self.binary_sha256_short,
        );
        let fp_short: String = fp.chars().take(8).collect();
        let ts_ms = utc_ms();
        let event_name = if late_fault {
            "fault.late"
        } else {
            "fault.detected"
        };

        // Serialize seq allocation, ring insertion, and non-blocking broadcast publication under
        // `self.inner` so concurrent incidents ALWAYS publish in strictly monotonic `seq` order!
        let mut g = self.inner.lock().await;
        let seq = self.next_seq();
        let incident_id = format!("inc-{}-{:x}", &fp_short[..4.min(fp_short.len())], seq);
        let snap = IncidentSnapshot {
            incident_id: incident_id.clone(),
            fault_fingerprint: fp,
            seq,
            ts_ms,
            principal_id: principal_id.to_string(),
            session_id: session_id.to_string(),
            turn_id,
            subsystem: subsystem.to_string(),
            primary_code: primary_code.to_string(),
            http_status,
            model_route: model_route.map(str::to_string),
            metrics_summary: metrics_summary.to_string(),
            late_fault,
        };
        let notice = format!(
            "[runtime_fault id={incident_id} fp={fp_short} subsystem={subsystem} {metrics_summary}]"
        );
        let sz = estimate_json_bytes(&snap);
        if g.incidents.len() >= MAX_INCIDENTS
            && let Some((_, old_sz)) = g.incidents.pop_front()
        {
            g.total_bytes = g.total_bytes.saturating_sub(old_sz);
        }
        g.incidents.push_back((snap.clone(), sz));
        g.total_bytes += sz;
        g.enforce_byte_cap();
        // Late playback faults deliver via typed SSE without mutating prior prompt history.
        if !late_fault {
            if g.pending_notices.len() >= MAX_PENDING_NOTICES
                && let Some(oldest_k) = g
                    .pending_notices
                    .iter()
                    .min_by_key(|(_, (s, _))| *s)
                    .map(|(k, _)| k.clone())
            {
                g.pending_notices.remove(&oldest_k);
            }
            g.pending_notices.insert(
                (principal_id.to_string(), session_id.to_string()),
                (seq, notice.clone()),
            );
            g.enforce_byte_cap();
        }
        let _ = self.events_tx.send(FlightRecorderEvent {
            seq,
            ts_ms,
            event: event_name.to_string(),
            principal_id: principal_id.to_string(),
            session_id: session_id.to_string(),
            payload: json!({
                "incident": snap,
                "notice": notice,
            }),
        });
        snap
    }

    /// Consume the pending 1-line `[runtime_fault]` turn notice for this caller scope.
    /// Guarantees `None` (`0 B`) on healthy turns, for `EndUser`, and across session boundaries.
    pub async fn take_pending_turn_notice(&self, scope: &SessionScope) -> Option<String> {
        if !scope.is_privileged() {
            return None;
        }
        let mut g = self.inner.lock().await;
        if let Some((_, notice)) = g
            .pending_notices
            .remove(&(scope.principal_id.clone(), scope.session_id.clone()))
        {
            return Some(notice);
        }
        if let CallerRole::Operator { allowed_sessions } = &scope.role {
            let matching_key = g
                .pending_notices
                .keys()
                .find(|(_, sid)| allowed_sessions.iter().any(|a| a == "*" || a == sid))
                .cloned();
            if let Some(k) = matching_key
                && let Some((_, notice)) = g.pending_notices.remove(&k)
            {
                return Some(notice);
            }
        }
        None
    }

    /// Scoped snapshot for `GET /_alex/flight-recorder` or `self_diagnose`.
    pub async fn scoped_snapshot(&self, scope: &SessionScope, last_n: usize) -> Option<Value> {
        if !scope.is_privileged() {
            return None;
        }
        let limit = last_n.clamp(1, 20);
        let g = self.inner.lock().await;
        let voice_turns: Vec<&VoiceTurnRecord> = g
            .voice_turns
            .iter()
            .rev()
            .filter(|(r, _)| scope.can_read_record(&r.principal_id, &r.session_id))
            .take(limit)
            .map(|(r, _)| r)
            .collect();
        let llm_turns: Vec<&LlmTurnRecord> = g
            .llm_turns
            .iter()
            .rev()
            .filter(|(r, _)| scope.can_read_record(&r.principal_id, &r.session_id))
            .take(limit)
            .map(|(r, _)| r)
            .collect();
        let errors: Vec<&ErrorEvent> = g
            .errors
            .iter()
            .rev()
            .filter(|(r, _)| scope.can_read_record(&r.principal_id, &r.session_id))
            .take(limit)
            .map(|(r, _)| r)
            .collect();
        let client_audio: Vec<&ClientAudioSample> = g
            .client_audio
            .iter()
            .rev()
            .filter(|(r, _)| scope.can_read_record(&r.principal_id, &r.session_id))
            .take(limit)
            .map(|(r, _)| r)
            .collect();
        let incidents: Vec<&IncidentSnapshot> = g
            .incidents
            .iter()
            .rev()
            .filter(|(r, _)| scope.can_read_record(&r.principal_id, &r.session_id))
            .take(limit)
            .map(|(r, _)| r)
            .collect();
        let snapshot_max_incident_seq = incidents.iter().map(|r| r.seq).max().unwrap_or(0);
        Some(json!({
            "schema": FLIGHT_RECORDER_SCHEMA_V1,
            "boot_utc_ms": self.boot_utc_ms,
            "monotonic_ms": self.monotonic_ms(),
            "snapshot_max_incident_seq": snapshot_max_incident_seq,
            "total_bytes": g.effective_total_bytes(),
            "max_bytes": MAX_FLIGHT_RECORDER_BYTES,
            "voice_turns": voice_turns,
            "llm_turns": llm_turns,
            "errors": errors,
            "client_audio": client_audio,
            "incidents": incidents,
        }))
    }

    /// Fetch a specific or most-recent `IncidentSnapshot` strictly within `scope`.
    pub async fn get_incident_for_scope(
        &self,
        scope: &SessionScope,
        incident_id: Option<&str>,
    ) -> Option<IncidentSnapshot> {
        if !scope.is_privileged() {
            return None;
        }
        let g = self.inner.lock().await;
        if let Some(id) = incident_id.map(str::trim).filter(|s| !s.is_empty()) {
            g.incidents
                .iter()
                .rev()
                .find(|(inc, _)| {
                    inc.incident_id == id
                        && scope.can_read_record(&inc.principal_id, &inc.session_id)
                })
                .map(|(inc, _)| inc.clone())
        } else {
            g.incidents
                .iter()
                .rev()
                .find(|(inc, _)| scope.can_read_record(&inc.principal_id, &inc.session_id))
                .map(|(inc, _)| inc.clone())
        }
    }

    /// Execute the read-only `self_diagnose` tool strictly within `scope` (RFC 0008 §5).
    pub async fn execute_self_diagnose(
        &self,
        scope: &SessionScope,
        args_json: &str,
        probe_exec: Option<&ProbeExecutor>,
    ) -> Result<Value, String> {
        self.execute_self_diagnose_with_workflow(scope, args_json, probe_exec, None)
            .await
    }

    /// Execute the read-only `self_diagnose` tool with an optional host workflow trigger callback
    /// for `trigger_workflow: true` (RFC 0008 §5 & §6).
    pub async fn execute_self_diagnose_with_workflow(
        &self,
        scope: &SessionScope,
        args_json: &str,
        probe_exec: Option<&ProbeExecutor>,
        workflow_exec: Option<&WorkflowTriggerExecutor>,
    ) -> Result<Value, String> {
        if !scope.is_privileged() {
            return Err("forbidden: self_diagnose requires Owner or Operator scope".to_string());
        }
        let parsed: Value = serde_json::from_str(args_json)
            .map_err(|e| format!("invalid self_diagnose arguments: {e}"))?;
        let obj = parsed
            .as_object()
            .ok_or_else(|| "self_diagnose arguments must be a JSON object".to_string())?;
        for k in obj.keys() {
            if !matches!(
                k.as_str(),
                "scope" | "last_n" | "incident_id" | "trigger_workflow"
            ) {
                return Err(format!("unknown self_diagnose field `{k}`"));
            }
        }
        let req_scope = obj
            .get("scope")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing required `scope`".to_string())?;
        let last_n = obj
            .get("last_n")
            .and_then(Value::as_u64)
            .unwrap_or(5)
            .clamp(1, 20) as usize;
        let incident_id = obj.get("incident_id").and_then(Value::as_str);
        let trigger_workflow = obj
            .get("trigger_workflow")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let result = match req_scope {
            "summary" => {
                let snap = self
                    .scoped_snapshot(scope, last_n)
                    .await
                    .ok_or_else(|| "forbidden".to_string())?;
                let p95 = self.system1_p95_ms_for_scope(scope).await;
                let block_rate = self.compliance_block_rate_for_scope(scope).await;
                json!({
                    "schema": FLIGHT_RECORDER_SCHEMA_V1,
                    "scope": "summary",
                    "system1_p95_ms": p95,
                    "compliance_block_rate": block_rate,
                    "counts": {
                        "voice_turns": snap["voice_turns"].as_array().map(|a| a.len()).unwrap_or(0),
                        "llm_turns": snap["llm_turns"].as_array().map(|a| a.len()).unwrap_or(0),
                        "errors": snap["errors"].as_array().map(|a| a.len()).unwrap_or(0),
                        "incidents": snap["incidents"].as_array().map(|a| a.len()).unwrap_or(0),
                    },
                    "recent_incidents": snap["incidents"],
                    "recent_errors": snap["errors"],
                })
            }
            "voice" => {
                let snap = self
                    .scoped_snapshot(scope, last_n)
                    .await
                    .ok_or_else(|| "forbidden".to_string())?;
                json!({
                    "schema": FLIGHT_RECORDER_SCHEMA_V1,
                    "scope": "voice",
                    "voice_turns": snap["voice_turns"],
                    "client_audio": snap["client_audio"],
                })
            }
            "llm" => {
                let snap = self
                    .scoped_snapshot(scope, last_n)
                    .await
                    .ok_or_else(|| "forbidden".to_string())?;
                json!({
                    "schema": FLIGHT_RECORDER_SCHEMA_V1,
                    "scope": "llm",
                    "llm_turns": snap["llm_turns"],
                })
            }
            "errors" => {
                let snap = self
                    .scoped_snapshot(scope, last_n)
                    .await
                    .ok_or_else(|| "forbidden".to_string())?;
                json!({
                    "schema": FLIGHT_RECORDER_SCHEMA_V1,
                    "scope": "errors",
                    "errors": snap["errors"],
                })
            }
            "health" => {
                let p95 = self.system1_p95_ms_for_scope(scope).await;
                let block_rate = self.compliance_block_rate_for_scope(scope).await;
                let total_bytes = self.total_bytes().await;
                json!({
                    "schema": FLIGHT_RECORDER_SCHEMA_V1,
                    "scope": "health",
                    "boot_utc_ms": self.boot_utc_ms,
                    "monotonic_ms": self.monotonic_ms(),
                    "recorder_bytes": total_bytes,
                    "recorder_max_bytes": MAX_FLIGHT_RECORDER_BYTES,
                    "system1_p95_ms": p95,
                    "compliance_block_rate": block_rate,
                })
            }
            "incident" => {
                let g = self.inner.lock().await;
                let found = if let Some(id) = incident_id {
                    g.incidents
                        .iter()
                        .rev()
                        .find(|(inc, _)| {
                            inc.incident_id == id
                                && scope.can_read_record(&inc.principal_id, &inc.session_id)
                        })
                        .map(|(inc, _)| inc.clone())
                } else {
                    g.incidents
                        .iter()
                        .rev()
                        .find(|(inc, _)| scope.can_read_record(&inc.principal_id, &inc.session_id))
                        .map(|(inc, _)| inc.clone())
                };
                json!({
                    "schema": FLIGHT_RECORDER_SCHEMA_V1,
                    "scope": "incident",
                    "incident": found,
                })
            }
            "probe" => {
                if !scope.can_probe() {
                    return Err("forbidden: probe requires Owner or Operator scope".to_string());
                }
                let now = utc_ms();
                {
                    let mut g = self.inner.lock().await;
                    if let Some(&last) = g.last_probe_ms.get(&scope.principal_id)
                        && now.saturating_sub(last) < PROBE_COOLDOWN_MS
                    {
                        let retry_after_ms = PROBE_COOLDOWN_MS.saturating_sub(now - last);
                        return Err(format!(
                            "rate_limited: self_diagnose probe cooldown active ({retry_after_ms} ms remaining)"
                        ));
                    }
                    if g.last_probe_ms.len() >= MAX_PROBE_PRINCIPALS
                        && let Some(oldest_p) = g
                            .last_probe_ms
                            .iter()
                            .min_by_key(|(_, ts)| **ts)
                            .map(|(k, _)| k.clone())
                    {
                        g.last_probe_ms.remove(&oldest_p);
                    }
                    g.last_probe_ms.insert(scope.principal_id.clone(), now);
                    g.enforce_byte_cap();
                }
                let probes = match probe_exec {
                    Some(f) => f().await,
                    None => Vec::new(),
                };
                json!({
                    "schema": FLIGHT_RECORDER_SCHEMA_V1,
                    "scope": "probe",
                    "provenance": SpanProvenance::DiagnoseWorkflow { depth: 1 },
                    "probes": probes,
                })
            }
            other => {
                return Err(format!(
                    "invalid self_diagnose scope `{other}` (expected summary|voice|llm|errors|health|incident|probe)"
                ));
            }
        };

        if trigger_workflow {
            let mut out = result;
            let wf_val = match workflow_exec {
                Some(exec) => match self.get_incident_for_scope(scope, incident_id).await {
                    Some(inc) => match exec(scope.clone(), inc).await {
                        Ok(v) => v,
                        Err(err) => json!({
                            "queued": false,
                            "reason": err,
                        }),
                    },
                    None => json!({
                        "queued": false,
                        "reason": "no_incident_found_in_scope",
                    }),
                },
                None => json!({
                    "queued": false,
                    "reason": "diagnose_workflow_not_configured",
                }),
            };
            if let Some(m) = out.as_object_mut() {
                m.insert("workflow".to_string(), wf_val);
            }
            return Ok(out);
        }
        Ok(result)
    }
}

/// Canonical `self_diagnose` tool definition (RFC 0008 §5).
/// MUST ONLY be registered for `Owner` / `Operator` sessions — never for `EndUser`.
pub fn self_diagnose_tool_def() -> ToolDef {
    ToolDef {
        name: "self_diagnose".to_string(),
        description: "Inspect Alex's own redacted runtime telemetry, voice waterfall, recent errors, and diagnostic jobs for this authorized session.".to_string(),
        parameters: json!({
            "type": "object",
            "properties": {
                "scope": {
                    "type": "string",
                    "enum": ["summary", "voice", "llm", "errors", "health", "incident", "probe"]
                },
                "last_n": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 20,
                    "default": 5
                },
                "incident_id": { "type": "string" },
                "trigger_workflow": { "type": "boolean", "default": false }
            },
            "required": ["scope"],
            "additionalProperties": false
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn zero_byte_healthy_turn_overhead_and_provenance_exclusion() {
        let rec = FlightRecorder::new("abcdef1234567890");
        let owner = SessionScope::owner("owner-1", "sess-1");

        // 1. Healthy UserTurn -> 0 incidents, None (0 B) notice!
        let healthy = VoiceTurnRecord {
            seq: 0,
            ts_ms: 0,
            turn_t0_monotonic_ms: rec.monotonic_ms(),
            principal_id: "owner-1".into(),
            session_id: "sess-1".into(),
            turn_id: "t-ok".into(),
            provenance: SpanProvenance::UserTurn,
            mic_vad: MicVadStage {
                start_ms: Some(0),
                end_ms: Some(420),
                measurement_source: Some("server".into()),
                ..Default::default()
            },
            stt: SttStage {
                start_ms: Some(420),
                end_ms: Some(680),
                stt_ms: Some(260),
                http_status: Some(200),
                ..Default::default()
            },
            dataguard: DataGuardStage::default(),
            llm: LlmStage {
                start_ms: Some(680),
                end_ms: Some(1150),
                ttft_ms: Some(210),
                llm_ms: Some(470),
                http_status: Some(200),
                ..Default::default()
            },
            tts: TtsStage {
                start_ms: Some(900),
                end_ms: Some(1500),
                tts_ttfb_ms: Some(220),
                tts_total_ms: Some(600),
                audio_duration_ms: Some(1200),
                rtf: Some(0.50),
                http_status: Some(200),
                ..Default::default()
            },
            transport: TransportStage::default(),
        };
        assert!(rec.record_voice_turn(healthy).await.is_none());
        assert!(rec.take_pending_turn_notice(&owner).await.is_none());

        // 2. Faulted DiagnoseWorkflow span -> MUST NEVER trigger auto-fault or notice!
        let diag_fault = VoiceTurnRecord {
            seq: 0,
            ts_ms: 0,
            turn_t0_monotonic_ms: rec.monotonic_ms(),
            principal_id: "owner-1".into(),
            session_id: "sess-1".into(),
            turn_id: "t-diag".into(),
            provenance: SpanProvenance::DiagnoseWorkflow { depth: 1 },
            mic_vad: MicVadStage::default(),
            stt: SttStage {
                stt_ms: Some(5000),
                http_status: Some(502),
                ..Default::default()
            },
            dataguard: DataGuardStage::default(),
            llm: LlmStage::default(),
            tts: TtsStage {
                http_status: Some(503),
                rtf: Some(2.4),
                ..Default::default()
            },
            transport: TransportStage::default(),
        };
        assert!(rec.record_voice_turn(diag_fault).await.is_none());
        assert!(rec.take_pending_turn_notice(&owner).await.is_none());

        // 3. Faulted UserTurn -> compact 1-line `[runtime_fault ...]` notice once, then 0 B!
        let bad_user = VoiceTurnRecord {
            seq: 0,
            ts_ms: 0,
            turn_t0_monotonic_ms: rec.monotonic_ms(),
            principal_id: "owner-1".into(),
            session_id: "sess-1".into(),
            turn_id: "t-bad".into(),
            provenance: SpanProvenance::UserTurn,
            mic_vad: MicVadStage::default(),
            stt: SttStage {
                stt_ms: Some(4820),
                http_status: Some(200),
                ..Default::default()
            },
            dataguard: DataGuardStage::default(),
            llm: LlmStage {
                ttft_ms: Some(6100),
                http_status: Some(200),
                ..Default::default()
            },
            tts: TtsStage {
                rtf: Some(1.34),
                http_status: Some(503),
                ..Default::default()
            },
            transport: TransportStage::default(),
        };
        let inc = rec.record_voice_turn(bad_user).await.expect("fault incident");
        assert_eq!(inc.subsystem, "voice");
        assert_eq!(inc.http_status, Some(503));
        let notice = rec
            .take_pending_turn_notice(&owner)
            .await
            .expect("1-line fault notice");
        assert!(notice.starts_with("[runtime_fault id=inc-"));
        assert!(!notice.contains('\n'));
        assert!(notice.contains("stt_ms=4820"));
        assert!(notice.contains("tts_rtf=1.34"));
        assert!(notice.contains("tts_http=503"));
        // Consumed once -> next healthy turn sees 0 B!
        assert!(rec.take_pending_turn_notice(&owner).await.is_none());
    }

    #[tokio::test]
    async fn overlapping_six_stage_waterfall_and_null_semantics() {
        let rec = FlightRecorder::new("1234567890ab");
        let owner = SessionScope::owner("owner-1", "sess-1");

        let turn = VoiceTurnRecord {
            seq: 0,
            ts_ms: 0,
            turn_t0_monotonic_ms: 100,
            principal_id: "owner-1".into(),
            session_id: "sess-1".into(),
            turn_id: "vt-overlap".into(),
            provenance: SpanProvenance::UserTurn,
            mic_vad: MicVadStage {
                start_ms: Some(0),
                end_ms: Some(500),
                measurement_source: Some("server".into()),
                ..Default::default()
            },
            stt: SttStage {
                start_ms: Some(500),
                end_ms: Some(720),
                stt_ms: Some(220),
                http_status: Some(200),
                ..Default::default()
            },
            dataguard: DataGuardStage {
                start_ms: Some(720),
                end_ms: Some(755),
                system1_ms: Some(35.0),
                verdict: Some("allow".into()),
                blocked: Some(false),
            },
            // Overlapping LLM (755..1400) + TTS (920..1650)!
            llm: LlmStage {
                start_ms: Some(755),
                end_ms: Some(1400),
                ttft_ms: Some(165),
                llm_ms: Some(645),
                http_status: Some(200),
                ..Default::default()
            },
            tts: TtsStage {
                start_ms: Some(920),
                end_ms: Some(1650),
                tts_ttfb_ms: Some(180),
                tts_total_ms: Some(730),
                audio_duration_ms: Some(1800),
                rtf: Some(0.41),
                http_status: Some(200),
                ..Default::default()
            },
            transport: TransportStage::default(),
        };
        rec.record_voice_turn(turn).await;
        rec.record_dataguard_sample("owner-1", "sess-1", 82.5, true).await;

        let snap = rec.scoped_snapshot(&owner, 5).await.unwrap();
        let vt = &snap["voice_turns"][0];
        // Overlapping intervals preserved verbatim:
        assert!(vt["tts"]["start_ms"].as_u64().unwrap() < vt["llm"]["end_ms"].as_u64().unwrap());
        // Unmeasured fields MUST serialize as explicit JSON null (never synthetic 0):
        assert!(vt["mic_vad"]["rms_dbfs"].is_null());
        assert!(vt["mic_vad"]["clip_pct"].is_null());
        assert!(vt["transport"]["ws_rtt_ms"].is_null());
        assert!(vt["transport"]["playback_underruns"].is_null());
        assert_eq!(vt["tts"]["http_status"], json!(200));
        // Real DataGuard metrics:
        assert!(rec.system1_p95_ms().await >= 82.0);
        assert!((rec.compliance_block_rate().await - 0.5).abs() < 0.01);
    }

    #[tokio::test]
    async fn cross_session_and_end_user_isolation_enforced() {
        let rec = FlightRecorder::new("deadbeef1234");
        let owner_a = SessionScope::owner("principal-a", "sess-a");
        let owner_b = SessionScope::owner("principal-b", "sess-b");
        let op_a = SessionScope::operator("op-1", "op-sess", vec!["sess-a".into()]);
        let end_user = SessionScope::end_user("principal-a", "sess-a");

        rec.record_error(
            "principal-a",
            "sess-a",
            Some("t-1".into()),
            SpanProvenance::UserTurn,
            "voice",
            "tts_timeout",
            Some(504),
            1,
            "timeout calling https://secret.internal/v1/speech with sk-secret123",
        )
        .await;
        rec.record_llm_turn(LlmTurnRecord {
            seq: 0,
            ts_ms: 0,
            principal_id: "principal-a".into(),
            session_id: "sess-a".into(),
            turn_id: "t-1".into(),
            provenance: SpanProvenance::UserTurn,
            voice_turn: true,
            ttft_ms: Some(5500),
            total_ms: Some(6000),
            decode_tok_s: Some(40.0),
            prompt_tokens: Some(100),
            cached_tokens: Some(80),
            kv_hit_rate: Some(0.8),
            reasoning_tokens: Some(0),
            model: Some("alex".into()),
            base_model: None,
            route_tier: Some("voice".into()),
            retries: Some(0),
            http_status: Some(200),
        })
        .await;

        // EndUser: DENY notice, DENY snapshot, DENY self_diagnose!
        assert!(rec.take_pending_turn_notice(&end_user).await.is_none());
        assert!(rec.scoped_snapshot(&end_user, 5).await.is_none());
        assert!(
            rec.execute_self_diagnose(&end_user, r#"{"scope":"summary"}"#, None)
                .await
                .is_err()
        );

        // Owner B (different session): sees ZERO of Owner A's records or notice!
        assert!(rec.take_pending_turn_notice(&owner_b).await.is_none());
        let snap_b = rec.scoped_snapshot(&owner_b, 5).await.unwrap();
        assert_eq!(snap_b["errors"].as_array().unwrap().len(), 0);
        assert_eq!(snap_b["llm_turns"].as_array().unwrap().len(), 0);
        assert_eq!(snap_b["incidents"].as_array().unwrap().len(), 0);

        // Scoped Operator for sess-a: sees sess-a errors & redacted message (URL + token stripped)!
        let op_res = rec
            .execute_self_diagnose(&op_a, r#"{"scope":"errors"}"#, None)
            .await
            .unwrap();
        let errs = op_res["errors"].as_array().unwrap();
        assert_eq!(errs.len(), 1);
        let msg = errs[0]["message_redacted"].as_str().unwrap();
        assert!(!msg.contains("secret.internal"));
        assert!(!msg.contains("sk-secret123"));

        // Owner A: sees own notice & records cleanly!
        assert!(rec.take_pending_turn_notice(&owner_a).await.is_some());
    }

    #[tokio::test]
    async fn late_post_turn_playback_fault_emits_typed_sse_without_notice_mutation() {
        let rec = FlightRecorder::new("998877665544");
        let owner = SessionScope::owner("owner-1", "sess-1");
        let mut sub = rec.subscribe();

        // Turn completed healthy initially:
        rec.record_voice_turn(VoiceTurnRecord {
            seq: 0,
            ts_ms: 0,
            turn_t0_monotonic_ms: 10,
            principal_id: "owner-1".into(),
            session_id: "sess-1".into(),
            turn_id: "vt-42".into(),
            provenance: SpanProvenance::UserTurn,
            mic_vad: MicVadStage::default(),
            stt: SttStage {
                stt_ms: Some(180),
                http_status: Some(200),
                ..Default::default()
            },
            dataguard: DataGuardStage::default(),
            llm: LlmStage {
                ttft_ms: Some(200),
                http_status: Some(200),
                ..Default::default()
            },
            tts: TtsStage {
                rtf: Some(0.4),
                http_status: Some(200),
                ..Default::default()
            },
            transport: TransportStage::default(),
        })
        .await;
        assert!(rec.take_pending_turn_notice(&owner).await.is_none());

        // Late browser telemetry arrives after turn finished reporting 3 playback underruns:
        let late_inc = rec
            .record_client_audio_telemetry(
                "owner-1",
                "sess-1",
                &json!({
                    "turn_id": "vt-42",
                    "client_seq": 7,
                    "playback_underruns": 3,
                    "ws_rtt_ms": 48,
                    "mic_rms_dbfs": -24.5,
                    "device_kind": "usb-headset"
                }),
            )
            .await
            .expect("late fault incident");
        assert!(late_inc.late_fault);
        assert_eq!(late_inc.primary_code, "playback_underruns");

        // Late fault emits typed `fault.late` SSE event AND updates stored turn record...
        let ev = sub.recv().await.unwrap();
        assert_eq!(ev.event, "fault.late");
        assert_eq!(ev.session_id, "sess-1");
        let snap = rec.scoped_snapshot(&owner, 5).await.unwrap();
        assert_eq!(snap["voice_turns"][0]["transport"]["playback_underruns"], json!(3));
        assert_eq!(snap["voice_turns"][0]["transport"]["ws_rtt_ms"], json!(48));
        // ...and does NOT mutate prior prompt history / pending turn notice!
        assert!(rec.take_pending_turn_notice(&owner).await.is_none());
    }

    #[tokio::test]
    async fn healthy_late_telemetry_never_retriggers_old_server_fault_and_errors_are_allowlisted() {
        let rec = FlightRecorder::new("abcdef001122");
        let owner = SessionScope::owner("owner-1", "sess-1");
        let other = SessionScope::owner("owner-2", "sess-2");
        let mut sub = rec.subscribe();

        // Turn had a server-side TTS 503 fault:
        let inc = rec
            .record_voice_turn(VoiceTurnRecord {
                seq: 0,
                ts_ms: 0,
                turn_t0_monotonic_ms: 10,
                principal_id: "owner-1".into(),
                session_id: "sess-1".into(),
                turn_id: "vt-503".into(),
                provenance: SpanProvenance::UserTurn,
                mic_vad: MicVadStage::default(),
                stt: SttStage::default(),
                dataguard: DataGuardStage::default(),
                llm: LlmStage::default(),
                tts: TtsStage {
                    http_status: Some(503),
                    ..Default::default()
                },
                transport: TransportStage::default(),
            })
            .await
            .expect("initial server fault");
        assert_eq!(inc.primary_code, "tts_http_error");
        let _ = sub.recv().await.unwrap();

        // Healthy late browser telemetry MUST NOT re-trigger fault.late on the old 503!
        let none_late = rec
            .record_client_audio_telemetry(
                "owner-1",
                "sess-1",
                &json!({
                    "turn_id": "vt-503",
                    "client_seq": 1,
                    "playback_underruns": 0,
                    "ws_rtt_ms": 20
                }),
            )
            .await;
        assert!(none_late.is_none(), "healthy late telemetry must not fire fault.late");
        assert!(sub.try_recv().is_err());

        // Real late playback fault MUST attribute to playback_underruns (NOT old tts_http_error)!
        let real_late = rec
            .record_client_audio_telemetry(
                "owner-1",
                "sess-1",
                &json!({
                    "turn_id": "vt-503",
                    "client_seq": 2,
                    "playback_underruns": 4,
                    "ws_rtt_ms": 30
                }),
            )
            .await
            .expect("late playback fault");
        assert!(real_late.late_fault);
        assert_eq!(real_late.primary_code, "playback_underruns");

        // Raw secret strings in upstream errors MUST NEVER appear in ErrorEvent.message_redacted:
        let err_ev = rec
            .record_error(
                "owner-1",
                "sess-1",
                Some("vt-503".into()),
                SpanProvenance::UserTurn,
                "voice",
                "tts_http_error",
                Some(503),
                0,
                "Bearer supersecret url=https://private.host/v1 jwt=eyJhbGciOiJIUzI1NiJ9.abc.def sk-999 user@corp.test",
            )
            .await;
        for forbidden in [
            "supersecret",
            "private.host",
            "eyJhbGci",
            "sk-999",
            "user@corp.test",
        ] {
            assert!(
                !err_ev.message_redacted.contains(forbidden),
                "leaked `{forbidden}` in {}",
                err_ev.message_redacted
            );
        }

        // Arbitrary/unverified browser turn_id & device_kind strings MUST NEVER enter client_audio!
        let ignored = rec
            .record_client_audio_telemetry(
                "owner-1",
                "sess-1",
                &json!({
                    "turn_id": "vt_Jane_Doe",
                    "client_seq": 9,
                    "device_kind": "Jane's USB Headset",
                    "playback_underruns": 5
                }),
            )
            .await;
        assert!(ignored.is_none());
        let voice_snap = rec
            .execute_self_diagnose(&owner, r#"{"scope":"voice"}"#, None)
            .await
            .unwrap();
        let voice_json = voice_snap.to_string();
        assert!(!voice_json.contains("Jane"), "browser PII string must never enter self_diagnose: {voice_json}");
        assert_eq!(voice_snap["client_audio"][0]["turn_id"], Value::Null);
        assert_eq!(voice_snap["client_audio"][0]["device_kind"], json!("unknown"));

        // Scoped doctor aggregates isolate strictly across sessions:
        rec.record_dataguard_sample("owner-1", "sess-1", 42.0, true).await;
        assert!(rec.system1_p95_ms_for_scope(&owner).await >= 42.0);
        assert_eq!(rec.system1_p95_ms_for_scope(&other).await, 0.0);
        assert_eq!(rec.compliance_block_rate_for_scope(&other).await, 0.0);
        assert!(rec.recent_errors_for_doctor_scoped(&other, 16).await.is_empty());
        assert_eq!(rec.recent_errors_for_doctor_scoped(&owner, 16).await.len(), 1);
    }
}
