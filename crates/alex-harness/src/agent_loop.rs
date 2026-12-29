//! Automagik-native append-only agent loop with Full-Think replay, native lossless PNG vision,
//! parallel N-slot subagent orchestration, and mandatory Visual QC loop gating.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use alex_agentd::alex_llm::{
    AlexLlmClient, AlexLlmConfig, CONTEXT_SAFETY_MARGIN, ChatMessage, ContentPart,
    DEFAULT_MAX_MEDIA_REQUEST_BYTES, DEFAULT_OUTAGE_BUDGET_SECS, GatewayHeaders, LlmError,
    RequestOverrides, StreamEvent, StreamTurnOpts, ThinkingLevel, TokenUsage, ToolCall, ToolDef,
    WORKER_HARD_CONTEXT_WINDOW, clamp_max_tokens, compute_tok_s, estimate_messages_tokens,
    prune_oldest_media_for_budget, simulate_surviving_full_frame_png_shas, stub_images_in_messages,
    stub_oldest_images_keeping_newest, validate_fast_mode_for_model,
};
use alex_agentd::media::{Store as MediaStore, StoredPng};
use alex_agentd::otel_export::{OtelAgentRole, OtelExporter, TurnOtelSpan};
use alex_protocol::event_sink::{EventPayload, EventProvenance, EventRecord, EventSink};
use alex_protocol::utc_ms;
use alex_protocol::workflow::{CoreToPlugin, PluginToCore};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{Mutex as AsyncMutex, Semaphore, mpsc, watch};

use crate::compaction::{
    PrewarmedCompaction, RadixCompactOpts, RadixCompactionInput, apply_prewarmed_compaction,
    build_prewarmed_compaction, compact_messages_radix_async, compact_messages_tiered_async,
    decide_radix_compaction_with_cap,
};
use crate::dataguard_bridge::DataGuardSession;
use crate::gate::{GateConfig, GateState, GateVerdict, compute_workspace_digest};
use crate::live_view::{LiveView, ViewMode, first_error_line};
use crate::plugins::{
    format_available_capabilities_index_with_servers, has_paired_mcp_servers, mcp_catalog_cache_path,
    mcp_servers_file_path, plugins_dir, resolve_plugin_binary,
};
use crate::prompt::{
    PromptProfile, REATTACH_BOUNDARY, build_initial_user_message_with_task_types, build_system_prompt,
    build_task_worker_initial_user_message, build_worker_system_prompt, format_user_turn_with_context,
    resolve_system_prompt,
};
use crate::roles::{ResolvedRoleTarget, RolePolicy};
use crate::session_log::{
    EditStats, EconomicsLedger, IncidentStats, OrchestrationStats, RecoveryStats, SessionLog, TaskBenchRecord,
    TimeBreakdown, ToolExecStats, TurnKvMetrics, bounded_tool_preview, env_checkpoint_gen_id,
};
use crate::skills::SkillRegistry;
use crate::task_types::TaskTypeRegistry;
use crate::tools::{ToolContext, ToolOutcome, tool_definitions_with_capabilities};
use crate::turn_guard::{
    RecoveryAction, TurnGuardState, TurnRetryStats, classify_turn, is_mutating_or_side_effect_tool,
};
use crate::verifier::{
    MIN_VERIFIER_HEADROOM_TURNS, VerifierConfig, VerifierDecision, VerifierRound, VerifierState,
    run_visual_verifier_with_effort,
};
use crate::workflows::{
    WorkflowRegistry, resolve_workflow_agent_model, resolve_workflow_plugin_bin,
};

pub const DEFAULT_MAX_TURNS: u64 = 300;
/// Hard safety ceiling when `--max-turns 0` (flexible progress-bounded mode) is requested.
pub const FLEXIBLE_MAX_TURNS_CEILING: u64 = 1_000;
pub const DEFAULT_SUBAGENT_MAX_TURNS: u64 = 40;
/// Silicon-derived optimal default concurrency `X` on standard / local pools (restores v0.2.0 6-slot parallelism).
pub const DEFAULT_MAX_PARALLEL: usize = 6;
/// Number of newest full-frame PNGs protected when proactive media byte-budget pruning triggers.
const MEDIA_BUDGET_KEEP_NEWEST_PNGS: usize = 4;
const MAX_WORKER_SUMMARY_CHARS: usize = 8_000;
const MAX_EMERGENCY_COMPACTIONS_PER_TURN: usize = 3;
pub const MAX_XML_TOOL_CALL_RECOVERIES_PER_SESSION: u32 = 8;

#[derive(Debug, Clone)]
pub struct RunConfig {
    pub llm: AlexLlmConfig,
    pub workspace: PathBuf,
    pub sessions_root: PathBuf,
    pub run_id: String,
    pub prompt: String,
    pub system_prompt: Option<String>,
    pub enable_tools: bool,
    pub enable_subagents: bool,
    pub visual_qc: bool,
    pub visual_verifier: bool,
    /// When true (default in `alex run`), inject a single non-blocking `<verification_reminder>`
    /// if the agent edits files and tries to finish without a subsequent passing `bash` check
    /// (Lab Job 37 P1-5; ignored when strict `--check-cmd`/`--visual-qc` gate is already active).
    pub verify_after_edit: bool,
    pub check_cmd: Option<String>,
    pub in_realism_bench: bool,
    pub max_turns: u64,
    pub max_parallel: usize,
    /// Paid speed mode (`--fast` -> `X-Alex-Speed: fast`; Charter-honest guard refuses on free/eco).
    pub fast: bool,
    /// Delivery attempt counter (1 = zero-shot Mr. Meeseeks attempt, 2+ = follow-up retry).
    pub delivery_attempt: u32,
    pub view_mode: ViewMode,
    /// Optional multi-role routing policy (`--roles-file` / `--worker-*` / `--verifier-*`).
    /// `RolePolicy::default()` preserves unchanged single-endpoint legacy behavior.
    pub role_policy: RolePolicy,
    /// Optional explicit proactive compaction token ceiling (`--compact-at-tokens`), e.g.
    /// `110_000` on 262K windows so average per-turn prompt size stays bounded.
    pub compact_at_tokens: Option<u64>,
    /// Optional proactive inline media request-body byte budget (`--max-media-bytes`).
    /// `None` uses [`DEFAULT_MAX_MEDIA_REQUEST_BYTES`] (10 MiB).
    pub max_media_request_bytes: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurnLatency {
    pub turn: u64,
    pub wall_ms: u64,
    pub http_headers_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttft_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_answer_ms: Option<u64>,
    pub decode_tok_s: f64,
    pub e2e_tok_s: f64,
    #[serde(default)]
    pub prompt_tokens: u64,
    #[serde(default)]
    pub cached_tokens: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kv_hit_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predicted_kv_hit_pct: Option<f64>,
    #[serde(default)]
    pub compacted_before_turn: bool,
    pub completion_tokens: u64,
    pub reasoning_tokens: u64,
    #[serde(default, skip_serializing_if = "GatewayHeaders::is_empty")]
    pub gateway_headers: GatewayHeaders,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RunReport {
    pub run_id: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cap_exit_reason: Option<String>,
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_gen_id: Option<String>,
    pub base_url: String,
    pub thinking: String,
    #[serde(default)]
    pub fast: bool,
    #[serde(default = "default_delivery_attempt")]
    pub delivery_attempt: u32,
    pub turns: u64,
    pub wall_ms: u64,
    #[serde(default)]
    pub peak_context_tokens: u64,
    #[serde(default)]
    pub peak_context_pct: f64,
    #[serde(default)]
    pub single_window_solved: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttft_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_answer_ms: Option<u64>,
    pub decode_tok_s: f64,
    pub e2e_tok_s: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kv_cache_hit_pct: Option<f64>,
    #[serde(default)]
    pub kv_thrash_turns: u64,
    #[serde(default, skip_serializing_if = "GatewayHeaders::is_empty")]
    pub gateway_headers: GatewayHeaders,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub turn_latencies: Vec<TurnLatency>,
    pub final_answer: String,
    pub final_reasoning: Option<String>,
    pub usage: TokenUsage,
    pub orchestration: OrchestrationStats,
    #[serde(default, skip_serializing_if = "EditStats::is_empty")]
    pub edit_stats: EditStats,
    #[serde(default)]
    pub time_breakdown: TimeBreakdown,
    #[serde(default, skip_serializing_if = "IncidentStats::is_empty")]
    pub incident_stats: IncidentStats,
    #[serde(default, skip_serializing_if = "RecoveryStats::is_empty")]
    pub recovery_stats: RecoveryStats,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tool_stats: BTreeMap<String, ToolExecStats>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub task_bench: Vec<TaskBenchRecord>,
    #[serde(default, skip_serializing_if = "EconomicsLedger::is_empty")]
    pub economics: EconomicsLedger,
    pub visual_qc_passed: bool,
    #[serde(default)]
    pub gate_checked: bool,
    #[serde(default)]
    pub gate_blocks: u64,
    #[serde(default)]
    pub transport_retries: u64,
    #[serde(default)]
    pub media_degraded: bool,
    #[serde(default, skip_serializing_if = "TurnRetryStats::is_empty")]
    pub turn_retries: TurnRetryStats,
    #[serde(default)]
    pub verifier_calls: u64,
    #[serde(default)]
    pub verifier_rejects: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub verifier_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verifier_last_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verifier_history: Vec<VerifierRound>,
    #[serde(default)]
    pub verifier_prefill_tokens: u64,
    #[serde(default)]
    pub delegation_latched_off: bool,
    pub pngs_inspected: u64,
    pub session_log: String,
}

fn default_delivery_attempt() -> u32 {
    1
}

pub fn default_system_prompt(visual_qc: bool, enable_subagents: bool) -> String {
    build_system_prompt(PromptProfile {
        enable_tools: true,
        enable_subagents,
        visual_qc,
        has_completion_gate: visual_qc,
    })
}

/// Report a run that stopped before its first model call, in the same session log, events and
/// report shape as a run whose model call failed.
pub fn report_unstarted_run(cfg: RunConfig, reason: &str) -> Result<RunReport> {
    let session_log = SessionLog::open_parent(&cfg.sessions_root, &cfg.workspace, &cfg.run_id)?;
    session_log.record_meta(&cfg.run_id, &cfg.workspace, &cfg.llm, cfg.visual_qc, "orchestrator");
    session_log.write_record(&json!({
        "type": "llm_error",
        "ts_utc_ms": utc_ms(),
        "turn": 0,
        "status": "llm_error",
        "error": reason,
    }));
    let view = LiveView::new(cfg.view_mode);
    view.on_run_start(&cfg.run_id, &cfg.llm, &cfg.workspace, session_log.path(), cfg.visual_qc, cfg.max_parallel.max(1));
    let report = RunReport {
        run_id: cfg.run_id,
        status: "llm_error".to_string(),
        model: cfg.llm.model,
        base_url: cfg.llm.base_url,
        thinking: cfg.llm.thinking.as_str().to_string(),
        fast: cfg.fast,
        delivery_attempt: cfg.delivery_attempt.max(1),
        final_answer: reason.to_string(),
        session_log: session_log.path().display().to_string(),
        ..RunReport::default()
    };
    view.on_run_end(&report);
    Ok(report)
}

/// Run the top-level Automagik-native agent loop (headless or single-turn eval).
pub async fn run_agent(cfg: RunConfig) -> Result<RunReport> {
    let started = Instant::now();
    let client = AlexLlmClient::new(cfg.llm.clone())?;
    let session_log = SessionLog::open_parent(&cfg.sessions_root, &cfg.workspace, &cfg.run_id)?;
    session_log.record_meta(&cfg.run_id, &cfg.workspace, &cfg.llm, cfg.visual_qc, "orchestrator");

    let view = LiveView::new(cfg.view_mode);
    view.on_run_start(&cfg.run_id, &cfg.llm, &cfg.workspace, session_log.path(), cfg.visual_qc, cfg.max_parallel.max(1));

    let media_dir = session_log.subagents_dir().join("media");
    let media = MediaStore::open(&media_dir).ok().map(Arc::new);
    let spill_dir = session_log.subagents_dir().join("tool-outputs");
    let tool_ctx = Arc::new(ToolContext::new(cfg.workspace.clone(), spill_dir, media)?);

    let gate_cfg = GateConfig::for_run(
        cfg.enable_tools,
        cfg.visual_qc,
        cfg.check_cmd.clone(),
        cfg.in_realism_bench,
    );
    let verifier_cfg = VerifierConfig::for_visual_qc(cfg.visual_qc && cfg.enable_tools, !cfg.visual_verifier);

    let system = resolve_system_prompt(
        &cfg.workspace,
        cfg.system_prompt.as_deref(),
        PromptProfile {
            enable_tools: cfg.enable_tools,
            enable_subagents: cfg.enable_tools && cfg.enable_subagents,
            visual_qc: cfg.visual_qc,
            has_completion_gate: gate_cfg.enabled,
        },
    );

    let task_types = Arc::new(TaskTypeRegistry::discover(&cfg.workspace));
    let workflows = Arc::new(WorkflowRegistry::discover(&cfg.workspace));
    let skills = SkillRegistry::discover(&cfg.workspace);
    let mut extra_indices = Vec::new();
    if cfg.enable_tools
        && let Some(skills_idx) = skills.format_available_index()
    {
        extra_indices.push(skills_idx);
    }
    if cfg.enable_tools && cfg.enable_subagents {
        if let Some(idx) = task_types.format_available_index() {
            extra_indices.push(idx);
        }
        if let Some(wf_idx) = workflows.format_available_index() {
            extra_indices.push(wf_idx);
        }
    }
    let cache_path = mcp_catalog_cache_path();
    let servers_path = mcp_servers_file_path();
    let plugins_locked = alex_agentd::auth::is_plugins_locked();
    let include_capabilities = cfg.enable_tools
        && (has_paired_mcp_servers(&cache_path, &servers_path)
            || (!plugins_locked
                && (resolve_plugin_binary("mcp").is_some()
                    || std::env::var("ALEX_ENABLE_PLUGINS")
                        .ok()
                        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")))));
    if include_capabilities
        && let Some(cap_idx) = format_available_capabilities_index_with_servers(
            &plugins_dir(),
            &cache_path,
            Some(&servers_path),
            plugins_locked,
        )
    {
        extra_indices.push(cap_idx);
    }
    let combined_index = if extra_indices.is_empty() {
        None
    } else {
        Some(extra_indices.join("\n\n"))
    };

    let initial_user_prompt = build_initial_user_message_with_task_types(
        &cfg.workspace,
        cfg.enable_tools,
        combined_index.as_deref(),
        &cfg.prompt,
    );

    let delivery_attempt = cfg.delivery_attempt.max(1);
    let flexible_turns = cfg.max_turns == 0;
    let effective_max_turns = if flexible_turns { FLEXIBLE_MAX_TURNS_CEILING } else { cfg.max_turns };
    let effective_max_parallel = clamp_parallel_for_model(&cfg.llm.model, cfg.max_parallel.max(1));
    let sem = Arc::new(Semaphore::new(effective_max_parallel));
    let outcome = run_loop(
        &client,
        tool_ctx,
        session_log.clone(),
        LoopOpts {
            system_prompt: system,
            user_prompt: initial_user_prompt,
            raw_task_prompt: cfg.prompt.clone(),
            enable_tools: cfg.enable_tools,
            allow_subagents: cfg.enable_tools && cfg.enable_subagents,
            shared_tool_schema: cfg.enable_tools && cfg.enable_subagents,
            include_capabilities,
            verify_after_edit: cfg.verify_after_edit,
            gate: gate_cfg,
            verifier: verifier_cfg,
            max_turns: effective_max_turns,
            flexible_turns,
            max_parallel: effective_max_parallel,
            fast: cfg.fast,
            alex_role: "orchestrator",
            parent_session_id: None,
            single_window_budget: None,
            task_types,
            workflows,
            agent_label: "orchestrator".to_string(),
            view: view.clone(),
            sem,
            run_id: cfg.run_id.clone(),
            session_id: cfg.run_id.clone(),
            tui_run_id: None,
            worker_logical_id: None,
            workspace: cfg.workspace.clone(),
            turn_progress: None,
            role_policy: Arc::new(cfg.role_policy.clone()),
            compact_at_tokens: cfg.compact_at_tokens,
            max_media_request_bytes: cfg.max_media_request_bytes,
            steering_queue: None,
        },
    )
    .await?;

    let wall_ms = started.elapsed().as_millis() as u64;
    let (ttft_ms, first_answer_ms, decode_tok_s, e2e_tok_s, gateway_headers) =
        summarize_run_latency(&outcome.turn_latencies, &outcome.usage, wall_ms);
    let kv_cache_hit_pct = compute_overall_kv_hit_pct(&outcome.usage);
    let cap_exit_reason = cap_exit_reason_for_status(&outcome.status);
    let peak_context_pct = compute_context_pct(outcome.peak_context_tokens, cfg.llm.context_window);
    let single_window_solved = outcome.recovery_stats.compactions == 0 && outcome.status == "completed";
    session_log.record_summary(
        &outcome.status,
        cap_exit_reason.as_deref(),
        outcome.turns,
        wall_ms,
        ttft_ms,
        first_answer_ms,
        decode_tok_s,
        e2e_tok_s,
        &gateway_headers,
        &outcome.usage,
        kv_cache_hit_pct,
        outcome.kv_thrash_turns,
        &outcome.edit_stats,
        &outcome.orch,
        &outcome.time_breakdown,
        &outcome.incident_stats,
        &outcome.recovery_stats,
        &outcome.tool_stats,
        cfg.fast,
        delivery_attempt,
        outcome.peak_context_tokens,
        peak_context_pct,
        single_window_solved,
        &outcome.task_bench,
        &outcome.economics,
    );

    let checkpoint_gen_id = gateway_headers
        .x_alex_checkpoint_gen
        .clone()
        .or_else(env_checkpoint_gen_id);
    let report = RunReport {
        run_id: cfg.run_id,
        status: outcome.status,
        cap_exit_reason,
        model: cfg.llm.model,
        checkpoint_gen_id,
        base_url: cfg.llm.base_url,
        thinking: cfg.llm.thinking.as_str().to_string(),
        fast: cfg.fast,
        delivery_attempt,
        turns: outcome.turns,
        wall_ms,
        peak_context_tokens: outcome.peak_context_tokens,
        peak_context_pct,
        single_window_solved,
        ttft_ms,
        first_answer_ms,
        decode_tok_s,
        e2e_tok_s,
        kv_cache_hit_pct,
        kv_thrash_turns: outcome.kv_thrash_turns,
        gateway_headers,
        turn_latencies: outcome.turn_latencies,
        final_answer: outcome.final_answer,
        final_reasoning: outcome.final_reasoning,
        usage: outcome.usage,
        orchestration: outcome.orch,
        edit_stats: outcome.edit_stats,
        time_breakdown: outcome.time_breakdown,
        incident_stats: outcome.incident_stats,
        recovery_stats: outcome.recovery_stats,
        tool_stats: outcome.tool_stats,
        task_bench: outcome.task_bench,
        economics: outcome.economics,
        visual_qc_passed: outcome.visual_qc_passed,
        gate_checked: outcome.gate_checked,
        gate_blocks: outcome.gate_blocks,
        transport_retries: outcome.transport_retries,
        media_degraded: outcome.media_degraded,
        turn_retries: outcome.turn_retries,
        verifier_calls: outcome.verifier_calls,
        verifier_rejects: outcome.verifier_rejects,
        verifier_status: outcome.verifier_status,
        verifier_last_reason: outcome.verifier_last_reason,
        verifier_history: outcome.verifier_history,
        verifier_prefill_tokens: outcome.verifier_prefill_tokens,
        delegation_latched_off: outcome.delegation_latched_off,
        pngs_inspected: outcome.pngs_inspected,
        session_log: session_log.path().display().to_string(),
    };
    view.on_run_end(&report);
    Ok(report)
}

fn is_free_model(model: &str) -> bool {
    let m = model.trim().to_ascii_lowercase();
    m == "alex-free" || m.ends_with("/alex-free")
}

fn clamp_parallel_for_model(model: &str, requested: usize) -> usize {
    if is_free_model(model) {
        requested.clamp(1, 2)
    } else {
        requested.max(1)
    }
}

fn compute_context_pct(tokens: u64, context_window: u32) -> f64 {
    if context_window == 0 {
        return 0.0;
    }
    ((tokens as f64 / context_window as f64) * 100.0).clamp(0.0, 100.0)
}

fn compute_overall_kv_hit_pct(usage: &TokenUsage) -> Option<f64> {
    let measured = usage.measured_prompt_tokens();
    if measured == 0 || !usage.cached_tokens_reported {
        return None;
    }
    Some(((usage.cached_tokens as f64 / measured as f64) * 100.0).clamp(0.0, 100.0))
}

fn cap_exit_reason_for_status(status: &str) -> Option<String> {
    if status == "completed" {
        None
    } else {
        Some(status.to_string())
    }
}

fn hex_prefix8(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(16);
    for b in &bytes[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

struct PrefixFingerprint {
    msg_hashes: Vec<[u8; 32]>,
    header_hash: [u8; 32],
    prior_prefix_hash: Option<[u8; 32]>,
    inline_images: usize,
    media_set_hash: Option<[u8; 32]>,
    request_effort: String,
    request_max_tokens: u32,
}

fn compute_prefix_fingerprint(
    messages: &[ChatMessage],
    tools: &[ToolDef],
    cfg: &AlexLlmConfig,
    thinking_override: Option<ThinkingLevel>,
    request_max_tokens: u32,
) -> PrefixFingerprint {
    let eff_cfg = thinking_override.map(|lvl| cfg.clone().with_thinking(lvl)).unwrap_or_else(|| cfg.clone());
    let effort_str = eff_cfg.sampling.reasoning_effort.unwrap_or("off").to_string();

    let mut hdr = Sha256::new();
    hdr.update(eff_cfg.model.as_bytes());
    hdr.update(b"|");
    hdr.update(effort_str.as_bytes());
    hdr.update(b"|");
    hdr.update(if eff_cfg.sampling.enable_thinking { b"1" } else { b"0" });
    hdr.update(if eff_cfg.sampling.preserve_thinking { b"1" } else { b"0" });
    for td in tools {
        if let Ok(bytes) = serde_json::to_vec(&td.to_wire_json()) {
            hdr.update(&bytes);
        }
    }
    let header_hash: [u8; 32] = hdr.finalize().into();

    let mut msg_hashes = Vec::with_capacity(messages.len());
    let mut inline_images = 0usize;
    let mut media_hasher = Sha256::new();
    for m in messages {
        if let ChatMessage::User { parts } = m {
            for p in parts {
                if p.is_multimodal() {
                    inline_images += 1;
                    match p {
                        ContentPart::ImagePng { sha256, .. } => {
                            media_hasher.update(b"png:");
                            media_hasher.update(sha256.as_bytes());
                        }
                        ContentPart::ImageUrl { url, .. } => {
                            media_hasher.update(b"url:");
                            media_hasher.update(url.as_bytes());
                        }
                        ContentPart::InputAudio { format, data_base64 } => {
                            media_hasher.update(b"aud:");
                            media_hasher.update(format.as_bytes());
                            media_hasher.update(data_base64.as_bytes());
                        }
                        ContentPart::MediaFile { mime_type, url_or_data, .. } => {
                            media_hasher.update(b"file:");
                            media_hasher.update(mime_type.as_bytes());
                            media_hasher.update(url_or_data.as_bytes());
                        }
                        ContentPart::Text(_) => {}
                    }
                    media_hasher.update(b"|");
                }
            }
        }
        let mut h = Sha256::new();
        if let Ok(bytes) = serde_json::to_vec(&m.to_wire_json()) {
            h.update(&bytes);
        }
        msg_hashes.push(h.finalize().into());
    }

    let media_set_hash = (inline_images > 0).then(|| media_hasher.finalize().into());
    let prior_prefix_hash = if msg_hashes.len() >= 2 {
        let mut ph = Sha256::new();
        ph.update(header_hash);
        for mh in &msg_hashes[..msg_hashes.len() - 1] {
            ph.update(mh);
        }
        Some(ph.finalize().into())
    } else {
        None
    };

    PrefixFingerprint {
        msg_hashes,
        header_hash,
        prior_prefix_hash,
        inline_images,
        media_set_hash,
        request_effort: effort_str,
        request_max_tokens,
    }
}

/// Deterministic 6-class KV-miss attribution waterfall (Lab Job 38 Telemetry v2).
#[allow(clippy::too_many_arguments)]
fn classify_kv_miss(
    kv_thrash: bool,
    compacted_before_turn: bool,
    had_prev_turn: bool,
    cached_tokens: u64,
    cached_tokens_reported: bool,
    prefix_mutated: bool,
    header_changed: bool,
    media_set_changed: bool,
    served_by_changed: bool,
    prior_prompt_boundaries: &[u64],
) -> Option<&'static str> {
    if compacted_before_turn || !had_prev_turn {
        return None;
    }
    if !cached_tokens_reported {
        return Some("unreported");
    }
    if !kv_thrash && cached_tokens > 0 {
        return None;
    }
    if prefix_mutated || header_changed {
        return Some("client");
    }
    if media_set_changed && cached_tokens == 0 {
        return Some("engine_image_namespace");
    }
    if served_by_changed {
        return Some("replica_bounce");
    }
    if cached_tokens > 0
        && prior_prompt_boundaries
            .iter()
            .any(|&b| b > 0 && cached_tokens.abs_diff(b) <= 64)
    {
        return Some("engine_checkpoint_fallback");
    }
    Some("engine_eviction")
}

/// Compute per-turn actual vs predicted KV-cache hit rate `(N - delta) / N` plus mathematical
/// prefix-mutation attribution and Lab Job 38 6-class miss waterfall (Telemetry v2).
#[allow(clippy::too_many_arguments)]
fn compute_turn_kv_metrics(
    usage: &TokenUsage,
    prev_prefix_tokens: Option<u64>,
    compacted_before_turn: bool,
    prev_fp: Option<&PrefixFingerprint>,
    cur_fp: &PrefixFingerprint,
    prev_served_by: Option<&str>,
    cur_served_by: Option<&str>,
    prior_prompt_boundaries: &[u64],
    turn_compaction: Option<(u64, &str)>,
) -> TurnKvMetrics {
    let kv_hit_pct = compute_overall_kv_hit_pct(usage);
    let predicted_kv_hit_pct = if !compacted_before_turn {
        prev_prefix_tokens.and_then(|prev| {
            if prev > 0 && usage.prompt_tokens > 0 {
                let expected_cached = prev.min(usage.prompt_tokens);
                Some(((expected_cached as f64 / usage.prompt_tokens as f64) * 100.0).clamp(0.0, 100.0))
            } else {
                None
            }
        })
    } else {
        None
    };
    let kv_thrash = match (kv_hit_pct, predicted_kv_hit_pct) {
        (Some(actual), Some(pred)) if !compacted_before_turn => actual + 5.0 < pred,
        _ => false,
    };
    let (prefix_mutated, first_diff_msg_idx, header_changed, new_media_count, media_set_changed) = match prev_fp {
        Some(prev) => {
            let hdr_diff = prev.header_hash != cur_fp.header_hash;
            let mut diff_idx = None;
            let min_len = prev.msg_hashes.len().min(cur_fp.msg_hashes.len());
            for i in 0..min_len {
                if prev.msg_hashes[i] != cur_fp.msg_hashes[i] {
                    diff_idx = Some(i);
                    break;
                }
            }
            if diff_idx.is_none() && cur_fp.msg_hashes.len() < prev.msg_hashes.len() {
                diff_idx = Some(cur_fp.msg_hashes.len());
            }
            let new_media = cur_fp.inline_images.saturating_sub(prev.inline_images);
            let media_changed = prev.media_set_hash != cur_fp.media_set_hash;
            (diff_idx.is_some(), diff_idx, hdr_diff, new_media, media_changed)
        }
        None => (false, None, false, cur_fp.inline_images, cur_fp.media_set_hash.is_some()),
    };
    let served_by_changed = match (prev_served_by, cur_served_by) {
        (Some(a), Some(b)) => a != b,
        _ => false,
    };
    let kv_miss_class = classify_kv_miss(
        kv_thrash,
        compacted_before_turn,
        prev_fp.is_some(),
        usage.cached_tokens,
        usage.cached_tokens_reported,
        prefix_mutated,
        header_changed,
        media_set_changed,
        served_by_changed,
        prior_prompt_boundaries,
    )
    .map(str::to_string);

    TurnKvMetrics {
        prompt_tokens: usage.prompt_tokens,
        cached_tokens: usage.cached_tokens,
        kv_hit_pct,
        predicted_kv_hit_pct,
        compacted_before_turn,
        kv_thrash,
        prefix_mutated,
        first_diff_msg_idx,
        header_changed,
        header_sha256: Some(hex_prefix8(&cur_fp.header_hash)),
        msg_count: cur_fp.msg_hashes.len(),
        prior_prefix_sha256: cur_fp.prior_prefix_hash.as_ref().map(hex_prefix8),
        inline_images: cur_fp.inline_images,
        new_media_count,
        media_set_sha256: cur_fp.media_set_hash.as_ref().map(hex_prefix8),
        served_by: cur_served_by.map(str::to_string),
        compaction_wall_ms: turn_compaction.map(|(ms, _)| ms),
        compaction_stage: turn_compaction.map(|(_, st)| st.to_string()),
        kv_miss_class,
        request_effort: Some(cur_fp.request_effort.clone()),
        request_max_tokens: Some(cur_fp.request_max_tokens),
    }
}

/// Tracks latest `(turn, label)` metadata for full-frame PNG attachments currently surviving
/// in `messages`, reconciled directly against `ChatMessage` parts.
#[derive(Debug, Default)]
struct LivePngHistory {
    meta: HashMap<String, (u64, String)>,
}

impl LivePngHistory {
    fn clear(&mut self) {
        self.meta.clear();
    }

    fn record_attached(&mut self, sha256: String, turn: u64, label: String) {
        self.meta.insert(sha256, (turn, label));
    }

    /// Reconcile strictly against surviving full-frame `ContentPart::ImagePng` parts in `messages`,
    /// mirroring `alex_llm::collect_media_slots` (skipping `#zoom(` crops).
    fn reconcile(&mut self, messages: &[ChatMessage]) {
        let mut surviving: HashSet<&str> = HashSet::new();
        for msg in messages {
            if let ChatMessage::User { parts } = msg {
                for (part_idx, part) in parts.iter().enumerate() {
                    let is_zoom_label = part_idx > 0
                        && matches!(&parts[part_idx - 1], ContentPart::Text(t) if t.contains("#zoom("));
                    if !is_zoom_label
                        && let ContentPart::ImagePng { sha256, .. } = part
                    {
                        surviving.insert(sha256.as_str());
                    }
                }
            }
        }
        self.meta.retain(|sha, _| surviving.contains(sha.as_str()));
    }
}

fn png_data_url_bytes(png: &StoredPng) -> usize {
    "data:image/png;base64,".len() + png.raw_png.len().div_ceil(3) * 4
}

/// Build the append-only user message attaching `pending_pngs`, deduplicating a full-frame PNG
/// ONLY when exact simulation of `alex_llm::prune_oldest_media_for_budget` confirms its target
/// SHA both remains inside the newest `MEDIA_BUDGET_KEEP_NEWEST_PNGS` distinct full-frame window
/// AND survives byte-budget eviction under `max_media_bytes`.
fn build_pending_png_message(
    pending_pngs: Vec<(String, StoredPng)>,
    turn: u64,
    after_last_edit: &str,
    existing_messages: &[ChatMessage],
    trailing_media: &[(String, ContentPart)],
    max_media_bytes: usize,
    live_pngs: &mut LivePngHistory,
) -> ChatMessage {
    live_pngs.reconcile(existing_messages);
    let mut emit_verbatim: Vec<bool> = Vec::with_capacity(pending_pngs.len());
    let mut seen_novel: HashSet<&str> = HashSet::new();
    for (label, png) in &pending_pngs {
        let is_zoom = label.contains("#zoom(");
        let already_live = live_pngs.meta.contains_key(&png.sha256);
        let must_emit = is_zoom || (!already_live && seen_novel.insert(png.sha256.as_str()));
        emit_verbatim.push(must_emit);
    }

    // Monotone fixed-point simulation (`false -> true` only, bounded by `pending_pngs.len()`):
    // models the complete turn tail (emitted `pending_pngs` + subsequent `trailing_media`,
    // including any normalized `ContentPart::ImagePng` from `pending_media`) so zero orphan
    // back-references can be emitted under either the distinct frame window or `max_media_bytes`.
    loop {
        let mut candidate_tail: Vec<(Option<&str>, usize, bool)> = pending_pngs
            .iter()
            .enumerate()
            .filter(|(i, _)| emit_verbatim[*i])
            .map(|(_, (label, png))| {
                let is_full_frame = !label.contains("#zoom(");
                (Some(png.sha256.as_str()), png_data_url_bytes(png), is_full_frame)
            })
            .collect();
        for (label, part) in trailing_media {
            match part {
                ContentPart::ImagePng { data_url, sha256, .. } => {
                    candidate_tail.push((
                        Some(sha256.as_str()),
                        data_url.len(),
                        !label.contains("#zoom("),
                    ));
                }
                ContentPart::ImageUrl { url, .. } => {
                    candidate_tail.push((None, url.len(), false));
                }
                ContentPart::InputAudio { data_base64, .. } => {
                    candidate_tail.push((None, data_base64.len(), false));
                }
                ContentPart::MediaFile { url_or_data, .. } => {
                    candidate_tail.push((None, url_or_data.len(), false));
                }
                ContentPart::Text(_) => {}
            }
        }
        let surviving = simulate_surviving_full_frame_png_shas(
            existing_messages,
            &candidate_tail,
            max_media_bytes,
            MEDIA_BUDGET_KEEP_NEWEST_PNGS,
        );
        let mut changed = false;
        for (i, (_, png)) in pending_pngs.iter().enumerate() {
            if !emit_verbatim[i] && !surviving.contains(&png.sha256) {
                emit_verbatim[i] = true;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let mut parts: Vec<ContentPart> = Vec::with_capacity(pending_pngs.len() * 2 + 1);
    parts.push(ContentPart::Text(REATTACH_BOUNDARY.to_string()));
    for (i, (label, png)) in pending_pngs.into_iter().enumerate() {
        let is_zoom = label.contains("#zoom(");
        let sha12 = &png.sha256[..png.sha256.len().min(12)];
        if !emit_verbatim[i]
            && let Some((prev_turn, prev_label)) = live_pngs.meta.get(&png.sha256)
        {
            parts.push(ContentPart::Text(format!(
                "Lossless PNG checkpoint `{label}` ({}x{}, turn={turn}, after_last_edit={after_last_edit}, sha256={sha12}) is byte-identical to previously attached image `{prev_label}` from turn={prev_turn}; duplicate image payload omitted.",
                png.width, png.height
            )));
        } else {
            parts.push(ContentPart::Text(format!(
                "Lossless native PNG checkpoint `{label}` ({}x{}, turn={turn}, after_last_edit={after_last_edit}, sha256={sha12} — zero WebP conversion):",
                png.width, png.height
            )));
            parts.push(ContentPart::from_png(&png));
            if !is_zoom {
                live_pngs.record_attached(png.sha256.clone(), turn, label);
            }
        }
    }
    ChatMessage::User { parts }
}

fn summarize_run_latency(
    turns: &[TurnLatency],
    usage: &TokenUsage,
    run_wall_ms: u64,
) -> (Option<u64>, Option<u64>, f64, f64, GatewayHeaders) {
    let ttft_ms = turns.first().and_then(|t| t.ttft_ms);
    let first_answer_ms = turns.iter().find_map(|t| t.first_answer_ms);
    let total_decode_ms: u64 = turns
        .iter()
        .map(|t| t.ttft_ms.map(|ttft| t.wall_ms.saturating_sub(ttft)).unwrap_or(0))
        .sum();
    let decode_tok_s = compute_tok_s(usage.completion_tokens, total_decode_ms);
    let effective_wall_ms = if turns.len() == 1 && turns[0].wall_ms > 0 { turns[0].wall_ms } else { run_wall_ms };
    let e2e_tok_s = compute_tok_s(usage.completion_tokens, effective_wall_ms);
    let gateway_headers = turns
        .iter()
        .rev()
        .find(|t| !t.gateway_headers.is_empty())
        .map(|t| t.gateway_headers.clone())
        .unwrap_or_default();
    (ttft_ms, first_answer_ms, decode_tok_s, e2e_tok_s, gateway_headers)
}

/// Live in-flight turn snapshot shared with interactive callers (e.g. `tui_session`) so
/// `Ctrl+C` cancellation can preserve the user prompt, completed tool results, and any streamed
/// partial assistant output instead of rolling back to pre-submit history.
#[derive(Debug, Default)]
pub(crate) struct TurnProgress {
    pub messages: Vec<ChatMessage>,
    pub known_input_tokens: u64,
    pub partial_content: String,
    pub pending_tool_results: Vec<ChatMessage>,
}

impl TurnProgress {
    pub(crate) fn new(messages: Vec<ChatMessage>, known_input_tokens: u64) -> Self {
        Self {
            messages,
            known_input_tokens,
            partial_content: String::new(),
            pending_tool_results: Vec::new(),
        }
    }

    pub(crate) fn sync_messages(
        slot: &Option<Arc<std::sync::Mutex<Self>>>,
        messages: &[ChatMessage],
        known_input_tokens: u64,
    ) {
        if let Some(lock) = slot {
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            st.messages.clear();
            st.messages.extend_from_slice(messages);
            st.known_input_tokens = known_input_tokens;
            st.partial_content.clear();
            st.pending_tool_results.clear();
        }
    }

    pub(crate) fn push_partial_content(slot: &Option<Arc<std::sync::Mutex<Self>>>, chunk: &str) {
        if let Some(lock) = slot {
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            st.partial_content.push_str(chunk);
        }
    }

    pub(crate) fn clear_partial_content(slot: &Option<Arc<std::sync::Mutex<Self>>>) {
        if let Some(lock) = slot {
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            st.partial_content.clear();
        }
    }

    pub(crate) fn record_pending_tool_result(
        slot: &Option<Arc<std::sync::Mutex<Self>>>,
        msg: ChatMessage,
    ) {
        if let Some(lock) = slot {
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            st.pending_tool_results.push(msg);
        }
    }
}

pub(crate) struct LoopOpts {
    pub system_prompt: String,
    pub user_prompt: String,
    pub raw_task_prompt: String,
    pub enable_tools: bool,
    pub allow_subagents: bool,
    /// When true, include `task` in the declared tool list even in workers so parent and
    /// all workers share 100% byte-identical tool schemas in RadixAttention (Lab Job 37 P1-2);
    /// runtime execution still guards `task`/`spawn_agent` strictly via `allow_subagents`.
    pub shared_tool_schema: bool,
    /// When true, include the 3 static KV-preserving plugin/MCP meta-tools (`unlock_plugin`,
    /// `tool_search`, `tool_call`) in `tools[]`. Fixed at session start so `tools[]` never mutates.
    pub include_capabilities: bool,
    /// Non-blocking verification reminder when workspace files were edited without a subsequent passing bash check (P1-5).
    pub verify_after_edit: bool,
    pub gate: GateConfig,
    pub verifier: VerifierConfig,
    pub max_turns: u64,
    /// When `true` (`--max-turns 0`), runs flexibly up to `FLEXIBLE_MAX_TURNS_CEILING` while guarding pure infinite fail loops.
    pub flexible_turns: bool,
    pub max_parallel: usize,
    pub fast: bool,
    pub alex_role: &'static str,
    pub parent_session_id: Option<String>,
    /// Disposable single-window worker budget: `Some((soft_tokens, hard_window))` disables compaction completely,
    /// sends one wrap-up notice at `soft_tokens`, and exits cleanly as `worker_window_exhausted` at `hard_window`.
    pub single_window_budget: Option<(u64, u32)>,
    pub task_types: Arc<TaskTypeRegistry>,
    pub workflows: Arc<WorkflowRegistry>,
    pub agent_label: String,
    pub view: LiveView,
    pub sem: Arc<Semaphore>,
    pub run_id: String,
    /// Stable session identifier sent via `X-Alex-Session-ID` (+ `X-Session-ID`) for KV replica affinity.
    pub session_id: String,
    /// Optional interactive TUI submission ID used exclusively to fence late TUI events across
    /// cancel -> resubmit boundaries without perturbing the stable gateway `session_id`.
    pub tui_run_id: Option<String>,
    /// Logical task ID for subagent workers (distinct from per-instance `run_id`) so JSONL and
    /// TUI progress events preserve the same logical `id` as `subagent_start` / `subagent_end`.
    pub worker_logical_id: Option<String>,
    pub workspace: PathBuf,
    /// Optional live turn-progress recorder for interactive cancellation recovery (TUI).
    pub turn_progress: Option<Arc<std::sync::Mutex<TurnProgress>>>,
    /// Resolved multi-role routing policy shared by parent, workers, and verifier.
    pub role_policy: Arc<RolePolicy>,
    /// Optional explicit proactive compaction ceiling (`--compact-at-tokens`).
    pub compact_at_tokens: Option<u64>,
    /// Optional proactive inline media request-body byte budget (`None` -> 10 MiB default).
    pub max_media_request_bytes: Option<usize>,
    /// Optional interactive user steering queue `(raw_user_text, assembled_prompt)` populated
    /// during automatic mid-turn compaction (`codex-rs` #66531) and drained right before the next LLM call.
    #[allow(clippy::type_complexity)]
    pub steering_queue: Option<Arc<std::sync::Mutex<VecDeque<(String, String)>>>>,
}

/// Streaming lifecycle events emitted by Core `run_existing_messages_loop` so frontends
/// (CLI/TUI, `alex-serve`, MCP, workflows) share ONE execution loop without duplicating it.
#[derive(Debug, Clone)]
pub enum LoopStreamEvent {
    ReasoningDelta {
        turn: u64,
        delta: String,
    },
    ContentDelta {
        turn: u64,
        delta: String,
    },
    RetryIncident {
        turn: u64,
        exhausted: bool,
        delay_ms: u64,
        status: Option<u16>,
    },
    Compaction {
        turn: u64,
        zone: String,
        stage: String,
        before_tokens: u64,
        after_tokens: u64,
        wall_ms: u64,
    },
    TurnCompleted {
        turn: u64,
        wall_ms: u64,
        ttft_ms: Option<u64>,
        decode_tok_s: f64,
        usage: TokenUsage,
        kv_hit_pct: Option<f64>,
        content: String,
        reasoning: Option<String>,
        tool_call_count: usize,
        finish_reason: Option<String>,
        http_status: Option<u16>,
    },
    ToolStarted {
        turn: u64,
        call_id: String,
        name: String,
        arguments: String,
    },
    ToolFinished {
        turn: u64,
        call_id: String,
        name: String,
        arguments: String,
        ok: bool,
        duration_ms: u64,
        output: String,
        error_class: Option<String>,
    },
    ChildEvent {
        turn: u64,
        child_id: String,
        label: String,
        kind: String,
        status: String,
        detail: Option<Value>,
    },
    LlmError {
        turn: u64,
        status: String,
        error: String,
        http_status: Option<u16>,
    },
}

/// Optional host-supplied tool execution interceptor (e.g., `self_diagnose` or mounted plugins
/// in `alex-serve`). Return `Some(outcome)` to handle the call, or `None` to fall back to
/// Core's built-in `ToolContext` / `task` subagent execution.
pub type ToolExecutorHook = Arc<
    dyn Fn(String, String) -> Pin<Box<dyn Future<Output = Option<ToolOutcome>> + Send>>
        + Send
        + Sync,
>;

/// Configuration for `run_existing_messages_loop` — drives Core's append-only agent loop
/// directly on an existing `messages` vector (Eternal Session, TUI, `alex-serve`, plugins).
pub struct ExistingLoopOpts {
    pub workspace: PathBuf,
    pub run_id: String,
    pub session_id: String,
    pub turn_id: Option<String>,
    pub enable_tools: bool,
    pub allow_subagents: bool,
    pub include_capabilities: bool,
    pub max_turns: u64,
    pub max_parallel: usize,
    pub fast: bool,
    pub verify_after_edit: bool,
    /// Optional explicit tool-set override for scope gating (e.g., EndUser vs Owner in `alex-serve`).
    pub tools_override: Option<Vec<ToolDef>>,
    /// Optional host tool interceptor (returns `Some(outcome)` if handled, `None` for Core default).
    pub tool_executor: Option<ToolExecutorHook>,
    /// Optional cooperative cancellation signal (`true` = cancel in-flight LLM stream & tool calls).
    pub cancel_rx: Option<watch::Receiver<bool>>,
    /// Optional live streaming callback for deltas, tools, compactions, and turn metrics.
    pub on_event: Option<Arc<dyn Fn(LoopStreamEvent) + Send + Sync>>,
    /// Optional structured `EventSink` (`alex.event.v1`) for durable JSONL / SQLite capture.
    pub event_sink: Option<Arc<dyn EventSink>>,
    /// Enable automatic MCP multimodal vision pass-through (`image` / `image_url` / `audio` blocks
    /// returned in tool JSON outputs are extracted to inline `ContentPart` attachments).
    pub mcp_vision_passthrough: bool,
    /// Optional explicit session log; if `None`, runs without creating session JSONL files on disk.
    pub session_log: Option<SessionLog>,
    /// Optional logical path string passed to compaction summaries when `session_log` is `None`.
    pub ephemeral_log_path: Option<PathBuf>,
    /// Optional pre-discovered registries; if `None`, Core discovers them from `workspace`.
    pub task_types: Option<Arc<TaskTypeRegistry>>,
    pub workflows: Option<Arc<WorkflowRegistry>>,
}

/// Public summary returned by `run_existing_messages_loop`.
#[derive(Debug, Clone)]
pub struct ExistingLoopOutcome {
    pub status: String,
    pub turns: u64,
    pub final_answer: String,
    pub final_reasoning: Option<String>,
    pub usage: TokenUsage,
    pub effective_context_window: u32,
    pub last_ttft_ms: Option<u64>,
    pub last_decode_tok_s: f64,
    pub observed_http_status: Option<u16>,
    pub observed_retries: u32,
    pub error_detail: Option<String>,
    pub cancelled: bool,
}

const MAX_MCP_VISION_ATTACHMENTS_PER_CALL: usize = 8;
const MAX_MCP_VISION_B64_CHARS: usize = 16 * 1024 * 1024;

/// Pitstop #6 helper: extract inline multimodal attachments (`image`, `image_url`, `audio`)
/// from MCP JSON tool outputs (`content: [...]` or `result.content: [...]`) into native
/// `ContentPart` values, replacing raw base64 blobs in the returned text with compact
/// placeholders so the VLM sees the image natively without bloating text context.
pub fn extract_mcp_vision_attachments(
    tool_name: &str,
    raw_output: &str,
) -> (String, Vec<(String, ContentPart)>) {
    let trimmed = raw_output.trim();
    if !(trimmed.starts_with('{') || trimmed.starts_with('[')) {
        return (raw_output.to_string(), Vec::new());
    }
    let Ok(mut root) = serde_json::from_str::<Value>(trimmed) else {
        return (raw_output.to_string(), Vec::new());
    };

    let mut extracted: Vec<(String, ContentPart)> = Vec::new();
    let content_arr = if let Some(arr) = root.get_mut("content").and_then(Value::as_array_mut) {
        Some(arr)
    } else {
        root.get_mut("result")
            .and_then(|r| r.get_mut("content"))
            .and_then(Value::as_array_mut)
    };

    if let Some(items) = content_arr {
        for item in items.iter_mut() {
            if extracted.len() >= MAX_MCP_VISION_ATTACHMENTS_PER_CALL {
                break;
            }
            let Some(obj) = item.as_object_mut() else {
                continue;
            };
            let kind = obj
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            match kind.as_str() {
                "image" => {
                    let mime = obj
                        .get("mimeType")
                        .or_else(|| obj.get("mime_type"))
                        .and_then(Value::as_str)
                        .unwrap_or("image/png")
                        .trim()
                        .to_string();
                    let data = obj
                        .get("data")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .unwrap_or("");
                    if mime.starts_with("image/")
                        && !data.is_empty()
                        && !data.starts_with('<')
                        && !data.starts_with('[')
                        && data.len() <= MAX_MCP_VISION_B64_CHARS
                    {
                        let idx = extracted.len() + 1;
                        let data_url = if data.starts_with("data:") {
                            data.to_string()
                        } else {
                            format!("data:{mime};base64,{data}")
                        };
                        let label = format!("mcp:{tool_name}#image-{idx}");
                        extracted.push((
                            label,
                            ContentPart::ImageUrl {
                                url: data_url,
                                detail: None,
                            },
                        ));
                        obj.insert(
                            "data".to_string(),
                            Value::String(format!(
                                "[attached inline as multimodal image #{idx} ({mime}, {} b64 chars)]",
                                data.len()
                            )),
                        );
                    }
                }
                "image_url" => {
                    let url_opt = obj
                        .get("image_url")
                        .and_then(|u| u.get("url"))
                        .and_then(Value::as_str)
                        .or_else(|| obj.get("url").and_then(Value::as_str))
                        .map(str::trim)
                        .map(str::to_string);
                    let detail = obj
                        .get("image_url")
                        .and_then(|u| u.get("detail"))
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    if let Some(url) = url_opt
                        && url.starts_with("data:image/")
                        && url.len() <= MAX_MCP_VISION_B64_CHARS
                    {
                        let idx = extracted.len() + 1;
                        let label = format!("mcp:{tool_name}#image-{idx}");
                        extracted.push((label, ContentPart::ImageUrl { url: url.clone(), detail }));
                        let note = format!(
                            "[attached inline as multimodal image #{idx} ({} chars)]",
                            url.len()
                        );
                        if let Some(iu) = obj.get_mut("image_url").and_then(Value::as_object_mut) {
                            iu.insert("url".to_string(), Value::String(note));
                        } else {
                            obj.insert("url".to_string(), Value::String(note));
                        }
                    }
                }
                "audio" => {
                    let mime = obj
                        .get("mimeType")
                        .or_else(|| obj.get("mime_type"))
                        .and_then(Value::as_str)
                        .unwrap_or("audio/wav")
                        .trim()
                        .to_ascii_lowercase();
                    let data = obj
                        .get("data")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .unwrap_or("");
                    let format = if mime.contains("wav") {
                        Some("wav")
                    } else if mime.contains("mp3") || mime.contains("mpeg") {
                        Some("mp3")
                    } else {
                        None
                    };
                    if let Some(fmt) = format
                        && !data.is_empty()
                        && data.len() <= MAX_MCP_VISION_B64_CHARS
                    {
                        let idx = extracted.len() + 1;
                        let label = format!("mcp:{tool_name}#audio-{idx}");
                        extracted.push((
                            label,
                            ContentPart::InputAudio {
                                format: fmt.to_string(),
                                data_base64: data.to_string(),
                            },
                        ));
                        obj.insert(
                            "data".to_string(),
                            Value::String(format!(
                                "[attached inline as multimodal audio #{idx} ({mime}, {} b64 chars)]",
                                data.len()
                            )),
                        );
                    }
                }
                _ => {}
            }
        }
    }

    if extracted.is_empty() {
        (raw_output.to_string(), Vec::new())
    } else {
        let compacted = serde_json::to_string(&root).unwrap_or_else(|_| raw_output.to_string());
        (compacted, extracted)
    }
}

fn strip_matching_quotes(s: &str) -> &str {
    let bytes = s.as_bytes();
    if bytes.len() >= 2
        && ((bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\''))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn is_valid_xml_tool_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 160
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'/'))
}

fn is_valid_xml_param_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 128
        && !key.bytes().any(|b| b.is_ascii_whitespace() || b == b'<' || b == b'>')
}

fn coerce_xml_param_value(raw: &str) -> Value {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Value::String(String::new());
    }
    let candidate_typed = matches!(trimmed, "true" | "false" | "null")
        || trimmed.starts_with('{')
        || trimmed.starts_with('[')
        || trimmed
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_digit() || *b == b'-');
    if candidate_typed
        && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
        && matches!(
            parsed,
            Value::Object(_) | Value::Array(_) | Value::Bool(_) | Value::Number(_) | Value::Null
        )
    {
        return parsed;
    }
    Value::String(trimmed.to_string())
}

/// Pure-Rust, fail-closed parser that recovers Qwen XML `<tool_call>` blocks leaked into plain
/// assistant text (e.g. immediately after `tool_search` returns paired MCP schemas).
///
/// - If `NAME` directly matches an active tool in `active_tools`, emits a direct `ToolCall`.
/// - If `NAME` is NOT directly in `active_tools` and `"tool_call"` IS in `active_tools`, wraps
///   into `tool_call` with `{"name": NAME, "arguments": {...}}`.
/// - Fails closed on malformed/unclosed XML or when neither `NAME` nor `"tool_call"` is active.
pub fn recover_leaked_xml_tool_calls(content: &str, active_tools: &[ToolDef]) -> Vec<ToolCall> {
    if active_tools.is_empty() || !content.contains("<tool_call>") {
        return Vec::new();
    }
    let has_tool_call_proxy = active_tools.iter().any(|t| t.name == "tool_call");
    let mut recovered = Vec::new();
    let mut rest = content;

    while let Some(open_idx) = rest.find("<tool_call>") {
        let after_open = &rest[open_idx + "<tool_call>".len()..];
        let Some(close_idx) = after_open.find("</tool_call>") else {
            break;
        };
        let block = &after_open[..close_idx];
        rest = &after_open[close_idx + "</tool_call>".len()..];

        let Some(fn_open_idx) = block.find("<function=") else {
            continue;
        };
        let after_fn_eq = &block[fn_open_idx + "<function=".len()..];
        let Some(fn_gt_idx) = after_fn_eq.find('>') else {
            continue;
        };
        let normalized_name = strip_matching_quotes(after_fn_eq[..fn_gt_idx].trim());
        if !is_valid_xml_tool_name(normalized_name) {
            continue;
        }
        let after_fn_header = &after_fn_eq[fn_gt_idx + 1..];
        let Some(fn_close_idx) = after_fn_header.find("</function>") else {
            continue;
        };
        let mut fn_body = &after_fn_header[..fn_close_idx];

        let mut args_map = serde_json::Map::new();
        let mut params_valid = true;
        while let Some(p_open_idx) = fn_body.find("<parameter=") {
            let after_p_eq = &fn_body[p_open_idx + "<parameter=".len()..];
            let Some(p_gt_idx) = after_p_eq.find('>') else {
                params_valid = false;
                break;
            };
            let key = strip_matching_quotes(after_p_eq[..p_gt_idx].trim());
            if !is_valid_xml_param_key(key) {
                params_valid = false;
                break;
            }
            let after_p_header = &after_p_eq[p_gt_idx + 1..];
            let Some(p_close_idx) = after_p_header.find("</parameter>") else {
                params_valid = false;
                break;
            };
            let raw_val = &after_p_header[..p_close_idx];
            args_map.insert(key.to_string(), coerce_xml_param_value(raw_val));
            fn_body = &after_p_header[p_close_idx + "</parameter>".len()..];
        }
        if !params_valid {
            continue;
        }

        let json_args = Value::Object(args_map);
        let idx = recovered.len();
        if active_tools.iter().any(|t| t.name == normalized_name) {
            recovered.push(ToolCall {
                id: format!("xml_rec_{idx}"),
                name: normalized_name.to_string(),
                arguments: json_args.to_string(),
            });
        } else if has_tool_call_proxy {
            recovered.push(ToolCall {
                id: format!("xml_rec_{idx}"),
                name: "tool_call".to_string(),
                arguments: json!({
                    "name": normalized_name,
                    "arguments": json_args,
                })
                .to_string(),
            });
        }
    }

    recovered
}

/// Remove well-formed `<tool_call>...</tool_call>` blocks from assistant text after XML recovery
/// so the persisted `ChatMessage::Assistant` carries clean prose paired with structured `ToolCall`s.
pub fn strip_leaked_xml_tool_calls(content: &str) -> String {
    if !content.contains("<tool_call>") {
        return content.to_string();
    }
    let mut out = String::with_capacity(content.len());
    let mut rest = content;
    while let Some(open_idx) = rest.find("<tool_call>") {
        out.push_str(&rest[..open_idx]);
        let after_open = &rest[open_idx + "<tool_call>".len()..];
        let Some(close_idx) = after_open.find("</tool_call>") else {
            out.push_str(&rest[open_idx..]);
            return out.trim().to_string();
        };
        rest = &after_open[close_idx + "</tool_call>".len()..];
    }
    out.push_str(rest);
    out.trim().to_string()
}

/// Discover Core skills, task types, workflows, and paired capability indices for a workspace
/// so `alex-serve` Owner turns share exact parity with `alex run` / TUI.
pub fn discover_owner_capabilities_index(
    workspace: &Path,
    enable_tools: bool,
    enable_subagents: bool,
) -> (Arc<TaskTypeRegistry>, Arc<WorkflowRegistry>, Option<String>, bool) {
    let task_types = Arc::new(TaskTypeRegistry::discover(workspace));
    let workflows = Arc::new(WorkflowRegistry::discover(workspace));
    let skills = SkillRegistry::discover(workspace);
    let mut extra_indices = Vec::new();
    if enable_tools
        && let Some(skills_idx) = skills.format_available_index()
    {
        extra_indices.push(skills_idx);
    }
    if enable_tools && enable_subagents {
        if let Some(idx) = task_types.format_available_index() {
            extra_indices.push(idx);
        }
        if let Some(wf_idx) = workflows.format_available_index() {
            extra_indices.push(wf_idx);
        }
    }
    let cache_path = mcp_catalog_cache_path();
    let servers_path = mcp_servers_file_path();
    let plugins_locked = alex_agentd::auth::is_plugins_locked();
    let include_capabilities = enable_tools
        && (has_paired_mcp_servers(&cache_path, &servers_path)
            || (!plugins_locked
                && (resolve_plugin_binary("mcp").is_some()
                    || std::env::var("ALEX_ENABLE_PLUGINS")
                        .ok()
                        .is_some_and(|v| {
                            matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
                        }))));
    if include_capabilities
        && let Some(cap_idx) = format_available_capabilities_index_with_servers(
            &plugins_dir(),
            &cache_path,
            Some(&servers_path),
            plugins_locked,
        )
    {
        extra_indices.push(cap_idx);
    }
    let combined = if extra_indices.is_empty() {
        None
    } else {
        Some(extra_indices.join("\n\n"))
    };
    (task_types, workflows, combined, include_capabilities)
}

/// Run Core's append-only agent loop directly against an existing `messages` vector.
///
/// Used by `alex-serve` (and any future frontend/plugin) so every surface runs the exact
/// same Core engine with Radix KV compaction, cancellation, streaming callbacks, `EventSink`,
/// scope-gated tool overrides, and MCP multimodal vision pass-through.
pub async fn run_existing_messages_loop(
    client: &AlexLlmClient,
    tool_ctx: Arc<ToolContext>,
    opts: ExistingLoopOpts,
    messages: &mut Vec<ChatMessage>,
    known_input_tokens: &mut u64,
) -> Result<ExistingLoopOutcome> {
    let task_types = opts
        .task_types
        .unwrap_or_else(|| Arc::new(TaskTypeRegistry::discover(&opts.workspace)));
    let workflows = opts
        .workflows
        .unwrap_or_else(|| Arc::new(WorkflowRegistry::discover(&opts.workspace)));
    let max_parallel = clamp_parallel_for_model(&client.config.model, opts.max_parallel.max(1));
    let sem = Arc::new(Semaphore::new(max_parallel));
    let loop_log = match opts.session_log {
        Some(sl) => LoopLog::File(sl),
        None => LoopLog::Ephemeral(
            opts.ephemeral_log_path
                .unwrap_or_else(|| opts.workspace.join(".alex-ephemeral.jsonl")),
        ),
    };
    let loop_opts = LoopOpts {
        system_prompt: String::new(),
        user_prompt: String::new(),
        raw_task_prompt: String::new(),
        enable_tools: opts.enable_tools,
        allow_subagents: opts.enable_tools && opts.allow_subagents,
        shared_tool_schema: opts.enable_tools && opts.allow_subagents,
        include_capabilities: opts.include_capabilities,
        verify_after_edit: opts.verify_after_edit,
        gate: GateConfig::for_run(false, false, None, false),
        verifier: VerifierConfig::for_visual_qc(false, true),
        max_turns: opts.max_turns.max(1),
        flexible_turns: false,
        max_parallel,
        fast: opts.fast,
        alex_role: "orchestrator",
        parent_session_id: None,
        single_window_budget: None,
        task_types,
        workflows,
        agent_label: "orchestrator".to_string(),
        view: LiveView::new(ViewMode::Quiet),
        sem,
        run_id: opts.run_id,
        session_id: opts.session_id,
        tui_run_id: None,
        worker_logical_id: None,
        workspace: opts.workspace,
        turn_progress: None,
        // Host callers (e.g. `alex-serve`) keep the legacy single-endpoint routing policy and
        // the default proactive compaction / media byte budgets.
        role_policy: Arc::new(RolePolicy::default()),
        compact_at_tokens: None,
        max_media_request_bytes: None,
        steering_queue: None,
    };
    let hooks = LoopHooks {
        turn_id: opts.turn_id,
        tools_override: opts.tools_override,
        tool_executor: opts.tool_executor,
        cancel_rx: opts.cancel_rx,
        on_event: opts.on_event,
        event_sink: opts.event_sink,
        mcp_vision_passthrough: opts.mcp_vision_passthrough,
    };
    let out = run_loop_on_messages_inner(
        client,
        tool_ctx,
        loop_log,
        loop_opts,
        hooks,
        messages,
        known_input_tokens,
    )
    .await?;
    Ok(ExistingLoopOutcome {
        status: out.status,
        turns: out.turns,
        final_answer: out.final_answer,
        final_reasoning: out.final_reasoning,
        usage: out.usage,
        effective_context_window: out.effective_context_window,
        last_ttft_ms: out.last_ttft_ms,
        last_decode_tok_s: out.last_decode_tok_s,
        observed_http_status: out.observed_http_status,
        observed_retries: out.observed_retries,
        error_detail: out.error_detail,
        cancelled: out.cancelled,
    })
}

#[derive(Clone)]
enum LoopLog {
    File(SessionLog),
    Ephemeral(PathBuf),
}

impl LoopLog {
    fn path(&self) -> &Path {
        match self {
            Self::File(sl) => sl.path(),
            Self::Ephemeral(p) => p.as_path(),
        }
    }

    fn write_record(&self, val: &Value) {
        if let Self::File(sl) = self {
            sl.write_record(val);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_compaction(
        &self,
        turn: u64,
        zone: &str,
        stage: &str,
        before_tokens: u64,
        after_tokens: u64,
        before_msgs: usize,
        after_msgs: usize,
        wall_ms: u64,
    ) {
        if let Self::File(sl) = self {
            sl.record_compaction(
                turn,
                zone,
                stage,
                before_tokens,
                after_tokens,
                before_msgs,
                after_msgs,
                wall_ms,
            );
        }
    }

    fn record_retry_incident(
        &self,
        run_id: &str,
        turn: u64,
        inc: &alex_agentd::alex_llm::RetryIncident,
    ) {
        if let Self::File(sl) = self {
            sl.record_retry_incident(run_id, turn, inc);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_assistant_turn(
        &self,
        turn: u64,
        content: &str,
        reasoning_content: Option<&str>,
        tool_calls: &[ToolCall],
        usage: &TokenUsage,
        timing: &alex_agentd::alex_llm::TurnTiming,
        kv: &TurnKvMetrics,
        finish_reason: Option<&str>,
    ) {
        if let Self::File(sl) = self {
            sl.record_assistant_turn(
                turn,
                content,
                reasoning_content,
                tool_calls,
                usage,
                timing,
                kv,
                finish_reason,
            );
        }
    }

    fn record_visual_qc(
        &self,
        turn: u64,
        passed: bool,
        detail: &str,
        gate_checked: bool,
        pngs_inspected: u64,
    ) {
        if let Self::File(sl) = self {
            sl.record_visual_qc(turn, passed, detail, gate_checked, pngs_inspected);
        }
    }

    fn record_task_bench(&self, turn: u64, rec: &TaskBenchRecord) {
        if let Self::File(sl) = self {
            sl.record_task_bench(turn, rec);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_tool_result(
        &self,
        turn: u64,
        call_id: &str,
        name: &str,
        ok: bool,
        output_bytes: usize,
        wall_ms: u64,
        exit_code: Option<i32>,
        timed_out: bool,
        png_sha: Option<&str>,
        match_kind: Option<&str>,
        error_class: Option<&str>,
        preview: Option<&str>,
    ) {
        if let Self::File(sl) = self {
            sl.record_tool_result(
                turn,
                call_id,
                name,
                ok,
                output_bytes,
                wall_ms,
                exit_code,
                timed_out,
                png_sha,
                match_kind,
                error_class,
                preview,
            );
        }
    }

    fn as_session_log_or_temp(&self, workspace: &Path, run_id: &str) -> Result<SessionLog> {
        match self {
            Self::File(sl) => Ok(sl.clone()),
            Self::Ephemeral(_) => {
                let tmp_root = std::env::temp_dir().join("alex-ephemeral-subagents");
                SessionLog::open_parent(&tmp_root, workspace, run_id)
            }
        }
    }
}

#[derive(Default)]
struct LoopHooks {
    turn_id: Option<String>,
    tools_override: Option<Vec<ToolDef>>,
    tool_executor: Option<ToolExecutorHook>,
    cancel_rx: Option<watch::Receiver<bool>>,
    on_event: Option<Arc<dyn Fn(LoopStreamEvent) + Send + Sync>>,
    event_sink: Option<Arc<dyn EventSink>>,
    mcp_vision_passthrough: bool,
}

impl LoopHooks {
    fn is_cancelled(&self) -> bool {
        self.cancel_rx.as_ref().is_some_and(|rx| *rx.borrow())
    }

    fn emit_stream(&self, ev: LoopStreamEvent) {
        if let Some(cb) = &self.on_event {
            cb(ev);
        }
    }

    fn emit_sink(&self, session_id: &str, payload: EventPayload) {
        if let Some(sink) = &self.event_sink {
            let mut rec = EventRecord::new(session_id, payload)
                .with_provenance(EventProvenance::User);
            if let Some(tid) = &self.turn_id {
                rec = rec.with_turn_id(tid.clone());
            }
            let _ = sink.emit(&rec);
        }
    }
}

async fn wait_optional_cancel(cancel_rx: &mut Option<watch::Receiver<bool>>) {
    match cancel_rx {
        Some(rx) => {
            if *rx.borrow() {
                return;
            }
            while rx.changed().await.is_ok() {
                if *rx.borrow() {
                    return;
                }
            }
            // Sender dropped without sending true: stay pending so normal completion continues.
            std::future::pending::<()>().await;
        }
        None => std::future::pending::<()>().await,
    }
}

fn http_status_from_llm_error(err: &anyhow::Error) -> Option<u16> {
    match err.downcast_ref::<LlmError>() {
        Some(LlmError::MediaBadRequest { status, .. }) => Some(*status),
        Some(LlmError::Transient { status, .. }) => *status,
        Some(LlmError::Fatal { status, .. }) => *status,
        Some(LlmError::ContextOverflow(_)) => Some(400),
        Some(LlmError::StreamIncomplete { .. }) | None => None,
    }
}

#[allow(dead_code)]
pub(crate) struct LoopOutcome {
    pub status: String,
    pub turns: u64,
    pub peak_context_tokens: u64,
    pub final_answer: String,
    pub final_reasoning: Option<String>,
    pub usage: TokenUsage,
    pub orch: OrchestrationStats,
    pub edit_stats: EditStats,
    pub time_breakdown: TimeBreakdown,
    pub incident_stats: IncidentStats,
    pub recovery_stats: RecoveryStats,
    pub tool_stats: BTreeMap<String, ToolExecStats>,
    pub task_bench: Vec<TaskBenchRecord>,
    pub economics: EconomicsLedger,
    pub kv_thrash_turns: u64,
    pub visual_qc_passed: bool,
    pub gate_checked: bool,
    pub gate_blocks: u64,
    pub transport_retries: u64,
    pub media_degraded: bool,
    pub turn_retries: TurnRetryStats,
    pub verifier_calls: u64,
    pub verifier_rejects: u64,
    pub verifier_status: String,
    pub verifier_last_reason: Option<String>,
    pub verifier_history: Vec<VerifierRound>,
    pub verifier_prefill_tokens: u64,
    pub delegation_latched_off: bool,
    pub pngs_inspected: u64,
    pub turn_latencies: Vec<TurnLatency>,
    pub mutated_files: Vec<String>,
    pub recent_tool_outcomes: Vec<String>,
    pub effective_context_window: u32,
    pub last_ttft_ms: Option<u64>,
    pub last_decode_tok_s: f64,
    pub observed_http_status: Option<u16>,
    pub observed_retries: u32,
    pub error_detail: Option<String>,
    pub cancelled: bool,
}

fn run_loop<'a>(
    client: &'a AlexLlmClient,
    tool_ctx: Arc<ToolContext>,
    log: SessionLog,
    opts: LoopOpts,
) -> Pin<Box<dyn Future<Output = Result<LoopOutcome>> + Send + 'a>> {
    Box::pin(async move {
        // Append-only message vector for maximum prefix-cache reuse on llm.automagik.si / SGLang / Strata.
        let mut messages: Vec<ChatMessage> = Vec::new();
        if !opts.system_prompt.trim().is_empty() {
            messages.push(ChatMessage::System(opts.system_prompt.clone()));
        }
        messages.push(ChatMessage::user_text(opts.user_prompt.clone()));
        let mut known_input_tokens: u64 = 0;
        run_loop_on_messages(client, tool_ctx, log, opts, &mut messages, &mut known_input_tokens).await
    })
}

pub(crate) fn run_loop_on_messages<'a>(
    client: &'a AlexLlmClient,
    tool_ctx: Arc<ToolContext>,
    log: SessionLog,
    opts: LoopOpts,
    messages: &'a mut Vec<ChatMessage>,
    known_input_tokens: &'a mut u64,
) -> Pin<Box<dyn Future<Output = Result<LoopOutcome>> + Send + 'a>> {
    run_loop_on_messages_inner(
        client,
        tool_ctx,
        LoopLog::File(log),
        opts,
        LoopHooks {
            mcp_vision_passthrough: true,
            ..LoopHooks::default()
        },
        messages,
        known_input_tokens,
    )
}

fn run_loop_on_messages_inner<'a>(
    client: &'a AlexLlmClient,
    tool_ctx: Arc<ToolContext>,
    log: LoopLog,
    opts: LoopOpts,
    mut hooks: LoopHooks,
    messages: &'a mut Vec<ChatMessage>,
    known_input_tokens: &'a mut u64,
) -> Pin<Box<dyn Future<Output = Result<LoopOutcome>> + Send + 'a>> {
    Box::pin(async move {
    let tools = if let Some(override_tools) = hooks.tools_override.take() {
        override_tools
    } else if opts.enable_tools {
        tool_definitions_with_capabilities(
            opts.allow_subagents || opts.shared_tool_schema,
            opts.include_capabilities,
        )
    } else {
        vec![]
    };

    let mut total_usage = TokenUsage::default();
    let mut orch = OrchestrationStats::default();
    let mut edit_stats = EditStats::default();
    let mut time_breakdown = TimeBreakdown::default();
    let mut incident_stats = IncidentStats::default();
    let mut recovery_stats = RecoveryStats::default();
    let mut tool_stats: BTreeMap<String, ToolExecStats> = BTreeMap::new();
    let mut task_bench: Vec<TaskBenchRecord> = Vec::new();
    let mut economics = EconomicsLedger::default();
    let mut active_op_tokens: BTreeMap<String, u64> = BTreeMap::new();
    let mut outage_budget_remaining = Duration::from_secs(DEFAULT_OUTAGE_BUDGET_SECS);
    let mut prev_prefix_fp: Option<PrefixFingerprint> = None;
    let mut prev_served_by: Option<String> = None;
    let mut prior_prompt_boundaries: Vec<u64> = Vec::new();
    let mut live_png_turns = LivePngHistory::default();
    let mut kv_thrash_turns: u64 = 0;
    let mut prev_prefix_tokens: Option<u64> = None;
    let mut peak_context_tokens: u64 = 0;
    let mut dynamic_recommended_workers: Option<usize> = None;
    let mut gate = GateState::new(&opts.workspace, opts.gate.clone());
    let mut verifier = VerifierState::new(opts.verifier.clone());
    let mut turn_guard = TurnGuardState::default();
    let otel = OtelExporter::from_env_for_gateway(&client.config.base_url, client.config.api_key.as_deref());

    // Optional RFC 0003 DataGuard + System-1 Lego Pipeline (0 B overhead when .alex/ config absent!).
    let mut dataguard = DataGuardSession::maybe_start(&opts.workspace).await?;
    let dg_session_id = opts.run_id.clone();
    let mut turn_tool_payloads: Vec<Value> = Vec::new();

    let mut verifier_task_prompt = opts.raw_task_prompt.clone();
    if let Some(dg) = dataguard.as_mut() {
        // Apply Inbound System-1 waves strictly to the latest User message (NEVER mutates H_0!).
        if let Some(ChatMessage::User { parts }) = messages.last_mut() {
            let mut combined_user_text = String::new();
            for p in parts.iter() {
                if let ContentPart::Text(t) = p {
                    if !combined_user_text.is_empty() {
                        combined_user_text.push('\n');
                    }
                    combined_user_text.push_str(t);
                }
            }
            if !combined_user_text.is_empty() {
                let in_resp = dg.inbound(&dg_session_id, &combined_user_text, None).await;
                match in_resp {
                    Ok(alex_protocol::dataguard::DataGuardRpcResponse::InboundResult {
                        action,
                        scrubbed_text,
                        safe_reply,
                        violation_code,
                        reason,
                        unlocked_tools,
                        disclosed_cards,
                        smart_hint,
                        tag_count,
                        wave_metrics,
                        enforcement_mode,
                        flagged,
                        would_action,
                        alarm_triggered,
                        alarm_channel,
                        ..
                    }) => {
                        log.write_record(&json!({
                            "type": "dataguard_inbound",
                            "ts_utc_ms": utc_ms(),
                            "action": action,
                            "violation_code": violation_code,
                            "tag_count": tag_count,
                            "unlocked_tools": unlocked_tools,
                            "wave_metrics": wave_metrics,
                            "enforcement_mode": enforcement_mode,
                            "flagged": flagged,
                            "would_action": would_action,
                            "alarm_triggered": alarm_triggered,
                            "alarm_channel": alarm_channel,
                        }));
                        if action != alex_protocol::dataguard::InboundAction::Allow {
                            let short_circuit = safe_reply.unwrap_or_else(|| {
                                format!(
                                    "Request stopped by DataGuard/System-1 ({}: {}).",
                                    violation_code.as_deref().unwrap_or("POLICY"),
                                    reason.as_deref().unwrap_or("blocked")
                                )
                            });
                            dg.close_session(&dg_session_id).await;
                            let status_str = match action {
                                alex_protocol::dataguard::InboundAction::Block => "dataguard_blocked",
                                alex_protocol::dataguard::InboundAction::Escalate => "dataguard_escalated",
                                alex_protocol::dataguard::InboundAction::Allow => "completed",
                            };
                            economics.finalize(&task_bench);
                            return Ok(LoopOutcome {
                                status: status_str.to_string(),
                                turns: 0,
                                peak_context_tokens: 0,
                                final_answer: short_circuit,
                                final_reasoning: None,
                                usage: total_usage,
                                orch,
                                edit_stats,
                                time_breakdown,
                                incident_stats,
                                recovery_stats,
                                tool_stats,
                                task_bench,
                                economics,
                                kv_thrash_turns: 0,
                                visual_qc_passed: false,
                                gate_checked: false,
                                gate_blocks: 0,
                                transport_retries: 0,
                                media_degraded: false,
                                turn_retries: turn_guard.stats,
                                verifier_calls: 0,
                                verifier_rejects: 0,
                                verifier_status: verifier.status,
                                verifier_last_reason: None,
                                verifier_history: Vec::new(),
                                verifier_prefill_tokens: 0,
                                pngs_inspected: 0,
                                turn_latencies: Vec::new(),
                                mutated_files: Vec::new(),
                                recent_tool_outcomes: Vec::new(),
                                delegation_latched_off: false,
                                effective_context_window: client.config.context_window,
                                last_ttft_ms: None,
                                last_decode_tok_s: 0.0,
                                observed_http_status: None,
                                observed_retries: 0,
                                error_detail: None,
                                cancelled: false,
                            });
                        }
                        verifier_task_prompt = strip_harness_context_prefixes(&scrubbed_text);
                        let mut final_user_text = scrubbed_text;
                        if let Some(tail) = alex_protocol::dataguard::format_turn_tail_injection(
                            &unlocked_tools,
                            &disclosed_cards,
                            smart_hint.as_deref(),
                        ) {
                            final_user_text = format!("{tail}\n\n{final_user_text}");
                        }
                        let mut replaced = false;
                        parts.retain_mut(|p| match p {
                            ContentPart::Text(t) => {
                                if !replaced {
                                    *t = final_user_text.clone();
                                    replaced = true;
                                    true
                                } else {
                                    false
                                }
                            }
                            _ => true,
                        });
                        TurnProgress::sync_messages(&opts.turn_progress, messages, *known_input_tokens);
                    }
                    Ok(alex_protocol::dataguard::DataGuardRpcResponse::Error { message, .. }) => {
                        if dg.fail_closed {
                            dg.close_session(&dg_session_id).await;
                            return Err(anyhow::anyhow!(
                                "DataGuard inbound error (fail_closed=true): {message}"
                            ));
                        }
                    }
                    Err(err) if dg.fail_closed => {
                        dg.close_session(&dg_session_id).await;
                        return Err(err.context("DataGuard inbound failed (fail_closed=true)"));
                    }
                    Err(_) => {}
                    _ => {}
                }
            }
        }
    }
    let mut last_seen_digest = gate.initial_digest.digest.clone();
    let mut last_png_digest: Option<String> = None;
    let mut last_clean_len = messages.len();
    let mut final_answer = String::new();
    let mut final_reasoning: Option<String> = None;
    let mut status = "completed".to_string();
    let mut turns = 0u64;
    let mut completed_llm_turns = 0u64;
    let mut turn_latencies: Vec<TurnLatency> = Vec::new();
    let mut effective_ctx_window = opts
        .single_window_budget
        .map(|(_, hard)| hard.min(client.config.context_window))
        .unwrap_or(client.config.context_window);
    let mut transport_retries: u64 = 0;
    let mut observed_http_status: Option<u16> = None;
    let mut observed_retries: u32 = 0;
    let mut error_detail: Option<String> = None;
    let mut cancelled = false;
    let mut last_ttft_ms: Option<u64> = None;
    let mut last_decode_tok_s: f64 = 0.0;
    let mut media_degraded = false;
    // P1-5 non-blocking verification, stuck-failure, and turn-budget trackers (append-only, never hard-stop).
    let mut unverified_edit_epoch: u64 = 0;
    let mut last_verified_epoch: u64 = 0;
    let mut last_reminded_epoch: u64 = 0;
    let mut verification_reminders_sent: u32 = 0;
    let mut delegation_latched_off = false;
    let mut last_rejected_digest: Option<String> = None;
    let mut last_fail_sig: Option<(String, u64, u64)> = None;
    let mut consecutive_fail_streak: u32 = 0;
    let mut budget_notice_sent = false;
    let mut worker_soft_notice_sent = false;
    let mut mutated_files: BTreeSet<String> = BTreeSet::new();
    let mut recent_tool_outcomes: VecDeque<String> = VecDeque::new();
    let mut xml_recovered_turns: u32 = 0;
    // Radix-Native Compaction state: live KV hit/pressure telemetry + background zero-stall pre-warm.
    let mut last_kv_hit_pct: Option<f64> = None;
    let mut last_kv_pressure: Option<f64> = None;
    let mut pending_prewarm: Option<tokio::task::JoinHandle<Option<PrewarmedCompaction>>> = None;

    'turns: for turn in 1..=opts.max_turns {
        if hooks.is_cancelled() {
            status = "cancelled".to_string();
            cancelled = true;
            break 'turns;
        }
        turns = turn;
        hooks.emit_sink(
            &opts.session_id,
            EventPayload::TurnStarted {
                model: client.config.model.clone(),
                thinking: Some(client.config.thinking.as_str().to_string()),
                step: turn,
            },
        );
        let mut compacted_before_turn = false;
        let mut turn_compaction: Option<(u64, String)> = None;
        let mut should_prewarm_this_turn = false;
        let mut prewarm_prefer_warm_fork = true;

        // Proactive inline media request-body byte budget BEFORE compaction & turn dispatch:
        // prunes ONLY oldest media/zoom crops while preserving newest full-frame PNGs so neither
        // warm-fork compaction nor the main LLM turn ever blows HTTP 400/413 body limits.
        let media_budget_bytes = opts
            .max_media_request_bytes
            .unwrap_or(DEFAULT_MAX_MEDIA_REQUEST_BYTES);
        let media_budget_report = prune_oldest_media_for_budget(
            messages,
            media_budget_bytes,
            MEDIA_BUDGET_KEEP_NEWEST_PNGS,
            "request media byte budget",
        );
        if media_budget_report.stubbed_count > 0 {
            if let Some(h) = pending_prewarm.take() {
                h.abort();
            }
            live_png_turns.reconcile(messages);
            *known_input_tokens = estimate_messages_tokens(messages, &tools);
            compacted_before_turn = true;
            prev_prefix_tokens = None;
            log.write_record(&json!({
                "type": "media_budget_pruned",
                "ts_utc_ms": utc_ms(),
                "turn": turn,
                "stubbed_images": media_budget_report.stubbed_count,
                "kept_images": media_budget_report.kept_images,
                "dropped_sha256s": media_budget_report.dropped_sha256s,
                "bytes_before": media_budget_report.bytes_before,
                "bytes_after": media_budget_report.bytes_after,
                "budget_bytes": media_budget_bytes,
            }));
            TurnProgress::sync_messages(&opts.turn_progress, messages, *known_input_tokens);
        }

        let est_before = estimate_messages_tokens(messages, &tools).max(*known_input_tokens);
        if let Some((soft_tokens, hard_window)) = opts.single_window_budget {
            // Disposable single-window worker contract: ZERO compaction!
            // Wrap up at `soft_tokens` (48K default) and exit cleanly at `hard_window` (64K).
            let hard_cutoff = (hard_window as u64).saturating_sub(CONTEXT_SAFETY_MARGIN);
            if est_before >= hard_cutoff {
                status = "worker_window_exhausted".to_string();
                let pct = compute_context_pct(est_before, hard_window);
                let files_list = if mutated_files.is_empty() {
                    "none".to_string()
                } else {
                    mutated_files.iter().cloned().collect::<Vec<_>>().join(", ")
                };
                final_answer = format!(
                    "Disposable task reached its single-window context limit ({est_before}/{hard_window} tokens, {pct:.0}%) without compaction. Files touched: {files_list}. Split remaining work into a fresh scoped task."
                );
                break;
            }
            if est_before >= soft_tokens && !worker_soft_notice_sent {
                worker_soft_notice_sent = true;
                let pct = compute_context_pct(est_before, hard_window);
                let notice = ChatMessage::user_text(format_user_turn_with_context(
                    &[format!(
                        "<worker_budget used_tokens=\"{est_before}\" soft_tokens=\"{soft_tokens}\" hard_window=\"{hard_window}\" pct=\"{pct:.0}\">\n\
                         You have reached {pct:.0}% of your single-window worker context budget (disposable task workers do not compact).\n\
                         </worker_budget>"
                    )],
                    "Stop opening large new files and deliver a concise structured handoff report NOW covering: (1) files modified/created, (2) checks/tests verified, and (3) any remaining work before hitting the hard window limit.",
                ));
                *known_input_tokens =
                    known_input_tokens.saturating_add(estimate_messages_tokens(std::slice::from_ref(&notice), &[]));
                messages.push(notice);
                TurnProgress::sync_messages(&opts.turn_progress, messages, *known_input_tokens);
            }
        } else {
            // Radix-Native 3-Zone Compaction (grounded in pro6000-br1:8000 262K FP4 KV calibration):
            // - Warm (>=90% hit) + low KV pressure (<0.50): defer up to 90% (85% w/o pressure header).
            // - Cold/evicted (<30% hit) or high KV pressure (>=0.70): compact early at 60%.
            // - Standard baseline: 78%.
            // - When a background pre-warm finished, splice in `0 ms` wall time!
            let decision = decide_radix_compaction_with_cap(
                &RadixCompactionInput {
                    est_tokens: est_before,
                    context_window: effective_ctx_window,
                    message_count: messages.len(),
                    last_kv_hit_pct,
                    last_kv_pressure,
                },
                opts.compact_at_tokens,
            );
            should_prewarm_this_turn = decision.should_prewarm;
            prewarm_prefer_warm_fork = decision.prefer_warm_fork;

            if decision.should_compact {
                let before_msgs = messages.len();
                let comp_started = Instant::now();
                opts.view.on_compaction_started(&opts.agent_label, decision.reason_label());
                let mut stage_opt: Option<&'static str> = None;

                if let Some(handle) = pending_prewarm.take() {
                    if handle.is_finished() {
                        if let Ok(Some(prewarm)) = handle.await {
                            stage_opt = apply_prewarmed_compaction(
                                messages,
                                &tools,
                                effective_ctx_window,
                                prewarm,
                            );
                        }
                    } else {
                        handle.abort();
                    }
                }

                let stage = match stage_opt {
                    Some(st) => st,
                    None => {
                        compact_messages_radix_async(
                            client,
                            messages,
                            &tools,
                            effective_ctx_window,
                            false,
                            log.path(),
                            RadixCompactOpts {
                                session_id: Some(opts.session_id.as_str()),
                                prefer_warm_fork: decision.prefer_warm_fork,
                            },
                        )
                        .await
                    }
                };
                let comp_wall_ms = comp_started.elapsed().as_millis() as u64;
                let est_after = estimate_messages_tokens(messages, &tools);
                if est_after < est_before || messages.len() < before_msgs {
                    *known_input_tokens = est_after;
                    compacted_before_turn = true;
                    turn_compaction = Some((comp_wall_ms, stage.to_string()));
                    prev_prefix_tokens = None;
                    last_kv_hit_pct = None;
                    live_png_turns.clear();
                    time_breakdown.compaction_wall_ms = time_breakdown.compaction_wall_ms.saturating_add(comp_wall_ms);
                    recovery_stats.compactions += 1;
                    record_compaction_in_economics(&mut economics, &mut active_op_tokens, comp_wall_ms, est_before, est_after);
                    opts.view.on_compaction(
                        &opts.agent_label,
                        turn,
                        stage,
                        est_before,
                        est_after,
                        decision.reason_label(),
                    );
                    log.record_compaction(
                        turn,
                        decision.zone.as_str(),
                        stage,
                        est_before,
                        est_after,
                        before_msgs,
                        messages.len(),
                        comp_wall_ms,
                    );
                    hooks.emit_stream(LoopStreamEvent::Compaction {
                        turn,
                        zone: decision.zone.as_str().to_string(),
                        stage: stage.to_string(),
                        before_tokens: est_before,
                        after_tokens: est_after,
                        wall_ms: comp_wall_ms,
                    });
                    hooks.emit_sink(
                        &opts.session_id,
                        EventPayload::Compaction {
                            step: turn,
                            zone: decision.zone.as_str().to_string(),
                            stage: stage.to_string(),
                            before_tokens: est_before,
                            after_tokens: est_after,
                            wall_ms: comp_wall_ms,
                        },
                    );
                    last_clean_len = messages.len();
                    TurnProgress::sync_messages(&opts.turn_progress, messages, *known_input_tokens);
                } else {
                    opts.view.on_compaction_finished(&opts.agent_label);
                }
            }
        }

        // Drain any user steering messages submitted during automatic compaction BEFORE the
        // next model call (`codex-rs` #66531) so steering applies immediately without waiting
        // for `RunComplete`.
        if let Some(sq) = opts.steering_queue.as_ref() {
            let drained: Vec<(String, String)> = {
                let mut g = sq.lock().unwrap_or_else(|e| e.into_inner());
                g.drain(..).collect()
            };
            if !drained.is_empty() {
                for (raw_text, steer_prompt) in drained {
                    let preview: String = raw_text.lines().next().unwrap_or("").chars().take(72).collect();
                    messages.push(ChatMessage::user_text(steer_prompt));
                    opts.view.on_steering_accepted(&preview);
                }
                *known_input_tokens = estimate_messages_tokens(messages, &tools);
                TurnProgress::sync_messages(&opts.turn_progress, messages, *known_input_tokens);
            }
        }

        let turn_started = Instant::now();
        opts.view.on_turn_start(&opts.agent_label, turn);
        let thinking_override = turn_guard.take_next_thinking_override();
        let max_tokens_override = turn_guard
            .take_next_max_tokens_override()
            .map(|cap| cap.min(client.config.max_tokens));
        let mut emergency_attempts = 0usize;
        let mut media_degrade_step: usize = 0;
        let mut cur_prefix_fp: Option<PrefixFingerprint>;
        let turn_result = loop {
            if hooks.is_cancelled() {
                status = "cancelled".to_string();
                cancelled = true;
                break 'turns;
            }
            TurnProgress::clear_partial_content(&opts.turn_progress);
            let mut reasoning_chars = 0usize;
            let mut saw_reasoning = false;
            let mut last_tick = Instant::now();
            let agent_label = opts.agent_label.as_str();
            let view = &opts.view;
            let turn_progress = &opts.turn_progress;
            let on_event_ref = hooks.on_event.as_ref();
            let cur_known = estimate_messages_tokens(messages, &tools).max(*known_input_tokens);
            let configured_mt = max_tokens_override.unwrap_or(client.config.max_tokens);
            let effective_mt = clamp_max_tokens(configured_mt, effective_ctx_window, cur_known);
            cur_prefix_fp = Some(compute_prefix_fingerprint(
                messages,
                &tools,
                &client.config,
                thinking_override,
                effective_mt,
            ));
            let stream_opts = StreamTurnOpts {
                known_input_tokens: Some(cur_known),
                context_window_override: Some(effective_ctx_window),
                overrides: RequestOverrides {
                    thinking_override,
                    max_tokens_override,
                    ..RequestOverrides::default()
                },
                session_id: Some(opts.session_id.clone()),
                parent_session_id: opts.parent_session_id.clone(),
                alex_role: Some(opts.alex_role),
                alex_speed: Some(if opts.fast { "fast" } else { "standard" }),
                alex_lane: Some(if opts.enable_tools { "coding" } else { "reasoning" }),
                alex_turn: Some(turn),
                alex_turn_kind: Some(if opts.alex_role == "orchestrator" { "main" } else { "worker" }),
                context_budget_hint: Some(
                    opts.single_window_budget
                        .map(|(_, hard)| hard as u64)
                        .unwrap_or(effective_ctx_window as u64),
                ),
                replay_after_deltas: true,
                outage_budget: outage_budget_remaining,
                ..StreamTurnOpts::default()
            };
            let run_id_ref = opts.run_id.as_str();
            let stream_fut = client.stream_turn_with_opts(messages, &tools, stream_opts, |ev| match ev {
                StreamEvent::ReasoningDelta(chunk) => {
                    let first = !saw_reasoning;
                    saw_reasoning = true;
                    reasoning_chars += chunk.chars().count();
                    view.on_reasoning_delta(agent_label, turn, chunk, reasoning_chars, turn_started.elapsed(), &mut last_tick, first);
                    if let Some(cb) = on_event_ref
                        && !chunk.is_empty()
                    {
                        cb(LoopStreamEvent::ReasoningDelta {
                            turn,
                            delta: chunk.to_string(),
                        });
                    }
                }
                StreamEvent::ContentDelta(chunk) => {
                    // Record partial content BEFORE notifying the TUI so any immediate Cancel
                    // triggered by the delta observes the exact streamed text.
                    TurnProgress::push_partial_content(turn_progress, chunk);
                    view.on_content_delta(agent_label, turn, chunk);
                    if let Some(cb) = on_event_ref
                        && !chunk.is_empty()
                    {
                        cb(LoopStreamEvent::ContentDelta {
                            turn,
                            delta: chunk.to_string(),
                        });
                    }
                }
                StreamEvent::RetryIncident(inc) => {
                    log.record_retry_incident(run_id_ref, turn, inc);
                    incident_stats.record(inc);
                    if !inc.exhausted {
                        observed_retries = observed_retries.saturating_add(1);
                        TurnProgress::clear_partial_content(turn_progress);
                        outage_budget_remaining =
                            outage_budget_remaining.saturating_sub(Duration::from_millis(inc.delay_ms));
                    }
                    if let Some(cb) = on_event_ref {
                        cb(LoopStreamEvent::RetryIncident {
                            turn,
                            exhausted: inc.exhausted,
                            delay_ms: inc.delay_ms,
                            status: inc.http_status,
                        });
                    }
                }
            });
            let stream_res = tokio::select! {
                r = stream_fut => r,
                _ = wait_optional_cancel(&mut hooks.cancel_rx) => {
                    status = "cancelled".to_string();
                    cancelled = true;
                    break 'turns;
                }
            };
            match stream_res {
                Ok(r) => {
                    observed_http_status = Some(200);
                    break Ok(r);
                }
                Err(err) => {
                    if let Some(LlmError::ContextOverflow(ov)) = err.downcast_ref::<LlmError>()
                        && opts.single_window_budget.is_none()
                        && emergency_attempts < MAX_EMERGENCY_COMPACTIONS_PER_TURN
                        && messages.len() > 3
                    {
                        emergency_attempts += 1;
                        if let Some(h) = pending_prewarm.take() {
                            h.abort();
                        }
                        if let Some(mc) = ov.max_context
                            && mc >= 4_096
                            && (mc as u32) < effective_ctx_window
                        {
                            effective_ctx_window = mc as u32;
                        }
                        let before_tokens = ov.input_tokens.unwrap_or(cur_known);
                        let before_msgs = messages.len();
                        let comp_started = Instant::now();
                        opts.view.on_compaction_started(&opts.agent_label, "HTTP 400 context-overflow recovery");
                        let stage = compact_messages_tiered_async(
                            client,
                            messages,
                            &tools,
                            effective_ctx_window,
                            true,
                            log.path(),
                        )
                        .await;
                        let comp_wall_ms = comp_started.elapsed().as_millis() as u64;
                        let after_tokens = estimate_messages_tokens(messages, &tools);
                        *known_input_tokens = after_tokens;
                        compacted_before_turn = true;
                        turn_compaction = Some((comp_wall_ms, stage.to_string()));
                        prev_prefix_tokens = None;
                        live_png_turns.clear();
                        time_breakdown.compaction_wall_ms = time_breakdown.compaction_wall_ms.saturating_add(comp_wall_ms);
                        recovery_stats.compactions += 1;
                        record_compaction_in_economics(&mut economics, &mut active_op_tokens, comp_wall_ms, before_tokens, after_tokens);
                        opts.view.on_compaction(
                            &opts.agent_label,
                            turn,
                            stage,
                            before_tokens,
                            after_tokens,
                            "HTTP 400 context-overflow recovery",
                        );
                        log.record_compaction(turn, "http_400_overflow", stage, before_tokens, after_tokens, before_msgs, messages.len(), comp_wall_ms);
                        hooks.emit_stream(LoopStreamEvent::Compaction {
                            turn,
                            zone: "http_400_overflow".to_string(),
                            stage: stage.to_string(),
                            before_tokens,
                            after_tokens,
                            wall_ms: comp_wall_ms,
                        });
                        hooks.emit_sink(
                            &opts.session_id,
                            EventPayload::Compaction {
                                step: turn,
                                zone: "http_400_overflow".to_string(),
                                stage: stage.to_string(),
                                before_tokens,
                                after_tokens,
                                wall_ms: comp_wall_ms,
                            },
                        );
                        last_clean_len = messages.len();
                        if let Some(sq) = opts.steering_queue.as_ref() {
                            let drained: Vec<(String, String)> = {
                                let mut g = sq.lock().unwrap_or_else(|e| e.into_inner());
                                g.drain(..).collect()
                            };
                            for (raw_text, steer_prompt) in drained {
                                let preview: String = raw_text.lines().next().unwrap_or("").chars().take(72).collect();
                                messages.push(ChatMessage::user_text(steer_prompt));
                                opts.view.on_steering_accepted(&preview);
                            }
                        }
                        TurnProgress::sync_messages(&opts.turn_progress, messages, *known_input_tokens);
                        continue;
                    }
                    if let Some(LlmError::MediaBadRequest { .. }) = err.downcast_ref::<LlmError>() {
                        // Progressive selective degradation: preserve the newest 3 full-frame PNGs
                        // first, then 1, and only stub all images as a final fallback (never wiping
                        // all visual evidence on the first HTTP 400 body-limit error!).
                        const KEEP_LADDER: [usize; 3] = [3, 1, 0];
                        let mut applied_report = None;
                        while media_degrade_step < KEEP_LADDER.len() {
                            let keep = KEEP_LADDER[media_degrade_step];
                            media_degrade_step += 1;
                            let rep = stub_oldest_images_keeping_newest(messages, keep);
                            if rep.stubbed_count > 0 {
                                applied_report = Some(rep);
                                break;
                            }
                        }
                        if let Some(rep) = applied_report {
                            if let Some(h) = pending_prewarm.take() {
                                h.abort();
                            }
                            media_degraded = true;
                            compacted_before_turn = true;
                            prev_prefix_tokens = None;
                            if rep.kept_images == 0 {
                                live_png_turns.clear();
                            } else {
                                live_png_turns.reconcile(messages);
                            }
                            *known_input_tokens = estimate_messages_tokens(messages, &tools);
                            log.write_record(&json!({
                                "type": "media_degraded",
                                "ts_utc_ms": utc_ms(),
                                "turn": turn,
                                "attempt": media_degrade_step,
                                "stubbed_images": rep.stubbed_count,
                                "kept_images": rep.kept_images,
                                "dropped_sha256s": rep.dropped_sha256s,
                                "bytes_before": rep.bytes_before,
                                "bytes_after": rep.bytes_after,
                                "detail": err.to_string(),
                            }));
                            TurnProgress::sync_messages(&opts.turn_progress, messages, *known_input_tokens);
                            continue;
                        }
                    }
                    break Err(err);
                }
            }
        };

        let mut result = match turn_result {
            Ok(r) => {
                completed_llm_turns += 1;
                r
            }
            Err(err) => {
                observed_http_status = http_status_from_llm_error(&err);
                let err_str = format!("{err:#}");
                error_detail = Some(err_str.clone());
                if opts.single_window_budget.is_some()
                    && let Some(LlmError::ContextOverflow(ov)) = err.downcast_ref::<LlmError>()
                {
                    if let Some(mc) = ov.max_context
                        && mc >= 4_096
                        && (mc as u32) < effective_ctx_window
                    {
                        effective_ctx_window = mc as u32;
                    }
                    if let Some(it) = ov.input_tokens {
                        *known_input_tokens = (*known_input_tokens).max(it);
                    }
                    status = "worker_window_exhausted".to_string();
                    final_answer = format!("Disposable task exceeded single-window context limit on turn {turn}: {err_str}");
                } else {
                    status = "llm_error".to_string();
                    final_answer = format!("LLM error on turn {turn}: {err_str}");
                }
                log.write_record(&json!({
                    "type": "llm_error",
                    "ts_utc_ms": utc_ms(),
                    "turn": turn,
                    "status": status,
                    "error": err_str,
                }));
                hooks.emit_stream(LoopStreamEvent::LlmError {
                    turn,
                    status: status.clone(),
                    error: err_str,
                    http_status: observed_http_status,
                });
                break;
            }
        };
        transport_retries = transport_retries.saturating_add(result.timing.transport_retries);
        if result.timing.transport_retries > 0 {
            incident_stats.recovered_turns += 1;
        }
        time_breakdown.llm_wall_ms = time_breakdown.llm_wall_ms.saturating_add(result.timing.wall_ms);
        time_breakdown.retry_outage_ms = time_breakdown.retry_outage_ms.saturating_add(result.timing.retry_outage_ms);
        if let Some(gw_ctx) = result.timing.gateway_headers.x_alex_context_window
            && gw_ctx >= 4_096
        {
            if let Some((_, hard)) = opts.single_window_budget {
                effective_ctx_window = effective_ctx_window.min(hard).min(gw_ctx);
            } else {
                effective_ctx_window = gw_ctx;
            }
        }
        if let Some(kv_p) = result.timing.gateway_headers.x_alex_kv_pressure {
            last_kv_pressure = Some(kv_p);
        }
        if let Some(rec_w) = result.timing.gateway_headers.x_alex_recommended_workers
            && rec_w >= 1
        {
            dynamic_recommended_workers = Some(rec_w);
        }
        if let Some(sa) = &result.timing.gateway_headers.x_alex_speed_applied {
            economics.speed_applied = Some(sa.clone());
        }
        if opts.alex_role == "subagent"
            && let Some(sub_key) = opts.agent_label.strip_prefix("task:")
        {
            let ctx_pct = if result.usage.prompt_tokens > 0 && effective_ctx_window > 0 {
                ((result.usage.prompt_tokens as f64 / f64::from(effective_ctx_window)) * 100.0)
                    .round()
                    .clamp(0.0, 100.0) as u8
            } else {
                0
            };
            let handoff_pending = ctx_pct >= 85
                || opts
                    .single_window_budget
                    .is_some_and(|(soft, _)| result.usage.prompt_tokens >= soft);
            let effective_effort = result
                .timing
                .gateway_headers
                .x_alex_effort_applied
                .as_deref()
                .unwrap_or_else(|| thinking_override.unwrap_or(client.config.thinking).as_str());
            let logical_id = opts.worker_logical_id.as_deref().unwrap_or(sub_key);
            opts.view.on_subagent_progress_scoped(
                logical_id,
                Some(opts.run_id.as_str()),
                opts.tui_run_id.as_deref(),
                turn,
                opts.max_turns,
                Some(&client.config.model),
                Some(effective_effort),
                ctx_pct,
                None,
                handoff_pending,
            );
        } else if opts.alex_role == "orchestrator" {
            let served_model = result
                .timing
                .gateway_headers
                .x_alex_pool_served
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&client.config.model);
            let effective_effort = result
                .timing
                .gateway_headers
                .x_alex_effort_applied
                .as_deref()
                .unwrap_or_else(|| thinking_override.unwrap_or(client.config.thinking).as_str());
            let escalated = result
                .timing
                .gateway_headers
                .x_alex_router_escalated
                .unwrap_or(false);
            let spin_cut = result
                .timing
                .gateway_headers
                .x_alex_router_spin_cut
                .unwrap_or(false);
            opts.view.on_router_meta(
                Some(served_model),
                Some(effective_effort),
                escalated,
                spin_cut,
            );
        }
        if let Some(c) = result.timing.gateway_headers.x_alex_cost_usd {
            *economics.parent_cost_usd.get_or_insert(0.0) += c;
        }
        if let Some(w) = result.timing.gateway_headers.x_alex_energy_wh {
            *economics.parent_energy_wh.get_or_insert(0.0) += w;
        }
        economics.kv_cache_avoided_prefill_tokens =
            economics.kv_cache_avoided_prefill_tokens.saturating_add(result.usage.cached_tokens);
        for (op_name, live_tokens) in &active_op_tokens {
            if *live_tokens > 0 {
                let row = economics.by_operation.entry(op_name.clone()).or_default();
                row.carried_kv_token_turns = row.carried_kv_token_turns.saturating_add(*live_tokens);
            }
        }
        peak_context_tokens = peak_context_tokens.max(result.usage.prompt_tokens);

        // Ground-truth token accounting + mathematical prefix-mutation attribution (Telemetry v2).
        let cur_fp = cur_prefix_fp.unwrap_or_else(|| {
            compute_prefix_fingerprint(messages, &tools, &client.config, thinking_override, client.config.max_tokens)
        });
        let cur_served_by = result.timing.gateway_headers.x_alex_replica.as_deref();
        let kv_metrics = compute_turn_kv_metrics(
            &result.usage,
            prev_prefix_tokens,
            compacted_before_turn,
            prev_prefix_fp.as_ref(),
            &cur_fp,
            prev_served_by.as_deref(),
            cur_served_by,
            &prior_prompt_boundaries,
            turn_compaction.as_ref().map(|(ms, st)| (*ms, st.as_str())),
        );
        if let Some(sb) = cur_served_by {
            prev_served_by = Some(sb.to_string());
        }
        if result.usage.prompt_tokens > 0 {
            prior_prompt_boundaries.push(result.usage.prompt_tokens);
        }
        prev_prefix_fp = Some(cur_fp);
        if kv_metrics.kv_thrash {
            kv_thrash_turns += 1;
        }
        if kv_metrics.prompt_tokens > 0 {
            last_kv_hit_pct = kv_metrics.kv_hit_pct;
        }
        if result.usage.prompt_tokens > 0 {
            // Exclude internal `reasoning_tokens` from next-turn prompt size estimates: chat templates
            // strip prior `<think>` blocks on subsequent turns, so counting 30K+ reasoning tokens would
            // prematurely fire proactive 78% compaction and inflate `prev_prefix_tokens`.
            let visible_completion = result
                .usage
                .completion_tokens
                .saturating_sub(result.usage.reasoning_tokens);
            let next_prefix = result.usage.prompt_tokens.saturating_add(visible_completion);
            *known_input_tokens = next_prefix;
            prev_prefix_tokens = Some(next_prefix);
        }

        let turn_elapsed = turn_started.elapsed();
        if result.tool_calls.is_empty()
            && !result.content.is_empty()
            && xml_recovered_turns < MAX_XML_TOOL_CALL_RECOVERIES_PER_SESSION
        {
            let mut recovered = recover_leaked_xml_tool_calls(&result.content, &tools);
            if !recovered.is_empty() {
                xml_recovered_turns += 1;
                for (idx, tc) in recovered.iter_mut().enumerate() {
                    tc.id = format!("xml_rec_t{turn}_{idx}");
                }
                let recovered_names: Vec<String> =
                    recovered.iter().map(|tc| tc.name.clone()).collect();
                log.write_record(&json!({
                    "type": "xml_tool_call_recovered",
                    "ts_utc_ms": utc_ms(),
                    "turn": turn,
                    "count": recovered.len(),
                    "recovered_turns": xml_recovered_turns,
                    "tools": recovered_names,
                }));
                result.content = strip_leaked_xml_tool_calls(&result.content);
                result.tool_calls = recovered;
            }
        }

        opts.view.on_turn_end(
            &opts.agent_label,
            turn,
            turn_elapsed,
            &result.usage,
            &result.timing,
            result.tool_calls.len(),
            !result.content.is_empty(),
            result.finish_reason.as_deref(),
        );

        if otel.is_enabled() {
            let otel_model = result
                .timing
                .gateway_headers
                .x_alex_pool_served
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| client.config.model.clone());
            let otel_effort = result
                .timing
                .gateway_headers
                .x_alex_effort_applied
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| thinking_override.unwrap_or(client.config.thinking).as_str().to_string());
            otel.record_turn(TurnOtelSpan {
                session_id: opts.session_id.clone(),
                submission_id: opts.tui_run_id.clone(),
                role: OtelAgentRole::from_role_str(opts.alex_role),
                turn,
                model: otel_model,
                effort: otel_effort,
                elapsed_ms: turn_elapsed.as_millis() as u64,
                ttft_ms: result.timing.ttft_ms,
                decode_tok_s: result.timing.decode_tok_s,
                prompt_tokens: result.usage.prompt_tokens,
                completion_tokens: result.usage.completion_tokens,
                reasoning_tokens: result.usage.reasoning_tokens,
                cached_tokens: result.usage.cached_tokens,
                cached_tokens_reported: result.usage.cached_tokens_reported,
                worker_count: orch.subagents_spawned,
                router_escalated: result.timing.gateway_headers.x_alex_router_escalated.unwrap_or(false),
                router_spin_cut: result.timing.gateway_headers.x_alex_router_spin_cut.unwrap_or(false),
                verifier_status: None,
            });
        }

        turn_latencies.push(TurnLatency {
            turn,
            wall_ms: result.timing.wall_ms,
            http_headers_ms: result.timing.http_headers_ms,
            ttft_ms: result.timing.ttft_ms,
            first_answer_ms: result.timing.first_answer_ms,
            decode_tok_s: result.timing.decode_tok_s,
            e2e_tok_s: result.timing.e2e_tok_s,
            prompt_tokens: kv_metrics.prompt_tokens,
            cached_tokens: kv_metrics.cached_tokens,
            kv_hit_pct: kv_metrics.kv_hit_pct,
            predicted_kv_hit_pct: kv_metrics.predicted_kv_hit_pct,
            compacted_before_turn: kv_metrics.compacted_before_turn,
            completion_tokens: result.usage.completion_tokens,
            reasoning_tokens: result.usage.reasoning_tokens,
            gateway_headers: result.timing.gateway_headers.clone(),
        });

        total_usage.add(&result.usage);
        if result.timing.ttft_ms.is_some() {
            last_ttft_ms = result.timing.ttft_ms;
        }
        if result.timing.decode_tok_s > 0.0 {
            last_decode_tok_s = result.timing.decode_tok_s;
        }
        log.record_assistant_turn(
            turn,
            &result.content,
            result.reasoning_content.as_deref(),
            &result.tool_calls,
            &result.usage,
            &result.timing,
            &kv_metrics,
            result.finish_reason.as_deref(),
        );
        hooks.emit_stream(LoopStreamEvent::TurnCompleted {
            turn,
            wall_ms: result.timing.wall_ms,
            ttft_ms: result.timing.ttft_ms,
            decode_tok_s: result.timing.decode_tok_s,
            usage: result.usage.clone(),
            kv_hit_pct: kv_metrics.kv_hit_pct,
            content: result.content.clone(),
            reasoning: result.reasoning_content.clone(),
            tool_call_count: result.tool_calls.len(),
            finish_reason: result.finish_reason.clone(),
            http_status: observed_http_status,
        });
        hooks.emit_sink(
            &opts.session_id,
            EventPayload::TurnCompleted {
                step: turn,
                status: if result.tool_calls.is_empty() {
                    "completed".to_string()
                } else {
                    "tool_calls".to_string()
                },
                prompt_tokens: result.usage.prompt_tokens,
                cached_tokens: result.usage.cached_tokens,
                completion_tokens: result.usage.completion_tokens,
                reasoning_tokens: result.usage.reasoning_tokens,
                wall_ms: result.timing.wall_ms,
                finish_reason: result.finish_reason.clone(),
                content: (!result.content.is_empty()).then(|| result.content.clone()),
                reasoning: result.reasoning_content.clone(),
            },
        );

        let verdict = classify_turn(&result);
        let recovery = turn_guard.decide(verdict, client.config.thinking);

        if let RecoveryAction::Exhausted {
            status: exhausted_status,
            keep_assistant_turn,
        } = recovery
        {
            log.write_record(&json!({
                "type": "turn_recovery_exhausted",
                "ts_utc_ms": utc_ms(),
                "turn": turn,
                "status": exhausted_status,
            }));
            if keep_assistant_turn {
                final_answer = result.content.clone();
                final_reasoning = result.reasoning_content.clone();
                messages.push(result.into_assistant_message());
            } else {
                final_reasoning = result.reasoning_content.clone();
            }
            TurnProgress::sync_messages(&opts.turn_progress, messages, *known_input_tokens);
            status = exhausted_status.to_string();
            break;
        }

        if let RecoveryAction::SteerAndContinue {
            keep_assistant_turn,
            user_nudge,
            next_turn_thinking_override,
            next_turn_max_tokens_override,
            kind,
        } = recovery
        {
            log.write_record(&json!({
                "type": "turn_recovery",
                "ts_utc_ms": utc_ms(),
                "turn": turn,
                "kind": kind,
                "next_effort": next_turn_thinking_override.map(|t| t.as_str()),
                "next_max_tokens": next_turn_max_tokens_override,
            }));
            if keep_assistant_turn {
                final_answer = result.content.clone();
                final_reasoning = result.reasoning_content.clone();
                messages.push(result.into_assistant_message());
            } else if result.usage.prompt_tokens > 0 {
                // Discarded assistant turn did not enter `messages`; keep only the prior prompt prefix.
                *known_input_tokens = result.usage.prompt_tokens;
                prev_prefix_tokens = Some(result.usage.prompt_tokens);
            }
            messages.push(ChatMessage::user_text(user_nudge));
            TurnProgress::sync_messages(&opts.turn_progress, messages, *known_input_tokens);
            if turn == opts.max_turns {
                status = "max_turns_reached".to_string();
            }
            continue;
        }

        let refuse_mutating_from_cut = matches!(recovery, RecoveryAction::RefuseMutatingToolsFromCutTurn);
        let tool_calls = result.tool_calls.clone();
        final_answer = result.content.clone();
        final_reasoning = result.reasoning_content.clone();

        // CRITICAL: Always push the full assistant turn including verbatim `reasoning_content`!
        messages.push(result.into_assistant_message());
        TurnProgress::sync_messages(&opts.turn_progress, messages, *known_input_tokens);

        if tool_calls.is_empty() {
            if gate.config.enabled {
                match gate.evaluate(&opts.workspace).await {
                    GateVerdict::Passed { detail } => {
                        opts.view.on_visual_qc(turn, true, gate.blocks, gate.config.max_blocks, &detail);
                        log.record_visual_qc(turn, true, &detail, gate.gate_checked, gate.pngs_inspected);
                    }
                    GateVerdict::Blocked { attempt, max_blocks, reason, check_tail } => {
                        opts.view.on_visual_qc(turn, false, attempt, max_blocks, &reason);
                        log.record_visual_qc(turn, false, &reason, gate.gate_checked, gate.pngs_inspected);
                        let mut ctx_blocks = vec![format!(
                            "<completion_gate attempt=\"{attempt}\" max_attempts=\"{max_blocks}\">\n{reason}\n</completion_gate>"
                        )];
                        if let Some(tail) = check_tail {
                            ctx_blocks.push(format!("<check_output_tail>\n{tail}\n</check_output_tail>"));
                        }
                        let msg = format_user_turn_with_context(
                            &ctx_blocks,
                            &format!(
                                "[Completion Gate — attempt {attempt}/{max_blocks}] Do not finish yet. Resolve every requirement above and verify cleanly."
                            ),
                        );
                        messages.push(ChatMessage::user_text(msg));
                        TurnProgress::sync_messages(&opts.turn_progress, messages, *known_input_tokens);
                        if turn == opts.max_turns {
                            status = "max_turns_reached".to_string();
                        }
                        continue;
                    }
                    GateVerdict::Exhausted { reason, .. } => {
                        opts.view.on_visual_qc(turn, false, gate.blocks, gate.config.max_blocks, &reason);
                        log.record_visual_qc(turn, false, &reason, gate.gate_checked, gate.pngs_inspected);
                        status = "gate_failed".to_string();
                        break;
                    }
                }
            }

            // Fresh-context Visual Verifier (runs ONLY after deterministic completion gate passes).
            // Under strict role-policy verifier gates, only explicit `Approve` on a fresh candidate
            // digest with full-frame PNG evidence clears completion; missing full-frame PNGs
            // (e.g. zoom-only inspection), low headroom, concurrent workspace mutation, or
            // `Unverified` terminates as `status = "unverified"`.
            // Under legacy mode (`strict_verifier_gate == false`), preserves `skipped_low_headroom`.
            if verifier.config.enabled && verifier.latest_fresh_pngs.is_empty() && opts.role_policy.strict_verifier_gate {
                let cur_digest = compute_workspace_digest(&opts.workspace).digest;
                let reason = "unverified: strict visual verifier requires fresh full-frame PNG checkpoints (zoom-only or empty evidence is insufficient)".to_string();
                verifier.status = "unverified".to_string();
                verifier.last_truncated_attempts.clear();
                verifier.record_round_with_meta(
                    turn,
                    "unverified",
                    0,
                    &reason,
                    Some(cur_digest.clone()),
                    None,
                    None,
                    None,
                );
                opts.view.on_visual_verifier(
                    turn,
                    "unverified",
                    verifier.rejects,
                    verifier.config.max_rejects,
                    &reason,
                    &[],
                );
                log.write_record(&json!({
                    "type": "visual_verifier",
                    "ts_utc_ms": utc_ms(),
                    "turn": turn,
                    "decision": "unverified",
                    "candidate_digest": cur_digest,
                    "reason": reason,
                    "round_prefill_tokens": 0,
                    "prefill_tokens": verifier.prefill_tokens,
                    "truncated_attempts": [],
                }));
                status = "unverified".to_string();
                break;
            }
            if verifier.config.enabled && !verifier.latest_fresh_pngs.is_empty() {
                let cur_digest = compute_workspace_digest(&opts.workspace).digest;
                let remaining_turns = opts.max_turns.saturating_sub(turn);
                if last_rejected_digest.as_deref() == Some(cur_digest.as_str()) {
                    let reason = format!(
                        "refusing to replay identical rejected workspace digest ({cur_digest}) without fresh edits"
                    );
                    verifier.rejects += 1;
                    verifier.status = "rejected".to_string();
                    verifier.last_truncated_attempts.clear();
                    verifier.record_round_with_meta(
                        turn,
                        "reject",
                        0,
                        &reason,
                        Some(cur_digest.clone()),
                        None,
                        None,
                        None,
                    );
                    opts.view.on_visual_verifier(
                        turn,
                        "reject",
                        verifier.rejects,
                        verifier.config.max_rejects,
                        &reason,
                        &[],
                    );
                    log.write_record(&json!({
                        "type": "visual_verifier",
                        "ts_utc_ms": utc_ms(),
                        "turn": turn,
                        "decision": "reject",
                        "rejects": verifier.rejects,
                        "candidate_digest": cur_digest,
                        "reason": reason,
                        "round_prefill_tokens": 0,
                        "prefill_tokens": verifier.prefill_tokens,
                        "truncated_attempts": [],
                    }));
                    status = "verifier_rejected".to_string();
                    break;
                } else if remaining_turns < MIN_VERIFIER_HEADROOM_TURNS {
                    if opts.role_policy.strict_verifier_gate {
                        let reason = format!(
                            "unverified: {remaining_turns} turns remaining (< {MIN_VERIFIER_HEADROOM_TURNS} headroom required)"
                        );
                        verifier.status = "unverified".to_string();
                        verifier.last_truncated_attempts.clear();
                        verifier.record_round_with_meta(
                            turn,
                            "unverified",
                            0,
                            &reason,
                            Some(cur_digest.clone()),
                            None,
                            None,
                            None,
                        );
                        opts.view.on_visual_verifier(
                            turn,
                            "unverified",
                            verifier.rejects,
                            verifier.config.max_rejects,
                            &reason,
                            &[],
                        );
                        log.write_record(&json!({
                            "type": "visual_verifier",
                            "ts_utc_ms": utc_ms(),
                            "turn": turn,
                            "decision": "unverified",
                            "remaining_turns": remaining_turns,
                            "min_headroom_turns": MIN_VERIFIER_HEADROOM_TURNS,
                            "candidate_digest": cur_digest,
                            "reason": reason,
                            "round_prefill_tokens": 0,
                            "prefill_tokens": verifier.prefill_tokens,
                            "truncated_attempts": [],
                        }));
                        status = "unverified".to_string();
                        break;
                    }
                    let reason = format!(
                        "auto-approved: {remaining_turns} turns remaining (< {MIN_VERIFIER_HEADROOM_TURNS} headroom required)"
                    );
                    verifier.status = "skipped_low_headroom".to_string();
                    verifier.last_truncated_attempts.clear();
                    verifier.record_round_with_meta(
                        turn,
                        "skipped_low_headroom",
                        0,
                        &reason,
                        Some(cur_digest.clone()),
                        None,
                        None,
                        None,
                    );
                    opts.view.on_visual_verifier(
                        turn,
                        "skipped_low_headroom",
                        verifier.rejects,
                        verifier.config.max_rejects,
                        &reason,
                        &[],
                    );
                    log.write_record(&json!({
                        "type": "visual_verifier",
                        "ts_utc_ms": utc_ms(),
                        "turn": turn,
                        "decision": "skipped_low_headroom",
                        "remaining_turns": remaining_turns,
                        "min_headroom_turns": MIN_VERIFIER_HEADROOM_TURNS,
                        "candidate_digest": cur_digest,
                        "reason": reason,
                        "round_prefill_tokens": 0,
                        "prefill_tokens": verifier.prefill_tokens,
                        "truncated_attempts": [],
                    }));
                } else {
                    let (v_client, v_effort, v_model, v_route) =
                        match opts.role_policy.build_verifier_client(client) {
                            Ok(built) => built,
                            Err(err) => {
                                let reason = format!("verifier client init failed: {err:#}");
                                verifier.status = "unverified".to_string();
                                verifier.last_truncated_attempts.clear();
                                verifier.record_round_with_meta(
                                    turn,
                                    "unverified",
                                    0,
                                    &reason,
                                    Some(cur_digest.clone()),
                                    None,
                                    None,
                                    None,
                                );
                                opts.view.on_visual_verifier(
                                    turn,
                                    "unverified",
                                    verifier.rejects,
                                    verifier.config.max_rejects,
                                    &reason,
                                    &[],
                                );
                                log.write_record(&json!({
                                    "type": "visual_verifier",
                                    "ts_utc_ms": utc_ms(),
                                    "turn": turn,
                                    "decision": "unverified",
                                    "candidate_digest": cur_digest,
                                    "reason": reason,
                                    "round_prefill_tokens": 0,
                                    "prefill_tokens": verifier.prefill_tokens,
                                    "truncated_attempts": [],
                                }));
                                if opts.role_policy.strict_verifier_gate {
                                    status = "unverified".to_string();
                                }
                                break;
                            }
                        };
                    let prefill_before = verifier.prefill_tokens;
                    let verifier_started = Instant::now();
                    let decision = run_visual_verifier_with_effort(
                        &v_client,
                        &mut verifier,
                        &verifier_task_prompt,
                        &final_answer,
                        v_effort,
                    )
                    .await;
                    let round_prefill = verifier.prefill_tokens.saturating_sub(prefill_before);
                    let v_effort_s = v_effort.as_str().to_string();
                    if otel.is_enabled() {
                        let v_status = match &decision {
                            VerifierDecision::Approve { .. } => "approve",
                            VerifierDecision::Unverified { .. } => "unverified",
                            VerifierDecision::Reject { .. } => "reject",
                        };
                        otel.record_turn(TurnOtelSpan {
                            session_id: opts.session_id.clone(),
                            submission_id: opts.tui_run_id.clone(),
                            role: OtelAgentRole::Verifier,
                            turn,
                            model: v_model.clone(),
                            effort: v_effort_s.clone(),
                            elapsed_ms: verifier_started.elapsed().as_millis() as u64,
                            ttft_ms: None,
                            decode_tok_s: 0.0,
                            prompt_tokens: round_prefill,
                            completion_tokens: 0,
                            reasoning_tokens: 0,
                            cached_tokens: 0,
                            cached_tokens_reported: false,
                            worker_count: 0,
                            router_escalated: false,
                            router_spin_cut: false,
                            verifier_status: Some(v_status.to_string()),
                        });
                    }
                    match decision {
                        VerifierDecision::Approve { reason } => {
                            let post_digest = compute_workspace_digest(&opts.workspace).digest;
                            let stale_png_digest = opts.role_policy.strict_verifier_gate
                                && last_png_digest.as_deref() != Some(cur_digest.as_str());
                            if post_digest != cur_digest || stale_png_digest {
                                let race_reason = if post_digest != cur_digest {
                                    format!(
                                        "workspace modified concurrently during visual verification (pre={cur_digest}, post={post_digest})"
                                    )
                                } else {
                                    format!(
                                        "workspace modified after PNG checkpoint capture (png_digest={:?}, candidate_digest={cur_digest})",
                                        last_png_digest
                                    )
                                };
                                verifier.status = "unverified".to_string();
                                verifier.record_round_with_meta(
                                    turn,
                                    "unverified",
                                    round_prefill,
                                    &race_reason,
                                    Some(post_digest.clone()),
                                    Some(v_model.clone()),
                                    Some(v_effort_s.clone()),
                                    v_route.clone(),
                                );
                                let round_truncated = verifier
                                    .history
                                    .last()
                                    .map(|r| r.truncated_attempts.as_slice())
                                    .unwrap_or(&[]);
                                opts.view.on_visual_verifier(
                                    turn,
                                    "unverified",
                                    verifier.rejects,
                                    verifier.config.max_rejects,
                                    &race_reason,
                                    round_truncated,
                                );
                                log.write_record(&json!({
                                    "type": "visual_verifier",
                                    "ts_utc_ms": utc_ms(),
                                    "turn": turn,
                                    "decision": "unverified",
                                    "model": v_model,
                                    "effort": v_effort_s,
                                    "route": v_route,
                                    "candidate_digest": post_digest,
                                    "reason": race_reason,
                                    "round_prefill_tokens": round_prefill,
                                    "prefill_tokens": verifier.prefill_tokens,
                                    "truncated_attempts": round_truncated,
                                }));
                                if opts.role_policy.strict_verifier_gate {
                                    status = "unverified".to_string();
                                    break;
                                }
                            } else {
                                verifier.record_round_with_meta(
                                    turn,
                                    "approve",
                                    round_prefill,
                                    &reason,
                                    Some(cur_digest.clone()),
                                    Some(v_model.clone()),
                                    Some(v_effort_s.clone()),
                                    v_route.clone(),
                                );
                                let round_truncated = verifier
                                    .history
                                    .last()
                                    .map(|r| r.truncated_attempts.as_slice())
                                    .unwrap_or(&[]);
                                opts.view.on_visual_verifier(
                                    turn,
                                    "approve",
                                    verifier.rejects,
                                    verifier.config.max_rejects,
                                    &reason,
                                    round_truncated,
                                );
                                log.write_record(&json!({
                                    "type": "visual_verifier",
                                    "ts_utc_ms": utc_ms(),
                                    "turn": turn,
                                    "decision": "approve",
                                    "model": v_model,
                                    "effort": v_effort_s,
                                    "route": v_route,
                                    "candidate_digest": cur_digest,
                                    "reason": reason,
                                    "round_prefill_tokens": round_prefill,
                                    "prefill_tokens": verifier.prefill_tokens,
                                    "truncated_attempts": round_truncated,
                                }));
                            }
                        }
                        VerifierDecision::Unverified { reason } => {
                            verifier.record_round_with_meta(
                                turn,
                                "unverified",
                                round_prefill,
                                &reason,
                                Some(cur_digest.clone()),
                                Some(v_model.clone()),
                                Some(v_effort_s.clone()),
                                v_route.clone(),
                            );
                            let round_truncated = verifier
                                .history
                                .last()
                                .map(|r| r.truncated_attempts.as_slice())
                                .unwrap_or(&[]);
                            opts.view.on_visual_verifier(
                                turn,
                                "unverified",
                                verifier.rejects,
                                verifier.config.max_rejects,
                                &reason,
                                round_truncated,
                            );
                            log.write_record(&json!({
                                "type": "visual_verifier",
                                "ts_utc_ms": utc_ms(),
                                "turn": turn,
                                "decision": "unverified",
                                "model": v_model,
                                "effort": v_effort_s,
                                "route": v_route,
                                "candidate_digest": cur_digest,
                                "reason": reason,
                                "round_prefill_tokens": round_prefill,
                                "prefill_tokens": verifier.prefill_tokens,
                                "truncated_attempts": round_truncated,
                            }));
                            if opts.role_policy.strict_verifier_gate {
                                status = "unverified".to_string();
                                break;
                            }
                        }
                        VerifierDecision::Reject { reason } => {
                            verifier.record_round_with_meta(
                                turn,
                                "reject",
                                round_prefill,
                                &reason,
                                Some(cur_digest.clone()),
                                Some(v_model.clone()),
                                Some(v_effort_s.clone()),
                                v_route.clone(),
                            );
                            let round_truncated = verifier
                                .history
                                .last()
                                .map(|r| r.truncated_attempts.as_slice())
                                .unwrap_or(&[]);
                            opts.view.on_visual_verifier(
                                turn,
                                "reject",
                                verifier.rejects,
                                verifier.config.max_rejects,
                                &reason,
                                round_truncated,
                            );
                            log.write_record(&json!({
                                "type": "visual_verifier",
                                "ts_utc_ms": utc_ms(),
                                "turn": turn,
                                "decision": "reject",
                                "rejects": verifier.rejects,
                                "model": v_model,
                                "effort": v_effort_s,
                                "route": v_route,
                                "candidate_digest": cur_digest,
                                "reason": reason,
                                "round_prefill_tokens": round_prefill,
                                "prefill_tokens": verifier.prefill_tokens,
                                "truncated_attempts": round_truncated,
                            }));
                            // Allow up to `max_rejects` polish rounds (default: 1 single high-leverage round).
                            if (verifier.rejects as u32) > verifier.config.max_rejects {
                                status = "verifier_rejected".to_string();
                                break;
                            }
                            // Deterministic escalation latch: 1st REJECT latches `task` delegation
                            // OFF for this objective so the parent orchestrator performs the single
                            // repair directly on retained workspace edits without re-delegating.
                            delegation_latched_off = true;
                            last_rejected_digest = Some(cur_digest.clone());
                            let touched_list: Vec<String> = mutated_files.iter().cloned().collect();
                            log.write_record(&json!({
                                "type": "delegation_latch_engaged",
                                "ts_utc_ms": utc_ms(),
                                "turn": turn,
                                "candidate_digest": cur_digest,
                                "mutated_files": touched_list,
                                "reason": reason,
                            }));
                            let files_note = if touched_list.is_empty() {
                                "none recorded".to_string()
                            } else {
                                touched_list.join(", ")
                            };
                            let msg = format_user_turn_with_context(
                                &[
                                    format!(
                                        "<visual_verifier_feedback attempt=\"{}/{}\">\n{reason}\n</visual_verifier_feedback>",
                                        verifier.rejects, verifier.config.max_rejects
                                    ),
                                    format!(
                                        "<delegation_latched_off candidate_digest=\"{cur_digest}\" files_touched=\"{files_note}\">\n\
                                         Delegation via `task` is now latched OFF for this objective. Retain existing workspace edits, perform the surgical repair directly on the parent orchestrator, render fresh shots, inspect with `view_image`/`zoom_image`, and re-verify.\n\
                                         </delegation_latched_off>"
                                    ),
                                ],
                                "The independent Visual Verifier rejected the rendered checkpoint. Fix the specific visual defect directly on the parent orchestrator (do NOT delegate via `task`), render fresh shots, inspect them with `view_image`/`zoom_image`, and re-verify.",
                            );
                            messages.push(ChatMessage::user_text(msg));
                            TurnProgress::sync_messages(&opts.turn_progress, messages, *known_input_tokens);
                            if turn == opts.max_turns {
                                status = "max_turns_reached".to_string();
                            }
                            continue;
                        }
                    }
                }
            }
            // P1-5: Non-blocking `verified_after_last_edit` reminder for hidden-verifier benchmarks
            // (e.g. Terminal-Bench / SWE-bench where `--check-cmd` is not passed). Never blocks or loops:
            // fires at most once per unique edit epoch (capped at 2 per run) and preserves KV prefix.
            if opts.verify_after_edit
                && opts.enable_tools
                && !gate.config.enabled
                && unverified_edit_epoch > last_verified_epoch
                && unverified_edit_epoch > last_reminded_epoch
                && verification_reminders_sent < 2
                && turn < opts.max_turns
            {
                last_reminded_epoch = unverified_edit_epoch;
                verification_reminders_sent += 1;
                log.write_record(&json!({
                    "type": "verification_reminder",
                    "ts_utc_ms": utc_ms(),
                    "turn": turn,
                    "edit_epoch": unverified_edit_epoch,
                    "attempt": verification_reminders_sent,
                }));
                let msg = format_user_turn_with_context(
                    &[format!(
                        "<verification_reminder attempt=\"{verification_reminders_sent}/2\">\n\
                         Workspace files were modified without a subsequent passing `bash` verification (`exit_code=0`).\n\
                         </verification_reminder>"
                    )],
                    "Before concluding, run a decisive end-to-end verification command checking every requirement, output path, format, and edge case in the task. If no runtime check applies, inspect the final outputs on disk and then conclude.",
                );
                messages.push(ChatMessage::user_text(msg));
                TurnProgress::sync_messages(&opts.turn_progress, messages, *known_input_tokens);
                continue;
            }

            break;
        }

        // Track orchestration metrics matching Realism Mark v2.0 accounting.
        // Note: `subagents_spawned` and `max_parallel_subagents` are incremented after tool
        // execution from actual dispatched workers so rejected `task` calls record zero spawns.
        orch.tool_calls_total += tool_calls.len() as u64;

        // Execute tool calls: parallel for read-only/task batches, sequential if mutating calls coexist.
        // If this turn hit `finish_reason=length`, refuse every mutating call with an ERROR tool result!
        let mut pending_pngs: Vec<(String, StoredPng)> = Vec::new();
        let mut pending_media: Vec<(String, ContentPart)> = Vec::new();
        let all_parallel_safe = !refuse_mutating_from_cut
            && tool_calls
                .iter()
                .all(|tc| matches!(tc.name.as_str(), "read" | "grep" | "glob" | "view_image" | "zoom_image" | "task" | "spawn_agent"));
        let turn_subagents = Arc::new(TurnSubagentMetrics::default());

        let effective_batch_parallel = {
            let base = clamp_parallel_for_model(&client.config.model, opts.max_parallel.max(1));
            if let Some(rec) = dynamic_recommended_workers {
                base.min(rec.max(1))
            } else {
                base
            }
        };

        let mut tool_calls = tool_calls;
        let mut denied_before_tool: Vec<Option<String>> = vec![None; tool_calls.len()];
        if let Some(dg) = dataguard.as_mut() {
            for (idx, tc) in tool_calls.iter_mut().enumerate() {
                match dg.before_tool_call(&dg_session_id, &tc.name, &tc.arguments).await {
                    Ok(crate::dataguard_bridge::ToolCallDisposition::Allow(updated)) => {
                        tc.arguments = updated;
                    }
                    Ok(crate::dataguard_bridge::ToolCallDisposition::Denied {
                        violation_code,
                        reason,
                        escalated,
                    }) => {
                        let code = violation_code.as_deref().unwrap_or("TOOL_GUARD");
                        log.write_record(&json!({
                            "type": "dataguard_tool_denied",
                            "ts_utc_ms": utc_ms(),
                            "turn": turn,
                            "tool": tc.name,
                            "tool_call_id": tc.id,
                            "violation_code": code,
                            "escalated": escalated,
                        }));
                        let tag = if escalated { "escalated" } else { "denied" };
                        denied_before_tool[idx] = Some(format!(
                            "tool call `{}` {tag} by DataGuard/tool-guard ({code}: {reason})",
                            tc.name
                        ));
                    }
                    Err(err) if dg.fail_closed => {
                        dg.close_session(&dg_session_id).await;
                        return Err(err.context("DataGuard before_tool_call failed (fail_closed=true)"));
                    }
                    Err(_) => {}
                }
            }
        }

        // Spawn zero-stall background Radix pre-warm concurrently with tool execution.
        // Slice off the just-pushed unpaired `assistant(tool_calls)` message so the snapshot
        // prefix is 100% tool-paired AND byte-identical to what SGLang Radix just cached!
        if opts.single_window_budget.is_none()
            && should_prewarm_this_turn
            && pending_prewarm.is_none()
        {
            let mut paired_len = messages.len();
            while paired_len > 0
                && matches!(
                    &messages[paired_len - 1],
                    ChatMessage::Assistant { tool_calls, .. } if !tool_calls.is_empty()
                )
            {
                paired_len -= 1;
            }
            if paired_len > 6 {
                pending_prewarm = Some(tokio::spawn(build_prewarmed_compaction(
                    client.clone(),
                    messages[..paired_len].to_vec(),
                    tools.clone(),
                    effective_ctx_window,
                    log.path().to_path_buf(),
                    opts.session_id.clone(),
                    prewarm_prefer_warm_fork,
                )));
            }
        }

        let record_live_tools = dataguard.is_none();
        let track_png_digest = gate.config.enabled || verifier.config.enabled;
        let mut cancelled_mid_tools = false;
        let use_parallel_tools = all_parallel_safe
            && tool_calls.len() > 1
            && hooks.cancel_rx.is_none()
            && hooks.tool_executor.is_none();
        #[allow(clippy::type_complexity)]
        let outcomes: Vec<(ToolCall, ToolOutcome, u64, Vec<TaskBenchRecord>, Option<String>)> = if use_parallel_tools {
            let mut handles = Vec::with_capacity(tool_calls.len());
            for (tc, denied_msg) in tool_calls.into_iter().zip(denied_before_tool) {
                let ctx = tool_ctx.clone();
                let client_c = client.clone();
                let log_c = log.clone();
                let sem_c = opts.sem.clone();
                let view_c = opts.view.clone();
                let progress_c = opts.turn_progress.clone();
                let agent_c = opts.agent_label.clone();
                let allow_sub = opts.allow_subagents;
                let latched_off = delegation_latched_off;
                let fast_c = opts.fast;
                let task_types_c = opts.task_types.clone();
                let workflows_c = opts.workflows.clone();
                let role_policy_c = Arc::clone(&opts.role_policy);
                let include_caps_c = opts.include_capabilities;
                let run_id = opts.run_id.clone();
                let session_id = opts.session_id.clone();
                let tui_run_id_c = opts.tui_run_id.clone();
                let session_id_c = opts.session_id.clone();
                let turn_id_c = hooks.turn_id.clone();
                let on_event_c = hooks.on_event.clone();
                let event_sink_c = hooks.event_sink.clone();
                let ws = opts.workspace.clone();
                let sub_metrics_c = Arc::clone(&turn_subagents);
                let max_media_c = opts.max_media_request_bytes;
                handles.push(tokio::spawn(async move {
                    view_c.on_tool_start_scoped(
                        &agent_c,
                        tui_run_id_c.as_deref(),
                        turn,
                        Some(&tc.id),
                        &tc.name,
                        &tc.arguments,
                    );
                    if let Some(cb) = &on_event_c {
                        cb(LoopStreamEvent::ToolStarted {
                            turn,
                            call_id: tc.id.clone(),
                            name: tc.name.clone(),
                            arguments: tc.arguments.clone(),
                        });
                    }
                    if let Some(sink) = &event_sink_c {
                        let mut rec = EventRecord::new(
                            &session_id_c,
                            EventPayload::ToolStarted {
                                step: turn,
                                call_id: tc.id.clone(),
                                name: tc.name.clone(),
                                args: tc.arguments.clone(),
                            },
                        );
                        if let Some(tid) = &turn_id_c {
                            rec = rec.with_turn_id(tid.clone());
                        }
                        let _ = sink.emit(&rec);
                    }
                    let t0 = Instant::now();
                    let (out, bench_rows) = if let Some(msg) = denied_msg {
                        (ToolOutcome::err_with_class(msg, "dataguard_denied"), Vec::new())
                    } else if is_task_tool(&tc.name) && latched_off {
                        (
                            ToolOutcome::err_with_class(
                                "delegation via `task` is latched OFF after Visual Verifier rejection; perform the repair directly on the parent orchestrator using the retained workspace edits",
                                "delegation_latched_off",
                            ),
                            Vec::new(),
                        )
                    } else if is_task_tool(&tc.name) && allow_sub {
                        match log_c.as_session_log_or_temp(&ws, &run_id) {
                            Ok(sub_log) => {
                                execute_task_tool_with_caps(
                                    &client_c,
                                    ctx,
                                    sub_log,
                                    sem_c,
                                    effective_batch_parallel,
                                    fast_c,
                                    include_caps_c,
                                    task_types_c,
                                    workflows_c,
                                    role_policy_c,
                                    view_c.clone(),
                                    &session_id,
                                    tui_run_id_c.as_deref(),
                                    &ws,
                                    &tc.arguments,
                                    sub_metrics_c,
                                    max_media_c,
                                )
                                .await
                            }
                            Err(err) => (
                                ToolOutcome::err(format!("opening subagent log failed: {err:#}")),
                                Vec::new(),
                            ),
                        }
                    } else {
                        (ctx.execute(&tc.name, &tc.arguments).await, Vec::new())
                    };
                    let elapsed = t0.elapsed();
                    let dur_ms = elapsed.as_millis() as u64;
                    if record_live_tools {
                        TurnProgress::record_pending_tool_result(
                            &progress_c,
                            ChatMessage::Tool {
                                tool_call_id: tc.id.clone(),
                                name: tc.name.clone(),
                                content: out.output.clone(),
                            },
                        );
                    }
                    let err_line = (!out.ok).then(|| first_error_line(&out.output));
                    let png_info = out.attached_png.as_ref().map(|(l, p)| (l.as_str(), p.width, p.height, p.sha256.as_str()));
                    let capture_digest = if track_png_digest && out.attached_png.is_some() {
                        Some(compute_workspace_digest(&ws).digest)
                    } else {
                        None
                    };
                    view_c.on_tool_end_scoped(
                        &agent_c,
                        tui_run_id_c.as_deref(),
                        turn,
                        Some(&tc.id),
                        &tc.name,
                        elapsed,
                        out.ok,
                        out.output.len(),
                        png_info,
                        err_line.as_deref(),
                        None,
                    );
                    if let Some(cb) = &on_event_c {
                        cb(LoopStreamEvent::ToolFinished {
                            turn,
                            call_id: tc.id.clone(),
                            name: tc.name.clone(),
                            arguments: tc.arguments.clone(),
                            ok: out.ok,
                            duration_ms: dur_ms,
                            output: out.output.clone(),
                            error_class: out.error_class.map(str::to_string),
                        });
                    }
                    if let Some(sink) = &event_sink_c {
                        let media_shas = out
                            .attached_png
                            .as_ref()
                            .map(|(_, p)| vec![p.sha256.clone()])
                            .unwrap_or_default();
                        let mut rec = EventRecord::new(
                            &session_id_c,
                            EventPayload::ToolFinished {
                                step: turn,
                                call_id: tc.id.clone(),
                                name: tc.name.clone(),
                                ok: out.ok,
                                wall_ms: dur_ms,
                                output_bytes: out.output.len(),
                                output: Some(out.output.clone()),
                                error_class: out.error_class.map(str::to_string),
                                media_sha256: media_shas,
                            },
                        );
                        if let Some(tid) = &turn_id_c {
                            rec = rec.with_turn_id(tid.clone());
                        }
                        let _ = sink.emit(&rec);
                    }
                    (tc, out, dur_ms, bench_rows, capture_digest)
                }));
            }
            let mut results = Vec::with_capacity(handles.len());
            for h in handles {
                results.push(h.await?);
            }
            results
        } else {
            // Execute mixed-turn tool calls strictly in the model's emitted order (Lab Job 37 P0-7)
            // so `[bash("cp a b"), edit("b")]` and `[edit("b"), bash("test")]` both preserve intent.
            #[allow(clippy::type_complexity)]
            let mut ordered_out: Vec<(ToolCall, ToolOutcome, u64, Vec<TaskBenchRecord>, Option<String>)> = Vec::with_capacity(tool_calls.len());
            for (tc, denied_msg) in tool_calls.into_iter().zip(denied_before_tool) {
                if hooks.is_cancelled() {
                    cancelled_mid_tools = true;
                    break;
                }
                opts.view.on_tool_start_scoped(
                    &opts.agent_label,
                    opts.tui_run_id.as_deref(),
                    turn,
                    Some(&tc.id),
                    &tc.name,
                    &tc.arguments,
                );
                hooks.emit_stream(LoopStreamEvent::ToolStarted {
                    turn,
                    call_id: tc.id.clone(),
                    name: tc.name.clone(),
                    arguments: tc.arguments.clone(),
                });
                hooks.emit_sink(
                    &opts.session_id,
                    EventPayload::ToolStarted {
                        step: turn,
                        call_id: tc.id.clone(),
                        name: tc.name.clone(),
                        args: tc.arguments.clone(),
                    },
                );
                let diff_before = if denied_msg.is_none() && opts.view.has_tui_sink() && matches!(tc.name.as_str(), "edit" | "write") {
                    snapshot_file_for_diff(&opts.workspace, &tc.arguments)
                } else {
                    None
                };
                let t0 = Instant::now();
                let exec_fut = async {
                    if let Some(msg) = denied_msg {
                        return (ToolOutcome::err_with_class(msg, "dataguard_denied"), Vec::new());
                    }
                    if refuse_mutating_from_cut && is_mutating_or_side_effect_tool(&tc.name) {
                        turn_guard.stats.truncated_mutating_refusals += 1;
                        return (
                            ToolOutcome::err_with_class(
                                format!(
                                    "refused `{}` from truncated turn (finish_reason=length); retry with smaller or surgical edits",
                                    tc.name
                                ),
                                "truncated_turn",
                            ),
                            Vec::new(),
                        );
                    }
                    if is_task_tool(&tc.name) && delegation_latched_off {
                        return (
                            ToolOutcome::err_with_class(
                                "delegation via `task` is latched OFF after Visual Verifier rejection; perform the repair directly on the parent orchestrator using the retained workspace edits",
                                "delegation_latched_off",
                            ),
                            Vec::new(),
                        );
                    }
                    if let Some(hook) = &hooks.tool_executor
                        && let Some(handled) = hook(tc.name.clone(), tc.arguments.clone()).await
                    {
                        return (handled, Vec::new());
                    }
                    if is_task_tool(&tc.name) && opts.allow_subagents {
                        match log.as_session_log_or_temp(&opts.workspace, &opts.run_id) {
                            Ok(sub_log) => {
                                execute_task_tool_with_caps(
                                    client,
                                    tool_ctx.clone(),
                                    sub_log,
                                    opts.sem.clone(),
                                    effective_batch_parallel,
                                    opts.fast,
                                    opts.include_capabilities,
                                    opts.task_types.clone(),
                                    opts.workflows.clone(),
                                    Arc::clone(&opts.role_policy),
                                    opts.view.clone(),
                                    &opts.session_id,
                                    opts.tui_run_id.as_deref(),
                                    &opts.workspace,
                                    &tc.arguments,
                                    Arc::clone(&turn_subagents),
                                    opts.max_media_request_bytes,
                                )
                                .await
                            }
                            Err(err) => (
                                ToolOutcome::err(format!("opening subagent log failed: {err:#}")),
                                Vec::new(),
                            ),
                        }
                    } else {
                        (tool_ctx.execute(&tc.name, &tc.arguments).await, Vec::new())
                    }
                };
                let exec_res = tokio::select! {
                    r = exec_fut => Some(r),
                    _ = wait_optional_cancel(&mut hooks.cancel_rx) => None,
                };
                let Some((out, bench_rows)) = exec_res else {
                    cancelled_mid_tools = true;
                    break;
                };
                let diff_text = if out.ok {
                    diff_before.and_then(|(rel, path, before)| {
                        let after = std::fs::read_to_string(&path).ok()?;
                        if after == before {
                            return None;
                        }
                        let (diff, _) = alex_tui::compute_unified_diff(&rel, &before, &after, 40);
                        Some(diff)
                    })
                } else {
                    None
                };
                let elapsed = t0.elapsed();
                let dur_ms = elapsed.as_millis() as u64;
                if record_live_tools {
                    TurnProgress::record_pending_tool_result(
                        &opts.turn_progress,
                        ChatMessage::Tool {
                            tool_call_id: tc.id.clone(),
                            name: tc.name.clone(),
                            content: out.output.clone(),
                        },
                    );
                }
                let err_line = (!out.ok).then(|| first_error_line(&out.output));
                let png_info = out.attached_png.as_ref().map(|(l, p)| (l.as_str(), p.width, p.height, p.sha256.as_str()));
                let capture_digest = if track_png_digest && out.attached_png.is_some() {
                    Some(compute_workspace_digest(&opts.workspace).digest)
                } else {
                    None
                };
                opts.view.on_tool_end_scoped(
                    &opts.agent_label,
                    opts.tui_run_id.as_deref(),
                    turn,
                    Some(&tc.id),
                    &tc.name,
                    elapsed,
                    out.ok,
                    out.output.len(),
                    png_info,
                    err_line.as_deref(),
                    diff_text,
                );
                hooks.emit_stream(LoopStreamEvent::ToolFinished {
                    turn,
                    call_id: tc.id.clone(),
                    name: tc.name.clone(),
                    arguments: tc.arguments.clone(),
                    ok: out.ok,
                    duration_ms: dur_ms,
                    output: out.output.clone(),
                    error_class: out.error_class.map(str::to_string),
                });
                let media_shas = out
                    .attached_png
                    .as_ref()
                    .map(|(_, p)| vec![p.sha256.clone()])
                    .unwrap_or_default();
                hooks.emit_sink(
                    &opts.session_id,
                    EventPayload::ToolFinished {
                        step: turn,
                        call_id: tc.id.clone(),
                        name: tc.name.clone(),
                        ok: out.ok,
                        wall_ms: dur_ms,
                        output_bytes: out.output.len(),
                        output: Some(out.output.clone()),
                        error_class: out.error_class.map(str::to_string),
                        media_sha256: media_shas,
                    },
                );
                ordered_out.push((tc, out, dur_ms, bench_rows, capture_digest));
            }
            ordered_out
        };

        if cancelled_mid_tools {
            messages.truncate(last_clean_len);
            status = "cancelled".to_string();
            cancelled = true;
            break 'turns;
        }

        // Detect whether workspace source digest changed during this tool batch (invalidates stale verifier PNGs).
        if gate.config.enabled || verifier.config.enabled {
            let cur_digest = compute_workspace_digest(&opts.workspace).digest;
            if cur_digest != last_seen_digest {
                last_seen_digest = cur_digest;
                last_png_digest = None;
                verifier.clear_stale_pngs();
            }
        }

        let turn_tool_count = outcomes.len();
        for (tc, out, tool_wall_ms, bench_rows, capture_digest) in outcomes {
            for rec in bench_rows {
                for f in &rec.mutated_files {
                    mutated_files.insert(f.clone());
                }
                hooks.emit_stream(LoopStreamEvent::ChildEvent {
                    turn,
                    child_id: rec.task_id.clone(),
                    label: rec.task_type.clone(),
                    kind: "task".to_string(),
                    status: rec.exit_reason.clone(),
                    detail: serde_json::to_value(&rec).ok(),
                });
                hooks.emit_sink(
                    &opts.session_id,
                    EventPayload::ChildEvent {
                        child_id: rec.task_id.clone(),
                        label: rec.task_type.clone(),
                        child_kind: "task".to_string(),
                        status: rec.exit_reason.clone(),
                        detail: serde_json::to_value(&rec).ok(),
                    },
                );
                log.record_task_bench(turn, &rec);
                task_bench.push(rec);
            }
            time_breakdown.tool_wall_ms = time_breakdown.tool_wall_ms.saturating_add(tool_wall_ms);
            {
                let entry = tool_stats.entry(tc.name.clone()).or_default();
                entry.calls += 1;
                if !out.ok {
                    entry.errors += 1;
                }
                if out.timed_out {
                    entry.timeouts += 1;
                }
                entry.total_wall_ms = entry.total_wall_ms.saturating_add(tool_wall_ms);
            }
            if tc.name == "edit" {
                edit_stats.record(out.ok, out.match_kind, out.error_class);
            }
            if out.ok && out.mutated_workspace {
                unverified_edit_epoch = unverified_edit_epoch.saturating_add(1);
            } else if tc.name == "bash" && out.ok {
                last_verified_epoch = unverified_edit_epoch;
            }
            let png_sha = out.attached_png.as_ref().map(|(_, p)| p.sha256.clone());
            let preview = bounded_tool_preview(&out.output, 600);
            log.record_tool_result(
                turn,
                &tc.id,
                &tc.name,
                out.ok,
                out.output.len(),
                tool_wall_ms,
                out.exit_code,
                out.timed_out,
                png_sha.as_deref(),
                out.match_kind,
                out.error_class,
                preview.as_deref(),
            );
            let raw_output_bytes = out.output.len() as u64;
            let op_key = if tc.name == "spawn_agent" { "task".to_string() } else { tc.name.clone() };
            let attached_media_tokens: u64 = out
                .attached_png
                .as_ref()
                .map(|(_, p)| alex_agentd::alex_llm::estimate_image_tokens(p.width, p.height))
                .unwrap_or(0);
            if let Some((label, png)) = out.attached_png {
                gate.record_png_inspected_with_digest(capture_digest.as_deref(), &opts.workspace);
                // Only full-frame `view_image` PNGs feed the Visual Verifier (never `zoom_image` crops).
                // Bind each PNG to the workspace digest sampled at capture time: if a subsequent tool
                // (including `bash`) mutated the workspace in the same batch, discard the stale PNG.
                if tc.name != "zoom_image" && !label.contains("#zoom(") {
                    if capture_digest.as_deref() == Some(last_seen_digest.as_str()) {
                        verifier.record_png(label.clone(), png.clone());
                        last_png_digest = capture_digest;
                    } else {
                        last_png_digest = None;
                    }
                }
                pending_pngs.push((label, png));
            }
            // If a mutating tool ran AFTER an earlier `view_image` in the SAME sequential tool batch,
            // invalidate the pre-edit PNG so strict verification never approves a stale capture.
            if out.ok && out.mutated_workspace {
                last_png_digest = None;
                verifier.clear_stale_pngs();
            }
            if !out.attached_media.is_empty() {
                pending_media.extend(out.attached_media);
            }
            let mut tool_content = out.output;
            if hooks.mcp_vision_passthrough && out.ok {
                let (compacted, mcp_media) = extract_mcp_vision_attachments(&tc.name, &tool_content);
                if !mcp_media.is_empty() {
                    tool_content = compacted;
                    pending_media.extend(mcp_media);
                }
            }
            if let Some(dg) = dataguard.as_mut()
                && out.error_class != Some("dataguard_denied")
            {
                let raw_json_val = serde_json::from_str::<Value>(tool_content.trim()).ok();
                match dg.after_tool_result(&dg_session_id, &tc.name, &tool_content).await {
                    Ok(crate::dataguard_bridge::ToolResultDisposition::Allow(scrubbed)) => {
                        if let Some(parsed_val) = raw_json_val {
                            turn_tool_payloads.push(parsed_val);
                        }
                        tool_content = scrubbed;
                    }
                    Ok(crate::dataguard_bridge::ToolResultDisposition::Withheld {
                        violation_code,
                        reason,
                        diagnostic,
                    }) => {
                        log.write_record(&json!({
                            "type": "dataguard_tool_result_withheld",
                            "ts_utc_ms": utc_ms(),
                            "turn": turn,
                            "tool": tc.name,
                            "tool_call_id": tc.id,
                            "violation_code": violation_code,
                            "reason": reason,
                        }));
                        // NEVER retain or fall back to raw tool output on explicit policy withholding!
                        tool_content = diagnostic;
                    }
                    Err(err) if dg.fail_closed => {
                        dg.close_session(&dg_session_id).await;
                        return Err(err.context("DataGuard after_tool_result failed (fail_closed=true)"));
                    }
                    Err(_) => {
                        // Fail-open strictly for RPC transport errors (not policy denials).
                        if let Some(parsed_val) = raw_json_val {
                            turn_tool_payloads.push(parsed_val);
                        }
                    }
                }
            }
            if out.ok {
                last_fail_sig = None;
                consecutive_fail_streak = 0;
                if out.mutated_workspace
                    && matches!(tc.name.as_str(), "write" | "edit")
                    && let Ok(v) = serde_json::from_str::<Value>(&tc.arguments)
                    && let Some(p) = v.get("path").or_else(|| v.get("file_path")).and_then(Value::as_str)
                {
                    mutated_files.insert(p.trim().to_string());
                }
            } else {
                let err_head = first_error_line(&tool_content);
                let sig = (tc.name.clone(), fnv1a_64(tc.arguments.as_bytes()), fnv1a_64(err_head.as_bytes()));
                if last_fail_sig.as_ref() == Some(&sig) {
                    consecutive_fail_streak += 1;
                } else {
                    last_fail_sig = Some(sig);
                    consecutive_fail_streak = 1;
                }
                // P1-5: Remind with fresh factual context on 3x repeated identical failure — NEVER hard-stop!
                if consecutive_fail_streak >= 3 && consecutive_fail_streak.is_multiple_of(3) {
                    recovery_stats.stuck_hints += 1;
                    log.write_record(&json!({
                        "type": "stuck_hint",
                        "ts_utc_ms": utc_ms(),
                        "turn": turn,
                        "tool": tc.name,
                        "streak": consecutive_fail_streak,
                    }));
                    tool_content.push_str(&format!(
                        "\n\n<stuck_hint tool=\"{}\" streak=\"{consecutive_fail_streak}\">\n\
                         This exact `{}` call has failed {consecutive_fail_streak} consecutive times with the same error.\n\
                         Do not repeat the identical call again: inspect the current file contents, directory state, or command stderr directly and try a different approach.\n\
                         </stuck_hint>",
                        tc.name, tc.name
                    ));
                }
            }
            let rec_label = if out.ok {
                format!("t{turn}:{} ok", tc.name)
            } else {
                format!("t{turn}:{} err({})", tc.name, first_error_line(&tool_content))
            };
            if recent_tool_outcomes.len() >= 5 {
                recent_tool_outcomes.pop_front();
            }
            recent_tool_outcomes.push_back(rec_label);

            let msg = ChatMessage::Tool {
                tool_call_id: tc.id,
                name: tc.name,
                content: tool_content,
            };
            let msg_tokens = estimate_messages_tokens(std::slice::from_ref(&msg), &[]);
            let injected = msg_tokens.saturating_add(attached_media_tokens);
            {
                let op_row = economics.by_operation.entry(op_key.clone()).or_default();
                op_row.calls += 1;
                op_row.wall_ms = op_row.wall_ms.saturating_add(tool_wall_ms);
                op_row.output_bytes = op_row.output_bytes.saturating_add(raw_output_bytes);
                op_row.injected_tokens = op_row.injected_tokens.saturating_add(injected);
                let active_entry = active_op_tokens.entry(op_key).or_insert(0);
                *active_entry = active_entry.saturating_add(injected);
            }
            *known_input_tokens = known_input_tokens.saturating_add(msg_tokens);
            messages.push(msg);
            if dataguard.is_some() {
                TurnProgress::sync_messages(&opts.turn_progress, messages, *known_input_tokens);
            }
        }
        let (spawned_in_turn, peak_in_turn) = turn_subagents.snapshot();
        if spawned_in_turn > 0 {
            orch.subagents_spawned += spawned_in_turn;
            orch.max_parallel_subagents = orch.max_parallel_subagents.max(peak_in_turn);
        }
        if peak_in_turn >= 2 || turn_tool_count >= 2 {
            orch.parallel_tool_batches += 1;
        }

        // Attach all lossless PNG frames inline behind REATTACH_BOUNDARY with turn & freshness metadata,
        // deduplicating identical live PNG sha256s with a compact text back-reference (Lab Job 38 H-a).
        if !pending_pngs.is_empty() {
            let after_last_edit = if gate.config.enabled {
                if gate.last_png_digest.as_deref() == Some(last_seen_digest.as_str()) { "yes" } else { "no" }
            } else {
                "yes"
            };
            let png_msg = build_pending_png_message(
                pending_pngs,
                turn,
                after_last_edit,
                messages,
                &pending_media,
                media_budget_bytes,
                &mut live_png_turns,
            );
            *known_input_tokens = known_input_tokens.saturating_add(estimate_messages_tokens(std::slice::from_ref(&png_msg), &[]));
            messages.push(png_msg);
        }
        if !pending_media.is_empty() {
            let mut parts: Vec<ContentPart> = Vec::with_capacity(pending_media.len() * 2 + 1);
            parts.push(ContentPart::Text(REATTACH_BOUNDARY.to_string()));
            for (label, part) in pending_media {
                parts.push(ContentPart::Text(format!("Inline multimodal attachment `{label}`:")));
                parts.push(part);
            }
            let media_msg = ChatMessage::User { parts };
            *known_input_tokens = known_input_tokens.saturating_add(estimate_messages_tokens(std::slice::from_ref(&media_msg), &[]));
            messages.push(media_msg);
        }

        // P1-1: Append compact `<bg_exit>` notifications for any background PTY sessions that finished
        // between turns (append-only tail -> zero KV prefix invalidation, zero polling turns!).
        let bg_exits = tool_ctx.drain_background_exits();
        if !bg_exits.is_empty() {
            let mut bg_blocks = Vec::with_capacity(bg_exits.len());
            for ev in &bg_exits {
                log.write_record(&json!({
                    "type": "bg_exit",
                    "ts_utc_ms": utc_ms(),
                    "turn": turn,
                    "session_id": ev.session_id,
                    "exit_code": ev.exit_code,
                }));
                let block = if ev.tail.trim().is_empty() {
                    format!("<bg_exit session=\"{}\" exit_code=\"{}\"/>", ev.session_id, ev.exit_code)
                } else {
                    format!(
                        "<bg_exit session=\"{}\" exit_code=\"{}\">\n{}\n</bg_exit>",
                        ev.session_id,
                        ev.exit_code,
                        ev.tail.trim_end()
                    )
                };
                bg_blocks.push(block);
            }
            let bg_msg = ChatMessage::user_text(bg_blocks.join("\n"));
            *known_input_tokens = known_input_tokens.saturating_add(estimate_messages_tokens(std::slice::from_ref(&bg_msg), &[]));
            messages.push(bg_msg);
        }

        // P1-5: Non-blocking 10-turn budget notice on long runs so the agent finishes & verifies cleanly.
        if opts.max_turns >= 25 && opts.max_turns.saturating_sub(turn) == 10 && !budget_notice_sent {
            budget_notice_sent = true;
            let notice = ChatMessage::user_text(format_user_turn_with_context(
                &["<budget_notice remaining_turns=\"10\">\n10 turns remaining before max_turns.\n</budget_notice>".to_string()],
                "Prioritize completing core requirements, verifying your final workspace state on disk, and delivering a concise final summary.",
            ));
            *known_input_tokens = known_input_tokens.saturating_add(estimate_messages_tokens(std::slice::from_ref(&notice), &[]));
            messages.push(notice);
        }

        last_clean_len = messages.len();
        TurnProgress::sync_messages(&opts.turn_progress, messages, *known_input_tokens);

        // Under `--max-turns 0` (flexible mode), guard only against a pure infinite identical-failure loop.
        if opts.flexible_turns && consecutive_fail_streak >= 15 {
            status = "flexible_fail_loop".to_string();
            final_answer = format!(
                "Stopped flexible-turn loop on turn {turn} after {consecutive_fail_streak} consecutive identical tool failures."
            );
            break;
        }

        if turn == opts.max_turns {
            status = "max_turns_reached".to_string();
        }
    }

    if let Some(h) = pending_prewarm.take() {
        h.abort();
    }

    // Structured zero-tool worker auto-handoff BEFORE DataGuard outbound verification so any
    // generated handoff text passes through DataGuard policy & unscrubbing. Triggered when a
    // disposable subagent hits `max_turns_reached`, `worker_window_exhausted`, or finishes with a
    // truncated JSON fragment (NOT on `llm_error`). Always bounded by a wall-clock deadline and
    // paired with the deterministic `<worker_handoff>` block in `run_single_subagent_worker`.
    let mut final_is_truncated = looks_like_truncated_json(&final_answer);
    let needs_llm_handoff = (status == "max_turns_reached" && completed_llm_turns > 0)
        || (status == "worker_window_exhausted" && completed_llm_turns > 0)
        || (status == "completed" && final_is_truncated);
    if let Some((_, hard_window)) = opts.single_window_budget
        && needs_llm_handoff
    {
        const HANDOFF_MAX_TOKENS: u32 = 1_024;
        const HANDOFF_WALL_TIMEOUT: Duration = Duration::from_secs(30);
        let handoff_window = effective_ctx_window.min(hard_window);
        let est_before_handoff = estimate_messages_tokens(messages, &[]).max(*known_input_tokens);
        let handoff_user_msg = ChatMessage::user_text(format_user_turn_with_context(
            &[format!(
                "<auto_handoff status=\"{status}\" turns=\"{turns}/{}\" context_tokens=\"{est_before_handoff}/{handoff_window}\">\n\
                 Your worker budget ended before a normal completion. Tools are now disabled.\n\
                 </auto_handoff>",
                opts.max_turns
            )],
            "Provide a concise plain-text handoff (NO tool calls, NO raw partial JSON) listing: (1) completed edits/files touched, (2) verification status, and (3) exact remaining work for the orchestrator.",
        ));
        let handoff_msg_delta = estimate_messages_tokens(std::slice::from_ref(&handoff_user_msg), &[]);
        let mut handoff_msgs = messages.clone();
        // Enforce the configured inline media byte budget on the handoff clone BEFORE dispatch
        // (e.g. if the worker's final turn attached a large PNG right before exiting on max_turns).
        let handoff_media_budget = opts
            .max_media_request_bytes
            .unwrap_or(DEFAULT_MAX_MEDIA_REQUEST_BYTES);
        let handoff_media_rep = prune_oldest_media_for_budget(
            &mut handoff_msgs,
            handoff_media_budget,
            MEDIA_BUDGET_KEEP_NEWEST_PNGS,
            "worker handoff media byte budget",
        );
        if handoff_media_budget > 0 && handoff_media_rep.bytes_after > handoff_media_budget {
            // Even the newest <=4 PNGs exceed the byte cap (e.g. a single oversized final-turn
            // screenshot); drop remaining inline media for the text-only handoff so it cannot 400.
            let _ = prune_oldest_media_for_budget(
                &mut handoff_msgs,
                handoff_media_budget,
                0,
                "worker handoff media byte budget",
            );
        }
        handoff_msgs.push(handoff_user_msg);
        // Always coalesce adjacent User messages (e.g. final-turn PNG attachment or recovery nudge
        // followed by `<auto_handoff>`) so every handoff path preserves strict role alternation.
        coalesce_adjacent_user_messages(&mut handoff_msgs);
        let handoff_max_tokens = HANDOFF_MAX_TOKENS.min(client.config.max_tokens);
        let max_handoff_input = (handoff_window as u64)
            .saturating_sub(handoff_max_tokens as u64)
            .saturating_sub(CONTEXT_SAFETY_MARGIN);
        let local_before_trim = estimate_messages_tokens(&handoff_msgs, &[]);
        let mut est_handoff_input = local_before_trim
            .max(est_before_handoff.saturating_add(handoff_msg_delta));
        if est_handoff_input > max_handoff_input
            && matches!(status.as_str(), "worker_window_exhausted" | "max_turns_reached")
            && max_handoff_input > 0
        {
            // Account for tokenizer drift between server-measured prompt tokens and our local
            // estimator so we NEVER resend an unchanged overflowing payload.
            let drift_num = est_handoff_input.max(local_before_trim);
            let drift_den = local_before_trim.max(1);
            let local_target = if drift_num > drift_den {
                max_handoff_input.saturating_mul(drift_den) / drift_num
            } else {
                max_handoff_input
            };
            trim_handoff_messages_to_fit(&mut handoff_msgs, local_target, true);
            coalesce_adjacent_user_messages(&mut handoff_msgs);
            let local_after_trim = estimate_messages_tokens(&handoff_msgs, &[]);
            est_handoff_input = if drift_num > drift_den {
                local_after_trim
                    .saturating_mul(drift_num)
                    .div_ceil(drift_den)
                    .max(local_after_trim)
            } else {
                local_after_trim
            };
        }
        if est_handoff_input <= max_handoff_input && max_handoff_input > 0 {
            let handoff_opts = StreamTurnOpts {
                known_input_tokens: Some(est_handoff_input),
                context_window_override: Some(handoff_window),
                overrides: RequestOverrides {
                    thinking_override: Some(ThinkingLevel::Off),
                    max_tokens_override: Some(handoff_max_tokens),
                    disable_tools: true,
                    ..RequestOverrides::default()
                },
                session_id: Some(opts.session_id.clone()),
                parent_session_id: opts.parent_session_id.clone(),
                alex_role: Some(opts.alex_role),
                alex_speed: Some(if opts.fast { "fast" } else { "standard" }),
                alex_lane: Some("coding"),
                alex_turn: Some(turns.saturating_add(1)),
                alex_turn_kind: Some("worker_handoff"),
                context_budget_hint: Some(handoff_window as u64),
                replay_after_deltas: false,
                max_transient_attempts: 1,
                ..StreamTurnOpts::default()
            };
            let h_started = Instant::now();
            match tokio::time::timeout(
                HANDOFF_WALL_TIMEOUT,
                client.stream_turn_with_opts(&handoff_msgs, &[], handoff_opts, |_| {}),
            )
            .await
            {
                Ok(Ok(h_turn)) => {
                    transport_retries =
                        transport_retries.saturating_add(h_turn.timing.transport_retries);
                    time_breakdown.llm_wall_ms =
                        time_breakdown.llm_wall_ms.saturating_add(h_turn.timing.wall_ms);
                    time_breakdown.retry_outage_ms = time_breakdown
                        .retry_outage_ms
                        .saturating_add(h_turn.timing.retry_outage_ms);
                    if let Some(sa) = &h_turn.timing.gateway_headers.x_alex_speed_applied {
                        economics.speed_applied = Some(sa.clone());
                    }
                    if let Some(c) = h_turn.timing.gateway_headers.x_alex_cost_usd {
                        *economics.parent_cost_usd.get_or_insert(0.0) += c;
                    }
                    if let Some(w) = h_turn.timing.gateway_headers.x_alex_energy_wh {
                        *economics.parent_energy_wh.get_or_insert(0.0) += w;
                    }
                    economics.kv_cache_avoided_prefill_tokens = economics
                        .kv_cache_avoided_prefill_tokens
                        .saturating_add(h_turn.usage.cached_tokens);
                    peak_context_tokens = peak_context_tokens.max(h_turn.usage.prompt_tokens);
                    total_usage.add(&h_turn.usage);
                    turn_latencies.push(TurnLatency {
                        turn: turns.saturating_add(1),
                        wall_ms: h_turn.timing.wall_ms,
                        http_headers_ms: h_turn.timing.http_headers_ms,
                        ttft_ms: h_turn.timing.ttft_ms,
                        first_answer_ms: h_turn.timing.first_answer_ms,
                        decode_tok_s: h_turn.timing.decode_tok_s,
                        e2e_tok_s: h_turn.timing.e2e_tok_s,
                        prompt_tokens: h_turn.usage.prompt_tokens,
                        cached_tokens: h_turn.usage.cached_tokens,
                        kv_hit_pct: if h_turn.usage.cached_tokens_reported
                            && h_turn.usage.prompt_tokens > 0
                        {
                            Some(
                                ((h_turn.usage.cached_tokens as f64
                                    / h_turn.usage.prompt_tokens as f64)
                                    * 100.0)
                                    .clamp(0.0, 100.0),
                            )
                        } else {
                            None
                        },
                        predicted_kv_hit_pct: None,
                        compacted_before_turn: false,
                        completion_tokens: h_turn.usage.completion_tokens,
                        reasoning_tokens: h_turn.usage.reasoning_tokens,
                        gateway_headers: h_turn.timing.gateway_headers.clone(),
                    });
                    let h_text = h_turn.content.trim();
                    let h_length_cut = h_turn.finish_reason.as_deref() == Some("length");
                    if !h_text.is_empty() && !h_length_cut && !looks_like_truncated_json(h_text) {
                        final_answer = h_text.to_string();
                        final_is_truncated = false;
                    }
                }
                Ok(Err(_)) | Err(_) => {
                    time_breakdown.llm_wall_ms = time_breakdown
                        .llm_wall_ms
                        .saturating_add(h_started.elapsed().as_millis() as u64);
                }
            }
        }
    }
    if opts.single_window_budget.is_some() && status == "completed" && final_is_truncated {
        // Recovery was skipped, timed out, errored, or remained truncated: never report `ok=true`
        // for an unrecovered truncated JSON fragment!
        status = "truncated_output".to_string();
    }

    // Optional RFC 0003 Outbound Post-Flight Wave (deterministic oracles + System-1 rewrite + unscrub).
    if let Some(dg) = dataguard.as_mut() {
        if !final_answer.is_empty() {
            match dg
                .outbound(&dg_session_id, &final_answer, None, turn_tool_payloads, true)
                .await
            {
                Ok(alex_protocol::dataguard::DataGuardRpcResponse::OutboundResult {
                    action,
                    final_text,
                    violation_code,
                    reason,
                    oracle_failures,
                    unscrubbed,
                    orphan_tags,
                    wave_metrics,
                    enforcement_mode,
                    flagged,
                    would_action,
                    alarm_triggered,
                    alarm_channel,
                }) => {
                    log.write_record(&json!({
                        "type": "dataguard_outbound",
                        "ts_utc_ms": utc_ms(),
                        "action": action,
                        "violation_code": violation_code,
                        "oracle_failures": oracle_failures,
                        "unscrubbed": unscrubbed,
                        "orphan_tags": orphan_tags,
                        "wave_metrics": wave_metrics,
                        "enforcement_mode": enforcement_mode,
                        "flagged": flagged,
                        "would_action": would_action,
                        "alarm_triggered": alarm_triggered,
                        "alarm_channel": alarm_channel,
                    }));
                    match action {
                        alex_protocol::dataguard::OutboundAction::Allow
                        | alex_protocol::dataguard::OutboundAction::Rewrite => {
                            final_answer = final_text;
                        }
                        alex_protocol::dataguard::OutboundAction::Block => {
                            status = "dataguard_outbound_blocked".to_string();
                            final_answer = format!(
                                "Response blocked by DataGuard/System-1 post-flight gate ({}: {}).",
                                violation_code.as_deref().unwrap_or("COMPLIANCE"),
                                reason.as_deref().unwrap_or("policy violation")
                            );
                        }
                        alex_protocol::dataguard::OutboundAction::Escalate => {
                            status = "dataguard_outbound_escalated".to_string();
                            final_answer = if final_text.is_empty() {
                                format!(
                                    "Escalated to human operator ({}: {}).",
                                    violation_code.as_deref().unwrap_or("ESCALATE"),
                                    reason.as_deref().unwrap_or("compliance escalation")
                                )
                            } else {
                                final_text
                            };
                        }
                    }
                }
                Ok(alex_protocol::dataguard::DataGuardRpcResponse::Error { message, .. }) => {
                    if dg.fail_closed {
                        dg.close_session(&dg_session_id).await;
                        return Err(anyhow::anyhow!(
                            "DataGuard outbound error (fail_closed=true): {message}"
                        ));
                    }
                }
                Err(err) if dg.fail_closed => {
                    dg.close_session(&dg_session_id).await;
                    return Err(err.context("DataGuard outbound failed (fail_closed=true)"));
                }
                Err(_) => {}
                _ => {}
            }
        }
        dg.close_session(&dg_session_id).await;
    }

    recovery_stats.spiral_recoveries = turn_guard.stats.spiral_recoveries;
    recovery_stats.length_resumes = turn_guard.stats.length_resumes;
    recovery_stats.empty_nudges = turn_guard.stats.empty_nudges;
    recovery_stats.verification_reminders = verification_reminders_sent as u64;

    economics.finalize(&task_bench);
    let visual_qc_passed = (!gate.config.enabled || gate.passed)
        && status == "completed"
        && (!opts.role_policy.strict_verifier_gate
            || !verifier.config.enabled
            || verifier.status == "approved");
    Ok(LoopOutcome {
        status,
        turns,
        peak_context_tokens,
        final_answer,
        final_reasoning,
        usage: total_usage,
        orch,
        edit_stats,
        time_breakdown,
        incident_stats,
        recovery_stats,
        tool_stats,
        task_bench,
        economics,
        kv_thrash_turns,
        visual_qc_passed,
        gate_checked: gate.gate_checked,
        gate_blocks: gate.blocks as u64,
        transport_retries,
        media_degraded,
        turn_retries: turn_guard.stats,
        verifier_calls: verifier.calls,
        verifier_rejects: verifier.rejects,
        verifier_status: verifier.status,
        verifier_last_reason: verifier.last_reason,
        verifier_history: verifier.history,
        verifier_prefill_tokens: verifier.prefill_tokens,
        delegation_latched_off,
        pngs_inspected: gate.pngs_inspected,
        turn_latencies,
        mutated_files: mutated_files.into_iter().collect(),
        recent_tool_outcomes: recent_tool_outcomes.into_iter().collect(),
        effective_context_window: effective_ctx_window,
        last_ttft_ms,
        last_decode_tok_s,
        observed_http_status,
        observed_retries,
        error_detail,
        cancelled,
    })
    })
}

fn record_compaction_in_economics(
    economics: &mut EconomicsLedger,
    active_op_tokens: &mut BTreeMap<String, u64>,
    wall_ms: u64,
    before_tokens: u64,
    after_tokens: u64,
) {
    let row = economics.by_operation.entry("compaction".to_string()).or_default();
    row.calls += 1;
    row.wall_ms = row.wall_ms.saturating_add(wall_ms);
    if before_tokens > 0 {
        let retain = (after_tokens as f64 / before_tokens as f64).clamp(0.0, 1.0);
        for v in active_op_tokens.values_mut() {
            *v = ((*v as f64) * retain).round() as u64;
        }
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn snapshot_file_for_diff(workspace: &std::path::Path, raw_args: &str) -> Option<(String, PathBuf, String)> {
    const MAX_DIFF_BYTES: u64 = 256 * 1024;
    let v: Value = serde_json::from_str(raw_args).ok()?;
    let rel = v.get("path").or_else(|| v.get("file_path")).and_then(Value::as_str)?.trim().to_string();
    if rel.is_empty() {
        return None;
    }
    let candidate = workspace.join(&rel);
    let root = workspace.canonicalize().ok()?;
    let before = if candidate.exists() {
        let canon = candidate.canonicalize().ok()?;
        if !canon.starts_with(&root) {
            return None;
        }
        let meta = std::fs::metadata(&canon).ok()?;
        if meta.len() > MAX_DIFF_BYTES {
            return None;
        }
        std::fs::read_to_string(&canon).ok()?
    } else {
        String::new()
    };
    Some((rel, candidate, before))
}

/// Strip harness-injected XML context blocks (`<workspace_context>`, `<available_capabilities>`,
/// `<project_instructions>`, `<available_skills>`, `<available_task_types>`, `<available_workflows>`)
/// from a DataGuard-scrubbed initial user message so an independent Visual Verifier receives only
/// the scrubbed user task text without local workspace metadata leakage or prefix truncation.
fn strip_harness_context_prefixes(scrubbed: &str) -> String {
    let mut rest = scrubbed.trim_start();
    const TAGS: &[&str] = &[
        "environment",
        "workspace_instructions",
        "workspace_context",
        "available_capabilities",
        "project_instructions",
        "available_skills",
        "available_task_types",
        "available_workflows",
    ];
    loop {
        let mut stripped = false;
        for tag in TAGS {
            let open = format!("<{tag}");
            let close = format!("</{tag}>");
            if let Some(after_open) = rest.strip_prefix(&open)
                && after_open
                    .chars()
                    .next()
                    .is_some_and(|c| c == '>' || c.is_ascii_whitespace())
                && let Some(end_idx) = rest.find(&close)
            {
                rest = rest[end_idx + close.len()..].trim_start();
                stripped = true;
                break;
            }
        }
        if !stripped {
            break;
        }
    }
    rest.to_string()
}

fn coalesce_adjacent_user_messages(messages: &mut Vec<ChatMessage>) {
    let mut out: Vec<ChatMessage> = Vec::with_capacity(messages.len());
    for msg in messages.drain(..) {
        match (out.last_mut(), msg) {
            (Some(ChatMessage::User { parts: prev }), ChatMessage::User { parts: next }) => {
                if !prev.is_empty() && !next.is_empty() {
                    prev.push(ContentPart::Text("\n\n".to_string()));
                }
                prev.extend(next);
            }
            (_, other) => out.push(other),
        }
    }
    *messages = out;
}

fn prepend_user_text(msg: &mut ChatMessage, prefix: &str) {
    if let ChatMessage::User { parts } = msg {
        parts.insert(0, ContentPart::Text(prefix.to_string()));
    }
}

fn trim_handoff_messages_to_fit(
    handoff_msgs: &mut Vec<ChatMessage>,
    max_input_tokens: u64,
    force_reduce: bool,
) {
    let initial_est = estimate_messages_tokens(handoff_msgs, &[]);
    if !force_reduce && initial_est <= max_input_tokens {
        return;
    }
    // 1. Strip inline media attachments and compact oversized tool outputs in the throwaway clone.
    let _ = stub_images_in_messages(handoff_msgs);
    for msg in handoff_msgs.iter_mut() {
        if let ChatMessage::Tool { content, .. } = msg
            && content.len() > 600
        {
            let cut = content.floor_char_boundary(480);
            *content = format!(
                "{}… [trimmed {} bytes for bounded worker handoff]",
                &content[..cut],
                content.len() - cut
            );
        }
    }
    let after_media_trim = estimate_messages_tokens(handoff_msgs, &[]);
    if after_media_trim <= max_input_tokens && (!force_reduce || after_media_trim < initial_est) {
        return;
    }
    // 2. Drop oldest middle turns after initial (system, user) prefix on strict role-alternation
    // boundaries (`Assistant` start after initial `User`, never leaving orphan `Tool` or consecutive
    // `User` messages) while preserving the trailing `<auto_handoff>` prompt.
    let prefix_len = handoff_msgs.len().min(2);
    if handoff_msgs.len() <= prefix_len + 1 {
        return;
    }
    let last_idx = handoff_msgs.len() - 1;
    let prefix_ends_with_user = prefix_len > 0 && matches!(handoff_msgs[prefix_len - 1], ChatMessage::User { .. });
    let mut keep_start = prefix_len + 1;
    while keep_start < last_idx {
        // Advance to a valid turn start: never an orphaned `Tool` result, and never a `User`
        // directly following the initial `User` prefix.
        while keep_start < last_idx
            && (matches!(handoff_msgs[keep_start], ChatMessage::Tool { .. })
                || (prefix_ends_with_user && matches!(handoff_msgs[keep_start], ChatMessage::User { .. })))
        {
            keep_start += 1;
        }
        if keep_start >= last_idx {
            break;
        }
        let dropped = keep_start.saturating_sub(prefix_len);
        let mut candidate = Vec::with_capacity(prefix_len + (handoff_msgs.len() - keep_start));
        candidate.extend_from_slice(&handoff_msgs[..prefix_len]);
        candidate.extend_from_slice(&handoff_msgs[keep_start..]);
        if let Some(last) = candidate.last_mut() {
            prepend_user_text(
                last,
                &format!("[{dropped} earlier worker messages trimmed to fit bounded handoff budget]\n\n"),
            );
        }
        if estimate_messages_tokens(&candidate, &[]) <= max_input_tokens {
            *handoff_msgs = candidate;
            return;
        }
        keep_start += 1;
    }
    // Minimal fallback: merge the trim notice + `<auto_handoff>` into the initial User message
    // when prefix ends with User (zero consecutive User messages!).
    let tail_prompt = handoff_msgs[last_idx].clone();
    let dropped = last_idx.saturating_sub(prefix_len);
    handoff_msgs.truncate(prefix_len);
    let note = format!("\n\n[{dropped} earlier worker messages trimmed to fit bounded handoff budget]\n\n");
    if prefix_ends_with_user
        && let Some(ChatMessage::User { parts: prefix_parts }) = handoff_msgs.last_mut()
        && let ChatMessage::User { parts: tail_parts } = tail_prompt
    {
        prefix_parts.push(ContentPart::Text(note));
        prefix_parts.extend(tail_parts);
    } else {
        let mut final_msg = tail_prompt;
        prepend_user_text(&mut final_msg, &note);
        handoff_msgs.push(final_msg);
    }
}

fn parse_task_files_field(id: &str, raw: Option<&Value>) -> std::result::Result<Vec<String>, String> {
    match raw {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for (i, item) in arr.iter().enumerate() {
                let Some(s) = item.as_str() else {
                    return Err(format!(
                        "task {id:?} `files[{i}]` must be a string path, got {item}"
                    ));
                };
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.to_string());
                }
            }
            Ok(out)
        }
        Some(Value::String(raw_str)) => {
            let trimmed = raw_str.trim();
            if trimmed.is_empty() {
                return Ok(Vec::new());
            }
            if trimmed.starts_with('[') {
                match serde_json::from_str::<Vec<String>>(trimmed) {
                    Ok(parsed) => Ok(parsed
                        .into_iter()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()),
                    Err(e) => Err(format!(
                        "task {id:?} `files` contains malformed JSON array string ({e}); pass a JSON array of file path strings"
                    )),
                }
            } else {
                Err(format!(
                    "task {id:?} `files` must be a JSON array of file path strings (or valid JSON array string), got {raw_str:?}"
                ))
            }
        }
        Some(other) => Err(format!(
            "task {id:?} `files` must be a JSON array of file path strings, got {other}"
        )),
    }
}

fn looks_like_truncated_json(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || !(t.starts_with('{') || t.starts_with('[')) {
        return false;
    }
    // Use `serde_json`'s EOF classification directly: catches bare `{`, `[`, partial objects,
    // and arrays cut mid-literal (`[tru`, `[fals`, `[nu`, `[true,`), while ordinary bracket-
    // prefixed prose (`[P1] Fix ...`, `[Summary] ...`, `[1] Verified`, `[docs](...)`) fails with
    // syntax/trailing errors (`is_eof() == false`) and is never misclassified.
    matches!(serde_json::from_str::<Value>(t), Err(err) if err.is_eof())
}

fn is_task_tool(name: &str) -> bool {
    matches!(name, "task" | "spawn_agent")
}

fn should_fallback_worker_model(status: &str, turns: u64, prompt_tokens: u64, answer: &str) -> bool {
    if status != "llm_error" || turns > 1 || prompt_tokens > 0 {
        return false;
    }
    let lower = answer.to_ascii_lowercase();
    lower.contains("403")
        || lower.contains("404")
        || lower.contains("not found")
        || lower.contains("unauthorized")
        || lower.contains("allowlist")
        || lower.contains("invalid model")
        || lower.contains("does not exist")
}

#[derive(Debug)]
struct ValidatedWorkerTask {
    id: String,
    task_type_name: String,
    task_type_prompt: String,
    display_role: String,
    objective: String,
    owned_files: Vec<String>,
    read_only: bool,
    max_turns: u64,
    soft_context_tokens: u64,
    resolved_target: ResolvedRoleTarget,
}

struct SingleWorkerOutput {
    id: String,
    task_type: String,
    worker_model: String,
    ok: bool,
    status: String,
    final_answer: String,
    summary: String,
    session_log: String,
    bench_rec: TaskBenchRecord,
}

#[derive(Default)]
struct TurnSubagentMetrics {
    spawned: std::sync::atomic::AtomicU64,
    active: std::sync::atomic::AtomicU64,
    peak_active: std::sync::atomic::AtomicU64,
}

struct ActiveWorkerGuard {
    metrics: Arc<TurnSubagentMetrics>,
}

impl Drop for ActiveWorkerGuard {
    fn drop(&mut self) {
        self.metrics.active.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

impl TurnSubagentMetrics {
    fn enter(self: &Arc<Self>) -> ActiveWorkerGuard {
        use std::sync::atomic::Ordering;
        self.spawned.fetch_add(1, Ordering::Relaxed);
        let cur = self.active.fetch_add(1, Ordering::AcqRel) + 1;
        let mut prev = self.peak_active.load(Ordering::Acquire);
        while cur > prev {
            match self.peak_active.compare_exchange_weak(
                prev,
                cur,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => prev = actual,
            }
        }
        ActiveWorkerGuard {
            metrics: Arc::clone(self),
        }
    }

    fn snapshot(&self) -> (u64, u64) {
        use std::sync::atomic::Ordering;
        (
            self.spawned.load(Ordering::Acquire),
            self.peak_active.load(Ordering::Acquire),
        )
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_single_subagent_worker(
    parent_cfg: AlexLlmConfig,
    parent_ctx: Arc<ToolContext>,
    plog: SessionLog,
    sem_global: Arc<Semaphore>,
    sem_batch: Arc<Semaphore>,
    fast: bool,
    include_capabilities: bool,
    batch_size: usize,
    task_types_c: Arc<TaskTypeRegistry>,
    workflows_c: Arc<WorkflowRegistry>,
    role_policy: Arc<RolePolicy>,
    view_c: LiveView,
    parent_session_id: String,
    tui_run_id: Option<String>,
    ws: PathBuf,
    task: ValidatedWorkerTask,
    subagent_metrics: Arc<TurnSubagentMetrics>,
    max_media_request_bytes: Option<usize>,
) -> SingleWorkerOutput {
    let ValidatedWorkerTask {
        id,
        task_type_name,
        task_type_prompt,
        display_role,
        objective,
        owned_files,
        read_only,
        max_turns,
        soft_context_tokens,
        resolved_target,
    } = task;
    let parent_model = parent_cfg.model.clone();
    let target_worker_model = resolved_target.model.clone();
    static WORKER_INSTANCE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let inst_seq = WORKER_INSTANCE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let rid = format!("{parent_session_id}-{id}-{}-{inst_seq}", utc_ms() % 100_000);

    let _batch_permit = sem_batch.acquire_owned().await.expect("batch semaphore open");
    let _global_permit = sem_global.acquire_owned().await.expect("semaphore open");
    let _active_worker_guard = subagent_metrics.enter();
    view_c.on_subagent_start_scoped(&id, Some(&rid), tui_run_id.as_deref(), &display_role);
    let sub_log = match plog.open_subagent(&id) {
        Ok(l) => l,
        Err(e) => {
            let rec = TaskBenchRecord {
                task_id: id.clone(),
                task_type: task_type_name.clone(),
                parent_model,
                worker_model: target_worker_model.clone(),
                worker_effort: Some(resolved_target.effort.as_str().to_string()),
                worker_route: resolved_target.route.clone(),
                fast,
                speed_applied: None,
                batch_size,
                read_only,
                wall_ms: 0,
                turns: 0,
                prompt_tokens: 0,
                cached_tokens: 0,
                completion_tokens: 0,
                reasoning_tokens: 0,
                kv_hit_pct: None,
                peak_ctx_tokens: 0,
                cost_usd: None,
                energy_wh: None,
                ok: false,
                exit_reason: "log_error".to_string(),
                mutated_workspace: false,
                mutated_files: Vec::new(),
            };
            return SingleWorkerOutput {
                id,
                task_type: task_type_name,
                worker_model: target_worker_model,
                ok: false,
                status: "log_error".to_string(),
                final_answer: String::new(),
                summary: format!("failed to open task log: {e}"),
                session_log: String::new(),
                bench_rec: rec,
            };
        }
    };
    let log_path = sub_log.path().display().to_string();
    let child_ctx = match parent_ctx.child_context(read_only) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            let rec = TaskBenchRecord {
                task_id: id.clone(),
                task_type: task_type_name.clone(),
                parent_model,
                worker_model: target_worker_model.clone(),
                worker_effort: Some(resolved_target.effort.as_str().to_string()),
                worker_route: resolved_target.route.clone(),
                fast,
                speed_applied: None,
                batch_size,
                read_only,
                wall_ms: 0,
                turns: 0,
                prompt_tokens: 0,
                cached_tokens: 0,
                completion_tokens: 0,
                reasoning_tokens: 0,
                kv_hit_pct: None,
                peak_ctx_tokens: 0,
                cost_usd: None,
                energy_wh: None,
                ok: false,
                exit_reason: "ctx_error".to_string(),
                mutated_workspace: false,
                mutated_files: Vec::new(),
            };
            return SingleWorkerOutput {
                id,
                task_type: task_type_name,
                worker_model: target_worker_model,
                ok: false,
                status: "ctx_error".to_string(),
                final_answer: String::new(),
                summary: format!("failed to init task tool context: {e}"),
                session_log: log_path,
                bench_rec: rec,
            };
        }
    };

    let mut effective_worker_model = target_worker_model.clone();
    let worker_client = match role_policy.build_worker_client(&parent_cfg, &resolved_target) {
        Ok(c) => c,
        Err(e) => {
            let rec = TaskBenchRecord {
                task_id: id.clone(),
                task_type: task_type_name.clone(),
                parent_model,
                worker_model: effective_worker_model.clone(),
                worker_effort: Some(resolved_target.effort.as_str().to_string()),
                worker_route: resolved_target.route.clone(),
                fast,
                speed_applied: None,
                batch_size,
                read_only,
                wall_ms: 0,
                turns: 0,
                prompt_tokens: 0,
                cached_tokens: 0,
                completion_tokens: 0,
                reasoning_tokens: 0,
                kv_hit_pct: None,
                peak_ctx_tokens: 0,
                cost_usd: None,
                energy_wh: None,
                ok: false,
                exit_reason: "client_error".to_string(),
                mutated_workspace: false,
                mutated_files: Vec::new(),
            };
            return SingleWorkerOutput {
                id,
                task_type: task_type_name,
                worker_model: effective_worker_model,
                ok: false,
                status: "client_error".to_string(),
                final_answer: String::new(),
                summary: format!("failed to init task LLM client: {e}"),
                session_log: log_path,
                bench_rec: rec,
            };
        }
    };

    sub_log.record_meta(&rid, &ws, &worker_client.config, false, &display_role);
    sub_log.write_record(&json!({
        "type": "role_resolution",
        "ts_utc_ms": utc_ms(),
        "role": "worker",
        "task_id": id,
        "requested_model": target_worker_model,
        "effective_model": worker_client.config.model,
        "effort": worker_client.config.thinking.as_str(),
        "route": resolved_target.route,
        "base_url": worker_client.config.base_url,
        "explicit_policy": role_policy.worker_explicit,
        "fallback_reason": Value::Null,
    }));
    view_c.on_subagent_progress_scoped(
        &id,
        Some(&rid),
        tui_run_id.as_deref(),
        0,
        max_turns,
        Some(&worker_client.config.model),
        Some(worker_client.config.thinking.as_str()),
        0,
        None,
        false,
    );
    // P1-2: byte-identical worker system prompt + shared tool schema; task_type & identity sit in tail.
    let sys = build_worker_system_prompt();
    let worker_prompt = build_task_worker_initial_user_message(
        &ws,
        &id,
        &task_type_name,
        &task_type_prompt,
        read_only,
        &owned_files,
        &objective,
    );
    let task_before_digest = compute_workspace_digest(&ws);
    let started = Instant::now();
    let make_opts = || LoopOpts {
        system_prompt: sys.clone(),
        user_prompt: worker_prompt.clone(),
        raw_task_prompt: objective.clone(),
        enable_tools: true,
        allow_subagents: false,
        shared_tool_schema: true,
        include_capabilities,
        verify_after_edit: false,
        gate: GateConfig::disabled(),
        verifier: VerifierConfig::disabled(),
        max_turns,
        flexible_turns: false,
        max_parallel: 1,
        fast,
        alex_role: "subagent",
        parent_session_id: Some(parent_session_id.clone()),
        single_window_budget: Some((
            {
                let cw = worker_client.config.context_window as u64;
                let hard_cutoff = cw.saturating_sub(CONTEXT_SAFETY_MARGIN);
                let proportional_soft = (cw.saturating_mul(75)) / 100;
                let base_soft = if worker_client.config.context_window > WORKER_HARD_CONTEXT_WINDOW {
                    soft_context_tokens.max(proportional_soft)
                } else {
                    soft_context_tokens.min(proportional_soft)
                };
                base_soft.min(hard_cutoff.saturating_sub(1_024))
            },
            worker_client.config.context_window,
        )),
        task_types: task_types_c.clone(),
        workflows: workflows_c.clone(),
        agent_label: format!("task:{rid}"),
        view: view_c.clone(),
        sem: Arc::new(Semaphore::new(1)),
        run_id: rid.clone(),
        session_id: parent_session_id.clone(),
        tui_run_id: tui_run_id.clone(),
        worker_logical_id: Some(id.clone()),
        workspace: ws.clone(),
        turn_progress: None,
        role_policy: Arc::clone(&role_policy),
        compact_at_tokens: None,
        max_media_request_bytes,
        steering_queue: None,
    };

    let mut loop_res = run_loop(&worker_client, child_ctx.clone(), sub_log.clone(), make_opts()).await;

    // Graceful fallback ONLY in legacy unconfigured mode when virtual key does not allowlist
    // internal `alex-swarm` (t41h contract). Explicit worker policies NEVER silently fall back
    // to the parent model/endpoint!
    if !role_policy.worker_explicit
        && let Ok(ref res) = loop_res
        && effective_worker_model != parent_model
        && should_fallback_worker_model(&res.status, res.turns, res.usage.prompt_tokens, &res.final_answer)
    {
        let fallback_target = ResolvedRoleTarget {
            model: parent_model.clone(),
            base_url: parent_cfg.base_url.clone(),
            route: None,
            api_key_env: None,
            ..resolved_target.clone()
        };
        if let Ok(fallback_client) = role_policy.build_worker_client(&parent_cfg, &fallback_target) {
            effective_worker_model = parent_model.clone();
            sub_log.write_record(&json!({
                "type": "worker_model_fallback",
                "ts_utc_ms": utc_ms(),
                "from": target_worker_model,
                "to": effective_worker_model,
                "reason": res.final_answer,
            }));
            loop_res = run_loop(&fallback_client, child_ctx.clone(), sub_log.clone(), make_opts()).await;
        }
    }

    let task_after_digest = compute_workspace_digest(&ws);
    let task_mutated = task_before_digest.digest != task_after_digest.digest;

    match loop_res {
        Ok(res) => {
            let elapsed = started.elapsed();
            let wall_ms = elapsed.as_millis() as u64;
            let (ttft_ms, first_answer_ms, decode_tok_s, e2e_tok_s, gw) =
                summarize_run_latency(&res.turn_latencies, &res.usage, wall_ms);
            let kv_hit = compute_overall_kv_hit_pct(&res.usage);
            let cap_reason = cap_exit_reason_for_status(&res.status);
            let worker_ctx_win = worker_client.config.context_window;
            let peak_pct = compute_context_pct(res.peak_context_tokens, worker_ctx_win);
            let single_win = res.recovery_stats.compactions == 0 && res.status == "completed";
            sub_log.record_summary(
                &res.status,
                cap_reason.as_deref(),
                res.turns,
                wall_ms,
                ttft_ms,
                first_answer_ms,
                decode_tok_s,
                e2e_tok_s,
                &gw,
                &res.usage,
                kv_hit,
                res.kv_thrash_turns,
                &res.edit_stats,
                &res.orch,
                &res.time_breakdown,
                &res.incident_stats,
                &res.recovery_stats,
                &res.tool_stats,
                fast,
                1,
                res.peak_context_tokens,
                peak_pct,
                single_win,
                &[],
                &res.economics,
            );
            // Honest worker status (fixes B1): ONLY `completed` counts as ok:true!
            let truncated_output =
                res.status == "truncated_output" || looks_like_truncated_json(&res.final_answer);
            let worker_ok = res.status == "completed" && !truncated_output;
            view_c.on_subagent_end_scoped(
                &id,
                Some(&rid),
                tui_run_id.as_deref(),
                worker_ok,
                res.turns,
                elapsed,
                &res.usage,
            );
            let reason_line = if worker_ok {
                String::new()
            } else {
                let touched = if res.mutated_files.is_empty() {
                    "none".to_string()
                } else {
                    res.mutated_files.join(", ")
                };
                let recent = if res.recent_tool_outcomes.is_empty() {
                    "none".to_string()
                } else {
                    res.recent_tool_outcomes.join(" | ")
                };
                format!(
                    "reason=task did not complete cleanly (status={})\n<worker_handoff status=\"{}\" turns=\"{}/{}\" ctx=\"{}/{} ({:.0}%)\" mutated_workspace={} truncated_output={}>\nfiles_touched: {}\nrecent_tools: {}\n</worker_handoff>\n",
                    res.status,
                    res.status,
                    res.turns,
                    max_turns,
                    res.peak_context_tokens,
                    worker_ctx_win,
                    peak_pct,
                    task_mutated,
                    truncated_output,
                    touched,
                    recent,
                )
            };
            let bounded_answer = if truncated_output {
                "[truncated partial JSON omitted; see <worker_handoff> and session log]".to_string()
            } else {
                truncate_worker_summary_tail(&res.final_answer, MAX_WORKER_SUMMARY_CHARS)
            };
            let cached_s = if res.usage.cached_tokens_reported {
                res.usage.cached_tokens.to_string()
            } else {
                "n/a".to_string()
            };
            let summary = format!(
                "status={} ok={} task_type={} worker_model={} turns={} wall_ms={} tokens(in={},cached={},out={}) session={}\n{}{}",
                res.status,
                worker_ok,
                task_type_name,
                effective_worker_model,
                res.turns,
                wall_ms,
                res.usage.uncached_input(),
                cached_s,
                res.usage.completion_tokens,
                log_path,
                reason_line,
                bounded_answer,
            );
            let bench_rec = TaskBenchRecord {
                task_id: id.clone(),
                task_type: task_type_name.clone(),
                parent_model,
                worker_model: effective_worker_model.clone(),
                worker_effort: Some(resolved_target.effort.as_str().to_string()),
                worker_route: resolved_target.route.clone(),
                fast,
                speed_applied: res.economics.speed_applied.clone(),
                batch_size,
                read_only,
                wall_ms,
                turns: res.turns,
                prompt_tokens: res.usage.prompt_tokens,
                cached_tokens: res.usage.cached_tokens,
                completion_tokens: res.usage.completion_tokens,
                reasoning_tokens: res.usage.reasoning_tokens,
                kv_hit_pct: kv_hit,
                peak_ctx_tokens: res.peak_context_tokens,
                cost_usd: res.economics.total_cost_usd,
                energy_wh: res.economics.total_energy_wh,
                ok: worker_ok,
                exit_reason: res.status.clone(),
                mutated_workspace: task_mutated,
                mutated_files: res.mutated_files,
            };
            SingleWorkerOutput {
                id,
                task_type: task_type_name,
                worker_model: effective_worker_model,
                ok: worker_ok,
                status: res.status,
                final_answer: res.final_answer,
                summary,
                session_log: log_path,
                bench_rec,
            }
        }
        Err(e) => {
            let wall_ms = started.elapsed().as_millis() as u64;
            view_c.on_subagent_end_scoped(
                &id,
                Some(&rid),
                tui_run_id.as_deref(),
                false,
                0,
                started.elapsed(),
                &TokenUsage::default(),
            );
            let bench_rec = TaskBenchRecord {
                task_id: id.clone(),
                task_type: task_type_name.clone(),
                parent_model,
                worker_model: effective_worker_model.clone(),
                worker_effort: Some(resolved_target.effort.as_str().to_string()),
                worker_route: resolved_target.route.clone(),
                fast,
                speed_applied: None,
                batch_size,
                read_only,
                wall_ms,
                turns: 0,
                prompt_tokens: 0,
                cached_tokens: 0,
                completion_tokens: 0,
                reasoning_tokens: 0,
                kv_hit_pct: None,
                peak_ctx_tokens: 0,
                cost_usd: None,
                energy_wh: None,
                ok: false,
                exit_reason: "error".to_string(),
                mutated_workspace: task_mutated,
                mutated_files: Vec::new(),
            };
            SingleWorkerOutput {
                id,
                task_type: task_type_name,
                worker_model: effective_worker_model,
                ok: false,
                status: "error".to_string(),
                final_answer: String::new(),
                summary: format!("task error: {e:#}"),
                session_log: log_path,
                bench_rec,
            }
        }
    }
}

fn sanitize_workflow_worker_id(workflow_name: &str, call_id: u64, label: Option<&str>) -> String {
    let raw = label.unwrap_or("step");
    let mut cleaned = String::with_capacity(raw.len());
    for ch in raw.chars().take(32) {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            cleaned.push(ch.to_ascii_lowercase());
        } else if !cleaned.ends_with('-') {
            cleaned.push('-');
        }
    }
    let cleaned = cleaned.trim_matches('-');
    if cleaned.is_empty() {
        format!("wf-{workflow_name}-{call_id}")
    } else {
        format!("wf-{workflow_name}-{call_id}-{cleaned}")
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_workflow_task(
    client: &AlexLlmClient,
    tool_ctx: Arc<ToolContext>,
    parent_log: SessionLog,
    sem: Arc<Semaphore>,
    batch_parallel_cap: usize,
    fast: bool,
    include_capabilities: bool,
    task_types: Arc<TaskTypeRegistry>,
    workflows: Arc<WorkflowRegistry>,
    role_policy: Arc<RolePolicy>,
    view: LiveView,
    parent_session_id: &str,
    tui_run_id: Option<&str>,
    workspace: &PathBuf,
    workflow_name: &str,
    workflow_args: Value,
    subagent_metrics: Arc<TurnSubagentMetrics>,
    max_media_request_bytes: Option<usize>,
) -> (ToolOutcome, Vec<TaskBenchRecord>) {
    let spec = match workflows.resolve(workflow_name) {
        Ok(s) => s.clone(),
        Err(e) => return (ToolOutcome::err(format!("workflow error: {e}")), Vec::new()),
    };
    let Some(plugin_bin) = resolve_workflow_plugin_bin() else {
        return (
            ToolOutcome::err(format!(
                "workflow `{}` requires the standalone `alex-workflow` plugin, which is not installed. Run `alex plugins unlock workflow` or call `unlock_plugin({{\"name\":\"workflow\"}})` first.",
                spec.name
            )),
            Vec::new(),
        );
    };

    let before_digest = compute_workspace_digest(workspace);
    let journal_path = parent_log
        .path()
        .with_extension(format!("workflow.{}.{}.json", spec.name, utc_ms()));

    let mut child = match tokio::process::Command::new(&plugin_bin)
        .arg("serve-rpc")
        .current_dir(workspace)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            return (
                ToolOutcome::err(format!(
                    "failed to launch workflow plugin `{}`: {e}",
                    plugin_bin.display()
                )),
                Vec::new(),
            );
        }
    };

    let Some(mut child_stdin) = child.stdin.take() else {
        return (ToolOutcome::err("workflow plugin stdin pipe unavailable"), Vec::new());
    };
    let Some(child_stdout) = child.stdout.take() else {
        return (ToolOutcome::err("workflow plugin stdout pipe unavailable"), Vec::new());
    };
    let stderr_handle = child.stderr.take().map(|mut err| {
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let _ = (&mut err).take(4096).read_to_end(&mut buf).await;
            String::from_utf8_lossy(&buf).trim().to_string()
        })
    });

    let (in_tx, mut in_rx) = mpsc::unbounded_channel::<CoreToPlugin>();
    let writer_handle = tokio::spawn(async move {
        while let Some(frame) = in_rx.recv().await {
            if let Ok(line) = serde_json::to_string(&frame) {
                if child_stdin.write_all(line.as_bytes()).await.is_err() {
                    break;
                }
                if child_stdin.write_all(b"\n").await.is_err() {
                    break;
                }
                let _ = child_stdin.flush().await;
            }
        }
    });

    if in_tx
        .send(CoreToPlugin::Run {
            workflow_path: spec.source.path().display().to_string(),
            args: workflow_args,
            journal_path: Some(journal_path.display().to_string()),
        })
        .is_err()
    {
        return (ToolOutcome::err("workflow plugin closed stdin before Run"), Vec::new());
    }

    let batch_sem = Arc::new(Semaphore::new(batch_parallel_cap.max(1)));
    let bench_records = Arc::new(AsyncMutex::new(Vec::<TaskBenchRecord>::new()));
    let mut agent_handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    let mut stdout_lines = BufReader::new(child_stdout).lines();
    let mut done_frame: Option<PluginToCore> = None;

    while let Ok(Some(line)) = stdout_lines.next_line().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let msg = match serde_json::from_str::<PluginToCore>(trimmed) {
            Ok(m) => m,
            Err(e) => {
                parent_log.write_record(&json!({
                    "type": "workflow_rpc_parse_error",
                    "ts_utc_ms": utc_ms(),
                    "workflow": spec.name,
                    "error": e.to_string(),
                    "line_preview": bounded_tool_preview(trimmed, 240),
                }));
                continue;
            }
        };
        match msg {
            PluginToCore::Phase { title } => {
                parent_log.write_record(&json!({
                    "type": "workflow_phase",
                    "ts_utc_ms": utc_ms(),
                    "workflow": spec.name,
                    "phase": title,
                }));
            }
            PluginToCore::Log { message } => {
                parent_log.write_record(&json!({
                    "type": "workflow_log",
                    "ts_utc_ms": utc_ms(),
                    "workflow": spec.name,
                    "message": message,
                }));
            }
            PluginToCore::AgentCall { request } => {
                let call_id = request.id;
                let tx_reply = in_tx.clone();
                let parent_cfg = client.config.clone();
                let parent_ctx = tool_ctx.clone();
                let plog = parent_log.clone();
                let sem_global = sem.clone();
                let sem_batch = batch_sem.clone();
                let task_types_c = task_types.clone();
                let workflows_c = workflows.clone();
                let view_c = view.clone();
                let parent_session_id = parent_session_id.to_string();
                let tui_run_id_c = tui_run_id.map(str::to_string);
                let ws = workspace.clone();
                let wf_name = spec.name.clone();
                let bench_sink = bench_records.clone();
                let worker_metrics = Arc::clone(&subagent_metrics);
                let role_policy_c = Arc::clone(&role_policy);

                agent_handles.push(tokio::spawn(async move {
                    let tt_spec = match task_types_c.resolve(request.task_type.as_deref()) {
                        Ok(s) => s.clone(),
                        Err(err) => {
                            let _ = tx_reply.send(CoreToPlugin::AgentResult {
                                id: call_id,
                                ok: false,
                                value: None,
                                raw_text: None,
                                error: Some(err),
                            });
                            return;
                        }
                    };
                    let objective = if let Some(schema) = request.schema.as_ref() {
                        let schema_str = serde_json::to_string(schema).unwrap_or_default();
                        format!(
                            "{}\n\n<output_schema>\nRespond with ONLY a valid JSON value matching this JSON Schema (no surrounding commentary):\n{schema_str}\n</output_schema>",
                            request.prompt
                        )
                    } else {
                        request.prompt.clone()
                    };
                    let worker_id = sanitize_workflow_worker_id(&wf_name, call_id, request.label.as_deref());
                    let display_role = request
                        .label
                        .clone()
                        .unwrap_or_else(|| format!("{wf_name}:{call_id}"));
                    let req_model_opt = request
                        .model
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| {
                            !s.is_empty()
                                && !matches!(
                                    s.to_ascii_lowercase().as_str(),
                                    "worker" | "fast" | "light" | "haiku" | "sonnet" | "flash" | "flash_lite"
                                )
                        })
                        .map(|m| resolve_workflow_agent_model(&parent_cfg.model, Some(m)));
                    let req_effort_opt = match request
                        .effort
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        None => None,
                        Some(eff) => match ThinkingLevel::parse(eff) {
                            Ok(lvl) => Some(lvl),
                            Err(err) => {
                                let _ = tx_reply.send(CoreToPlugin::AgentResult {
                                    id: call_id,
                                    ok: false,
                                    value: None,
                                    raw_text: None,
                                    error: Some(format!(
                                        "invalid workflow agent effort `{eff}`: {err:#}"
                                    )),
                                });
                                return;
                            }
                        },
                    };
                    let resolved_target = match role_policy_c.resolve_worker_for_task(
                        &parent_cfg,
                        req_model_opt.as_deref(),
                        req_effort_opt,
                    ) {
                        Ok(t) => {
                            if let Err(err) = validate_fast_mode_for_model(&t.model, fast) {
                                let _ = tx_reply.send(CoreToPlugin::AgentResult {
                                    id: call_id,
                                    ok: false,
                                    value: None,
                                    raw_text: None,
                                    error: Some(format!("worker role routing rejected: {err:#}")),
                                });
                                return;
                            }
                            t
                        }
                        Err(err) => {
                            let _ = tx_reply.send(CoreToPlugin::AgentResult {
                                id: call_id,
                                ok: false,
                                value: None,
                                raw_text: None,
                                error: Some(format!("worker role routing rejected: {err:#}")),
                            });
                            return;
                        }
                    };
                    let max_turns = request
                        .max_turns
                        .map(|n| n.clamp(1, 200))
                        .unwrap_or(tt_spec.max_turns);
                    let worker_task = ValidatedWorkerTask {
                        id: worker_id,
                        task_type_name: tt_spec.name.clone(),
                        task_type_prompt: tt_spec.prompt.clone(),
                        display_role,
                        objective,
                        owned_files: Vec::new(),
                        read_only: request.read_only.unwrap_or(false),
                        max_turns,
                        soft_context_tokens: tt_spec.soft_context_tokens,
                        resolved_target,
                    };
                    let out = run_single_subagent_worker(
                        parent_cfg,
                        parent_ctx,
                        plog,
                        sem_global,
                        sem_batch,
                        fast,
                        include_capabilities,
                        1,
                        task_types_c,
                        workflows_c,
                        role_policy_c,
                        view_c,
                        parent_session_id,
                        tui_run_id_c,
                        ws,
                        worker_task,
                        worker_metrics,
                        max_media_request_bytes,
                    )
                    .await;
                    bench_sink.lock().await.push(out.bench_rec);
                    let _ = tx_reply.send(CoreToPlugin::AgentResult {
                        id: call_id,
                        ok: out.ok,
                        value: None,
                        raw_text: Some(out.final_answer),
                        error: (!out.ok).then_some(out.status),
                    });
                }));
            }
            done @ PluginToCore::Done { .. } => {
                done_frame = Some(done);
                break;
            }
        }
    }

    // Close plugin stdin and abort any abandoned waitAny/quorum-surplus workers immediately.
    drop(in_tx);
    for h in agent_handles {
        h.abort();
    }
    let _ = writer_handle.await;
    let status = child.wait().await.ok();
    let stderr_text = match stderr_handle {
        Some(h) => h.await.unwrap_or_default(),
        None => String::new(),
    };

    let after_digest = compute_workspace_digest(workspace);
    let mutated_workspace = before_digest.digest != after_digest.digest;
    let collected_bench = std::mem::take(&mut *bench_records.lock().await);

    match done_frame {
        Some(PluginToCore::Done {
            ok,
            projection,
            journal_path: jp,
            truncated,
            error,
        }) => {
            let outcome = ToolOutcome {
                output: serde_json::to_string_pretty(&json!({
                    "ok": ok,
                    "workflow": spec.name,
                    "mutated_workspace": mutated_workspace,
                    "journal_path": jp,
                    "truncated": truncated,
                    "result": projection,
                    "error": error,
                }))
                .unwrap_or_default(),
                ok,
                mutated_workspace,
                realism_check_passed: false,
                attached_png: None,
                attached_media: Vec::new(),
                match_kind: None,
                error_class: (!ok).then_some("workflow_error"),
                exit_code: status.and_then(|s| s.code()),
                timed_out: false,
            };
            (outcome, collected_bench)
        }
        _ => {
            let code_str = status
                .and_then(|s| s.code())
                .map(|c| c.to_string())
                .unwrap_or_else(|| "signal".to_string());
            let detail = if stderr_text.is_empty() {
                format!("workflow `{}` plugin exited without Done frame (exit={code_str})", spec.name)
            } else {
                format!(
                    "workflow `{}` plugin exited without Done frame (exit={code_str}): {stderr_text}",
                    spec.name
                )
            };
            (ToolOutcome::err(detail), collected_bench)
        }
    }
}

fn truncate_worker_summary_tail(raw: &str, max_chars: usize) -> String {
    let total = raw.chars().count();
    if total <= max_chars {
        return raw.to_string();
    }
    let tail: String = raw.chars().skip(total - max_chars).collect();
    format!("... [truncated {} leading chars] ...\n{tail}", total - max_chars)
}

#[allow(clippy::too_many_arguments, dead_code)]
async fn execute_task_tool(
    client: &AlexLlmClient,
    tool_ctx: Arc<ToolContext>,
    parent_log: SessionLog,
    sem: Arc<Semaphore>,
    batch_parallel_cap: usize,
    fast: bool,
    task_types: Arc<TaskTypeRegistry>,
    view: LiveView,
    run_id: &str,
    workspace: &PathBuf,
    raw_args: &str,
) -> (ToolOutcome, Vec<TaskBenchRecord>) {
    execute_task_tool_with_caps(
        client,
        tool_ctx,
        parent_log,
        sem,
        batch_parallel_cap,
        fast,
        false,
        task_types,
        Arc::new(WorkflowRegistry::default()),
        Arc::new(RolePolicy::default()),
        view,
        run_id,
        None,
        workspace,
        raw_args,
        Arc::new(TurnSubagentMetrics::default()),
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn execute_task_tool_with_caps(
    client: &AlexLlmClient,
    tool_ctx: Arc<ToolContext>,
    parent_log: SessionLog,
    sem: Arc<Semaphore>,
    batch_parallel_cap: usize,
    fast: bool,
    include_capabilities: bool,
    task_types: Arc<TaskTypeRegistry>,
    workflows: Arc<WorkflowRegistry>,
    role_policy: Arc<RolePolicy>,
    view: LiveView,
    parent_session_id: &str,
    tui_run_id: Option<&str>,
    workspace: &PathBuf,
    raw_args: &str,
    subagent_metrics: Arc<TurnSubagentMetrics>,
    max_media_request_bytes: Option<usize>,
) -> (ToolOutcome, Vec<TaskBenchRecord>) {
    let args: Value = match serde_json::from_str(raw_args) {
        Ok(v) => v,
        Err(e) => return (ToolOutcome::err(format!("task invalid JSON: {e}")), Vec::new()),
    };

    // Validate dispatch form upfront before choosing `workflow`, `tasks: [...]`, or single-task
    // shorthand so ambiguous or wrongly-typed fields are never silently discarded.
    const SHORTHAND_KEYS: &[&str] = &[
        "objective",
        "prompt",
        "id",
        "role",
        "files",
        "task_type",
        "read_only",
        "max_turns",
        "model",
        "effort",
    ];
    let has_workflow_field = args.get("workflow").is_some();
    let has_tasks_field = args.get("tasks").is_some();
    let has_shorthand_field = SHORTHAND_KEYS.iter().any(|k| args.get(*k).is_some());

    if has_workflow_field {
        let Some(wf_name) = args
            .get("workflow")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return (
                ToolOutcome::err("task `workflow` must be a non-empty string"),
                Vec::new(),
            );
        };
        if has_tasks_field || has_shorthand_field {
            return (
                ToolOutcome::err(
                    "task cannot combine `workflow` with `tasks` or single-task worker fields (`objective`, `role`, `read_only`, `files`, etc.); invoke either `workflow` or worker tasks",
                ),
                Vec::new(),
            );
        }
        let wf_args = args
            .get("args")
            .or_else(|| args.get("workflow_args"))
            .cloned()
            .unwrap_or(Value::Null);
        return execute_workflow_task(
            client,
            tool_ctx,
            parent_log,
            sem,
            batch_parallel_cap,
            fast,
            include_capabilities,
            task_types,
            workflows,
            Arc::clone(&role_policy),
            view,
            parent_session_id,
            tui_run_id,
            workspace,
            wf_name,
            wf_args,
            subagent_metrics,
            max_media_request_bytes,
        )
        .await;
    }

    // Accept either `tasks: [...]` array OR a single top-level task object `{ objective, id?, ... }`
    // (models frequently pass a single task object when dispatching 1 scoped worker).
    let has_top_objective = args
        .get("objective")
        .or_else(|| args.get("prompt"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    let parsed_tasks_storage: Vec<Value>;
    let single_task_storage: [Value; 1];
    let tasks: &[Value] = if has_tasks_field {
        if has_shorthand_field {
            return (
                ToolOutcome::err(
                    "task cannot combine `tasks` array with top-level single-task fields (`objective`, `prompt`, `role`, `read_only`, `files`, etc.)",
                ),
                Vec::new(),
            );
        }
        match args.get("tasks") {
            Some(Value::Array(arr)) => {
                if arr.is_empty() {
                    return (ToolOutcome::err("task `tasks` array must not be empty"), Vec::new());
                }
                if !arr.iter().all(Value::is_object) {
                    return (
                        ToolOutcome::err("task `tasks` array elements must all be JSON objects"),
                        Vec::new(),
                    );
                }
                arr.as_slice()
            }
            Some(Value::String(raw_tasks)) => {
                let trimmed = raw_tasks.trim();
                if !trimmed.starts_with('[') {
                    return (
                        ToolOutcome::err(
                            "task `tasks` field must be a non-empty JSON array of task objects (got non-array string)",
                        ),
                        Vec::new(),
                    );
                }
                match serde_json::from_str::<Vec<Value>>(trimmed) {
                    Ok(arr) if !arr.is_empty() && arr.iter().all(Value::is_object) => {
                        parsed_tasks_storage = arr;
                        parsed_tasks_storage.as_slice()
                    }
                    Ok(arr) if arr.is_empty() => {
                        return (ToolOutcome::err("task `tasks` array must not be empty"), Vec::new());
                    }
                    Ok(_) => {
                        return (
                            ToolOutcome::err("task `tasks` array elements must all be JSON objects"),
                            Vec::new(),
                        );
                    }
                    Err(e) => {
                        return (
                            ToolOutcome::err(format!(
                                "task `tasks` contains malformed JSON array string ({e}); pass a valid JSON array of task objects"
                            )),
                            Vec::new(),
                        );
                    }
                }
            }
            _ => {
                return (
                    ToolOutcome::err("task `tasks` field must be a non-empty array of task objects"),
                    Vec::new(),
                );
            }
        }
    } else if has_top_objective {
        single_task_storage = [args.clone()];
        &single_task_storage
    } else {
        return (
            ToolOutcome::err(
                "task requires `workflow`, a non-empty `tasks` array, or a single top-level task object with `objective`",
            ),
            Vec::new(),
        );
    };
    // Ergonomic fallback: if a model wraps a single workflow invocation inside `tasks: [{ workflow, args }]`.
    if tasks.len() == 1 && tasks[0].get("workflow").is_some() {
        let Some(wf_name) = tasks[0]
            .get("workflow")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return (
                ToolOutcome::err("task `tasks[0].workflow` must be a non-empty string"),
                Vec::new(),
            );
        };
        let has_conflicting_worker_fields = SHORTHAND_KEYS
            .iter()
            .filter(|&&k| k != "id")
            .any(|k| tasks[0].get(*k).is_some());
        if has_conflicting_worker_fields {
            return (
                ToolOutcome::err(
                    "task workflow wrapper `tasks: [{ workflow, ... }]` cannot combine `workflow` with worker fields (`objective`, `role`, `read_only`, `files`, etc.)",
                ),
                Vec::new(),
            );
        }
        let wf_args = tasks[0]
            .get("args")
            .or_else(|| tasks[0].get("workflow_args"))
            .cloned()
            .unwrap_or(Value::Null);
        return execute_workflow_task(
            client,
            tool_ctx,
            parent_log,
            sem,
            batch_parallel_cap,
            fast,
            include_capabilities,
            task_types,
            workflows,
            Arc::clone(&role_policy),
            view,
            parent_session_id,
            tui_run_id,
            workspace,
            wf_name,
            wf_args,
            subagent_metrics,
            max_media_request_bytes,
        )
        .await;
    }
    if tasks.iter().any(|item| item.get("workflow").is_some()) {
        return (
            ToolOutcome::err(
                "task batch `tasks` cannot mix `workflow` items with multi-worker tasks; invoke each `workflow` as its own top-level `task({ workflow, args })` call",
            ),
            Vec::new(),
        );
    }

    // Validate ALL tasks BEFORE spawning any worker (fixes B2 leaked workers + B4 duplicate IDs).
    let mut validated: Vec<ValidatedWorkerTask> = Vec::with_capacity(tasks.len());
    let mut seen_ids: HashSet<String> = HashSet::with_capacity(tasks.len());
    for (idx, item) in tasks.iter().enumerate() {
        let id = item
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("task-{}", idx + 1));
        if !seen_ids.insert(id.clone()) {
            return (
                ToolOutcome::err(format!(
                    "task duplicate task id {id:?}; every task in a batch must have a unique id"
                )),
                Vec::new(),
            );
        }
        let requested_type = item.get("task_type").and_then(Value::as_str);
        let spec = match task_types.resolve(requested_type) {
            Ok(s) => s,
            Err(err) => return (ToolOutcome::err(format!("task {id:?}: {err}")), Vec::new()),
        };
        let legacy_role = item
            .get("role")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let display_role = legacy_role
            .map(str::to_string)
            .unwrap_or_else(|| spec.name.clone());
        let task_type_prompt = match legacy_role {
            Some(r) if spec.name == "standard" => format!("{}\n\nAssigned focus role: {r}.", spec.prompt),
            _ => spec.prompt.clone(),
        };
        // Accept canonical `objective` OR legacy `prompt` field cleanly.
        let objective = match item
            .get("objective")
            .or_else(|| item.get("prompt"))
            .and_then(Value::as_str)
        {
            Some(p) if !p.trim().is_empty() => p.to_string(),
            _ => {
                return (
                    ToolOutcome::err(format!("task {id:?} missing non-empty `objective`")),
                    Vec::new(),
                );
            }
        };
        let owned_files = match parse_task_files_field(&id, item.get("files")) {
            Ok(files) => files,
            Err(err) => return (ToolOutcome::err(err), Vec::new()),
        };
        let read_only = item
            .get("read_only")
            .and_then(|v| {
                v.as_bool().or_else(|| {
                    v.as_str().and_then(|s| match s.trim().to_ascii_lowercase().as_str() {
                        "true" | "1" | "yes" => Some(true),
                        "false" | "0" | "no" => Some(false),
                        _ => None,
                    })
                })
            })
            .unwrap_or(false);
        let max_turns = item
            .get("max_turns")
            .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok())))
            .map(|n| n.clamp(1, 200))
            .unwrap_or(spec.max_turns);
        let req_model = match item.get("model") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim()),
            Some(_) => {
                return (
                    ToolOutcome::err(format!("task {id:?} `model` must be a non-empty string")),
                    Vec::new(),
                );
            }
        };
        let req_effort = match item.get("effort") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if !s.trim().is_empty() => match ThinkingLevel::parse(s.trim()) {
                Ok(lvl) => Some(lvl),
                Err(err) => {
                    return (
                        ToolOutcome::err(format!("task {id:?} invalid `effort`: {err:#}")),
                        Vec::new(),
                    );
                }
            },
            Some(_) => {
                return (
                    ToolOutcome::err(format!("task {id:?} `effort` must be a non-empty string")),
                    Vec::new(),
                );
            }
        };
        let resolved_target = match role_policy.resolve_worker_for_task(
            &client.config,
            req_model,
            req_effort,
        ) {
            Ok(t) => {
                if let Err(err) = validate_fast_mode_for_model(&t.model, fast) {
                    return (
                        ToolOutcome::err_with_class(
                            format!("task {id:?} worker role routing rejected: {err:#}"),
                            "role_routing_rejected",
                        ),
                        Vec::new(),
                    );
                }
                t
            }
            Err(err) => {
                return (
                    ToolOutcome::err_with_class(
                        format!("task {id:?} worker role routing rejected: {err:#}"),
                        "role_routing_rejected",
                    ),
                    Vec::new(),
                );
            }
        };
        validated.push(ValidatedWorkerTask {
            id,
            task_type_name: spec.name.clone(),
            task_type_prompt,
            display_role,
            objective,
            owned_files,
            read_only,
            max_turns,
            soft_context_tokens: spec.soft_context_tokens,
            resolved_target,
        });
    }

    let batch_size = validated.len();
    let batch_sem = Arc::new(Semaphore::new(batch_parallel_cap.max(1)));
    let before_digest = compute_workspace_digest(workspace);
    let mut handles = Vec::with_capacity(batch_size);
    for task in validated {
        let parent_cfg = client.config.clone();
        let parent_ctx = tool_ctx.clone();
        let plog = parent_log.clone();
        let sem_global = sem.clone();
        let sem_batch = batch_sem.clone();
        let task_types_c = task_types.clone();
        let workflows_c = workflows.clone();
        let role_policy_c = Arc::clone(&role_policy);
        let view_c = view.clone();
        let parent_session_id = parent_session_id.to_string();
        let tui_run_id_c = tui_run_id.map(str::to_string);
        let ws = workspace.clone();
        let worker_metrics = Arc::clone(&subagent_metrics);
        handles.push(tokio::spawn(async move {
            run_single_subagent_worker(
                parent_cfg,
                parent_ctx,
                plog,
                sem_global,
                sem_batch,
                fast,
                include_capabilities,
                batch_size,
                task_types_c,
                workflows_c,
                role_policy_c,
                view_c,
                parent_session_id,
                tui_run_id_c,
                ws,
                task,
                worker_metrics,
                max_media_request_bytes,
            )
            .await
        }));
    }

    let mut report_rows = Vec::with_capacity(handles.len());
    let mut bench_records = Vec::with_capacity(handles.len());
    let mut all_ok = true;
    for h in handles {
        match h.await {
            Ok(out) => {
                if !out.ok {
                    all_ok = false;
                }
                bench_records.push(out.bench_rec);
                report_rows.push(json!({
                    "id": out.id,
                    "task_type": out.task_type,
                    "worker_model": out.worker_model,
                    "ok": out.ok,
                    "status": out.status,
                    "session_log": out.session_log,
                    "summary": out.summary,
                }));
            }
            Err(e) => {
                all_ok = false;
                report_rows.push(json!({
                    "ok": false,
                    "status": "join_error",
                    "summary": format!("task join error: {e}"),
                }));
            }
        }
    }
    let after_digest = compute_workspace_digest(workspace);
    let mutated_workspace = before_digest.digest != after_digest.digest;

    let outcome = ToolOutcome {
        output: serde_json::to_string_pretty(&json!({
            "ok": all_ok,
            "mutated_workspace": mutated_workspace,
            "workers": report_rows,
        }))
        .unwrap_or_default(),
        ok: all_ok,
        mutated_workspace,
        realism_check_passed: false,
        attached_png: None,
        attached_media: Vec::new(),
        match_kind: None,
        error_class: None,
        exit_code: None,
        timed_out: false,
    };
    (outcome, bench_records)
}

#[cfg(test)]
#[path = "agent_loop_tests.rs"]
mod tests;

#[cfg(test)]
mod existing_loop_tests {
    use super::*;
    use alex_protocol::event_sink::MemoryEventSink;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn extract_mcp_vision_attachments_compacts_image_and_audio_blocks() {
        let raw = serde_json::json!({
            "content": [
                { "type": "text", "text": "screenshot captured" },
                { "type": "image", "mimeType": "image/png", "data": "iVBORw0KGgo=" },
                { "type": "audio", "mimeType": "audio/wav", "data": "UklGRg==" }
            ]
        })
        .to_string();

        let (compacted, parts) = extract_mcp_vision_attachments("tool_call", &raw);
        assert_eq!(parts.len(), 2);
        assert!(matches!(
            &parts[0],
            (label, ContentPart::ImageUrl { url, .. })
                if label == "mcp:tool_call#image-1" && url == "data:image/png;base64,iVBORw0KGgo="
        ));
        assert!(matches!(
            &parts[1],
            (label, ContentPart::InputAudio { format, data_base64 })
                if label == "mcp:tool_call#audio-2" && format == "wav" && data_base64 == "UklGRg=="
        ));
        assert!(!compacted.contains("iVBORw0KGgo="));
        assert!(compacted.contains("attached inline as multimodal image #1"));
        assert!(compacted.contains("screenshot captured"));

        // Non-JSON text passes through untouched.
        let (plain, empty) = extract_mcp_vision_attachments("read", "hello world");
        assert_eq!(plain, "hello world");
        assert!(empty.is_empty());
    }

    async fn spawn_mock_sse_server(responses: Vec<String>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock llm");
        let addr = listener.local_addr().unwrap();
        let queue = Arc::new(AsyncMutex::new(std::collections::VecDeque::from(responses)));
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let q = Arc::clone(&queue);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65536];
                    let _ = sock.read(&mut buf).await;
                    let body = q.lock().await.pop_front().unwrap_or_default();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        format!("http://{addr}/v1")
    }

    #[tokio::test]
    async fn run_existing_messages_loop_streams_events_sink_tool_hook_and_mcp_vision() {
        let step1 = concat!(
            "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"tool_calls\":[{\"index\":0,\"id\":\"call_mcp_1\",\"type\":\"function\",\"function\":{\"name\":\"custom_snap\",\"arguments\":\"{\\\"slot\\\":1}\"}}]},\"finish_reason\":null}]}\n\n",
            "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":20}}\n\n",
            "data: [DONE]\n\n"
        )
        .to_string();
        let step2 = concat!(
            "data: {\"id\":\"c2\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"I see the screen.\"},\"finish_reason\":null}]}\n\n",
            "data: {\"id\":\"c2\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":160,\"completion_tokens\":10}}\n\n",
            "data: [DONE]\n\n"
        )
        .to_string();
        let base_url = spawn_mock_sse_server(vec![step1, step2]).await;

        let dir = std::env::temp_dir().join(format!("alex-existing-loop-{}", utc_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        let client = AlexLlmClient::new(AlexLlmConfig::new(&base_url, "alex-pro", ThinkingLevel::Off)).unwrap();
        let tool_ctx = Arc::new(ToolContext::new(dir.clone(), dir.join("spill"), None).unwrap());

        let sink = Arc::new(MemoryEventSink::new());
        let seen_events = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen_c = Arc::clone(&seen_events);

        let tool_hook: ToolExecutorHook = Arc::new(|name, _args| {
            Box::pin(async move {
                if name == "custom_snap" {
                    Some(ToolOutcome::ok(
                        serde_json::json!({
                            "content": [
                                { "type": "image", "mimeType": "image/png", "data": "iVBORw0KGgo=" }
                            ]
                        })
                        .to_string(),
                    ))
                } else {
                    None
                }
            })
        });

        let mut messages = vec![
            ChatMessage::System("You are Alex.".into()),
            ChatMessage::user_text("Take a snapshot."),
        ];
        let mut known_tokens = 0u64;
        let outcome = run_existing_messages_loop(
            &client,
            tool_ctx,
            ExistingLoopOpts {
                workspace: dir.clone(),
                run_id: "run-ev-1".into(),
                session_id: "sess-ev-1".into(),
                turn_id: Some("turn-ev-1".into()),
                enable_tools: true,
                allow_subagents: false,
                include_capabilities: false,
                max_turns: 4,
                max_parallel: 1,
                fast: false,
                verify_after_edit: false,
                tools_override: Some(vec![ToolDef {
                    name: "custom_snap".into(),
                    description: "Take a custom snapshot".into(),
                    parameters: json!({"type": "object", "properties": {}}),
                }]),
                tool_executor: Some(tool_hook),
                cancel_rx: None,
                on_event: Some(Arc::new(move |ev| {
                    let tag = match ev {
                        LoopStreamEvent::ContentDelta { delta, .. } => format!("delta:{delta}"),
                        LoopStreamEvent::ToolStarted { name, .. } => format!("tool_start:{name}"),
                        LoopStreamEvent::ToolFinished { name, ok, .. } => format!("tool_done:{name}:{ok}"),
                        LoopStreamEvent::TurnCompleted { turn, .. } => format!("turn_done:{turn}"),
                        _ => "other".to_string(),
                    };
                    seen_c.lock().unwrap().push(tag);
                })),
                event_sink: Some(sink.clone()),
                mcp_vision_passthrough: true,
                session_log: None,
                ephemeral_log_path: Some(dir.join("ephemeral.jsonl")),
                task_types: None,
                workflows: None,
            },
            &mut messages,
            &mut known_tokens,
        )
        .await
        .expect("existing loop succeeds");

        assert_eq!(outcome.status, "completed");
        assert_eq!(outcome.final_answer, "I see the screen.");
        assert_eq!(outcome.turns, 2);
        assert!(!outcome.cancelled);
        assert_eq!(outcome.observed_http_status, Some(200));

        // Verify MCP vision pass-through injected an inline multimodal user message behind REATTACH_BOUNDARY.
        let has_inline_img = messages.iter().any(|m| match m {
            ChatMessage::User { parts } => parts.iter().any(|p| matches!(p, ContentPart::ImageUrl { url, .. } if url.starts_with("data:image/png;base64,"))),
            _ => false,
        });
        assert!(has_inline_img, "expected MCP image attachment in messages");

        // Verify EventSink captured structured TurnStarted/ToolStarted/ToolFinished/TurnCompleted records.
        let records = sink.snapshot();
        assert!(records.iter().any(|r| matches!(&r.payload, EventPayload::TurnStarted { step: 1, .. })));
        assert!(records.iter().any(|r| matches!(&r.payload, EventPayload::ToolStarted { name, .. } if name == "custom_snap")));
        assert!(records.iter().any(|r| matches!(&r.payload, EventPayload::ToolFinished { name, ok: true, .. } if name == "custom_snap")));
        assert!(records.iter().any(|r| matches!(&r.payload, EventPayload::TurnCompleted { step: 2, .. })));

        let tags = seen_events.lock().unwrap().clone();
        assert!(tags.iter().any(|t| t == "tool_start:custom_snap"));
        assert!(tags.iter().any(|t| t == "tool_done:custom_snap:true"));
        assert!(tags.iter().any(|t| t == "delta:I see the screen."));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn run_existing_messages_loop_honors_cancel_signal() {
        let dir = std::env::temp_dir().join(format!("alex-existing-cancel-{}", utc_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        let client = AlexLlmClient::new(AlexLlmConfig::new("http://127.0.0.1:9/v1", "alex-pro", ThinkingLevel::Off)).unwrap();
        let tool_ctx = Arc::new(ToolContext::new(dir.clone(), dir.join("spill"), None).unwrap());
        let (cancel_tx, cancel_rx) = watch::channel(true);
        let _keep = cancel_tx;

        let mut messages = vec![ChatMessage::user_text("Never reaches network")];
        let mut known_tokens = 0u64;
        let outcome = run_existing_messages_loop(
            &client,
            tool_ctx,
            ExistingLoopOpts {
                workspace: dir.clone(),
                run_id: "run-cancel".into(),
                session_id: "sess-cancel".into(),
                turn_id: Some("turn-cancel".into()),
                enable_tools: false,
                allow_subagents: false,
                include_capabilities: false,
                max_turns: 4,
                max_parallel: 1,
                fast: false,
                verify_after_edit: false,
                tools_override: Some(vec![]),
                tool_executor: None,
                cancel_rx: Some(cancel_rx),
                on_event: None,
                event_sink: None,
                mcp_vision_passthrough: false,
                session_log: None,
                ephemeral_log_path: None,
                task_types: None,
                workflows: None,
            },
            &mut messages,
            &mut known_tokens,
        )
        .await
        .expect("cancelled loop returns cleanly");

        assert!(outcome.cancelled);
        assert_eq!(outcome.status, "cancelled");
        assert_eq!(outcome.turns, 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn sample_active_tools(include_mcp_proxy: bool) -> Vec<ToolDef> {
        let mut defs = vec![
            ToolDef {
                name: "read".into(),
                description: "Read file".into(),
                parameters: json!({"type": "object"}),
            },
            ToolDef {
                name: "bash".into(),
                description: "Run bash".into(),
                parameters: json!({"type": "object"}),
            },
        ];
        if include_mcp_proxy {
            defs.push(ToolDef {
                name: "tool_search".into(),
                description: "Search MCP tools".into(),
                parameters: json!({"type": "object"}),
            });
            defs.push(ToolDef {
                name: "tool_call".into(),
                description: "Call paired MCP tool".into(),
                parameters: json!({"type": "object"}),
            });
        }
        defs
    }

    #[test]
    fn recover_leaked_xml_direct_active_tool_and_typed_coercion() {
        let tools = sample_active_tools(true);
        let content = concat!(
            "Checking the file now.\n",
            "<tool_call>\n",
            "<function=read>\n",
            "<parameter=path> src/lib.rs </parameter>\n",
            "<parameter=offset> 10 </parameter>\n",
            "<parameter=strict> true </parameter>\n",
            "<parameter=meta>{\"a\":1,\"tags\":[\"x\",\"y\"]}</parameter>\n",
            "<parameter=items>[1, 2, 3]</parameter>\n",
            "<parameter=zip>00712</parameter>\n",
            "</function>\n",
            "</tool_call>"
        );
        let calls = recover_leaked_xml_tool_calls(content, &tools);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].id, "xml_rec_0");
        assert_eq!(calls[0].name, "read");
        let args: Value = serde_json::from_str(&calls[0].arguments).unwrap();
        assert_eq!(args["path"], "src/lib.rs");
        assert_eq!(args["offset"], 10);
        assert_eq!(args["strict"], true);
        assert_eq!(args["meta"], json!({"a": 1, "tags": ["x", "y"]}));
        assert_eq!(args["items"], json!([1, 2, 3]));
        assert_eq!(args["zip"], "00712");
        assert_eq!(strip_leaked_xml_tool_calls(content), "Checking the file now.");
    }

    #[test]
    fn recover_leaked_xml_wraps_paired_mcp_tools_into_tool_call() {
        let tools = sample_active_tools(true);
        let content = concat!(
            "<tool_call>\n",
            "<function=desktop.desktop_cdp>\n",
            "<parameter=action>eval_js</parameter>\n",
            "<parameter=slot_id>avs01-r2</parameter>\n",
            "<parameter=timeout_ms>5000</parameter>\n",
            "</function>\n",
            "</tool_call>"
        );
        let calls = recover_leaked_xml_tool_calls(content, &tools);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].id, "xml_rec_0");
        assert_eq!(calls[0].name, "tool_call");
        let args: Value = serde_json::from_str(&calls[0].arguments).unwrap();
        assert_eq!(args["name"], "desktop.desktop_cdp");
        assert_eq!(
            args["arguments"],
            json!({"action": "eval_js", "slot_id": "avs01-r2", "timeout_ms": 5000})
        );
        assert_eq!(strip_leaked_xml_tool_calls(content), "");

        // Also handles bare MCP tool name like `desktop_cdp` when `tool_call` is active.
        let bare = "<tool_call><function=desktop_cdp><parameter=slot_id>s1</parameter></function></tool_call>";
        let bare_calls = recover_leaked_xml_tool_calls(bare, &tools);
        assert_eq!(bare_calls.len(), 1);
        assert_eq!(bare_calls[0].name, "tool_call");
        let bare_args: Value = serde_json::from_str(&bare_calls[0].arguments).unwrap();
        assert_eq!(bare_args["name"], "desktop_cdp");
        assert_eq!(bare_args["arguments"], json!({"slot_id": "s1"}));

        // Fail-closed when `tool_call` is NOT in active_tools.
        let no_mcp_tools = sample_active_tools(false);
        assert!(recover_leaked_xml_tool_calls(content, &no_mcp_tools).is_empty());
    }

    #[test]
    fn recover_leaked_xml_multiple_blocks_and_prose_fail_closed() {
        let tools = sample_active_tools(true);
        let multi = concat!(
            "<tool_call>\n<function=desktop.desktop_list>\n</function>\n</tool_call>\n",
            "<tool_call>\n<function=void.void_ui>\n<parameter=panel>inspector</parameter>\n<parameter=open>false</parameter>\n</function>\n</tool_call>"
        );
        let calls = recover_leaked_xml_tool_calls(multi, &tools);
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].id, "xml_rec_0");
        assert_eq!(calls[0].name, "tool_call");
        let a0: Value = serde_json::from_str(&calls[0].arguments).unwrap();
        assert_eq!(a0, json!({"name": "desktop.desktop_list", "arguments": {}}));

        assert_eq!(calls[1].id, "xml_rec_1");
        assert_eq!(calls[1].name, "tool_call");
        let a1: Value = serde_json::from_str(&calls[1].arguments).unwrap();
        assert_eq!(
            a1,
            json!({"name": "void.void_ui", "arguments": {"panel": "inspector", "open": false}})
        );

        // Normal prose with no XML returns empty.
        assert!(recover_leaked_xml_tool_calls("All done! Everything passed.", &tools).is_empty());
        // Unclosed / malformed XML fails closed.
        assert!(
            recover_leaked_xml_tool_calls("<tool_call><function=read><parameter=path>a.rs", &tools)
                .is_empty()
        );
        assert!(
            recover_leaked_xml_tool_calls(
                "<tool_call><function=read><parameter=path>a.rs</function></tool_call>",
                &tools
            )
            .is_empty()
        );
    }

    #[tokio::test]
    async fn run_existing_messages_loop_recovers_leaked_qwen_xml_tool_call_and_continues() {
        // Step 1: Qwen emits leaked XML <tool_call> as plain text with zero native tool_calls!
        let leaked_xml = "<tool_call>\\n<function=desktop.desktop_cdp>\\n<parameter=action>eval_js</parameter>\\n<parameter=slot_id>avs01-r2</parameter>\\n</function>\\n</tool_call>";
        let step1 = format!(
            "data: {{\"id\":\"x1\",\"choices\":[{{\"index\":0,\"delta\":{{\"role\":\"assistant\",\"content\":\"{leaked_xml}\"}},\"finish_reason\":null}}]}}\n\n\
             data: {{\"id\":\"x1\",\"choices\":[{{\"index\":0,\"delta\":{{}},\"finish_reason\":\"stop\"}}],\"usage\":{{\"prompt_tokens\":80,\"completion_tokens\":25}}}}\n\n\
             data: [DONE]\n\n"
        );
        let step2 = concat!(
            "data: {\"id\":\"x2\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"Evaluated DOM cleanly.\"},\"finish_reason\":null}]}\n\n",
            "data: {\"id\":\"x2\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":140,\"completion_tokens\":12}}\n\n",
            "data: [DONE]\n\n"
        )
        .to_string();
        let base_url = spawn_mock_sse_server(vec![step1, step2]).await;

        let dir = std::env::temp_dir().join(format!("alex-xml-rec-loop-{}", utc_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        let client =
            AlexLlmClient::new(AlexLlmConfig::new(&base_url, "alex-free", ThinkingLevel::Off)).unwrap();
        let tool_ctx = Arc::new(ToolContext::new(dir.clone(), dir.join("spill"), None).unwrap());

        let called = Arc::new(std::sync::Mutex::new(Vec::<(String, Value)>::new()));
        let called_c = Arc::clone(&called);
        let tool_hook: ToolExecutorHook = Arc::new(move |name, args| {
            let sink = Arc::clone(&called_c);
            Box::pin(async move {
                let parsed: Value = serde_json::from_str(&args).unwrap_or(Value::Null);
                sink.lock().unwrap().push((name, parsed));
                Some(ToolOutcome::ok(r#"{"ok":true,"title":"AVS-01"}"#))
            })
        });

        let mut messages = vec![
            ChatMessage::System("You are Alex.".into()),
            ChatMessage::user_text("Inspect the desktop page."),
        ];
        let mut known_tokens = 0u64;
        let outcome = run_existing_messages_loop(
            &client,
            tool_ctx,
            ExistingLoopOpts {
                workspace: dir.clone(),
                run_id: "run-xml-rec".into(),
                session_id: "sess-xml-rec".into(),
                turn_id: Some("turn-xml-rec".into()),
                enable_tools: true,
                allow_subagents: false,
                include_capabilities: true,
                max_turns: 4,
                max_parallel: 1,
                fast: false,
                verify_after_edit: false,
                tools_override: Some(sample_active_tools(true)),
                tool_executor: Some(tool_hook),
                cancel_rx: None,
                on_event: None,
                event_sink: None,
                mcp_vision_passthrough: true,
                session_log: None,
                ephemeral_log_path: Some(dir.join("ephemeral.jsonl")),
                task_types: None,
                workflows: None,
            },
            &mut messages,
            &mut known_tokens,
        )
        .await
        .expect("loop recovers leaked XML tool call cleanly");

        assert_eq!(outcome.status, "completed");
        assert_eq!(outcome.turns, 2);
        assert_eq!(outcome.final_answer, "Evaluated DOM cleanly.");

        let calls = called.lock().unwrap().clone();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "tool_call");
        assert_eq!(calls[0].1["name"], "desktop.desktop_cdp");
        assert_eq!(calls[0].1["arguments"]["action"], "eval_js");
        assert_eq!(calls[0].1["arguments"]["slot_id"], "avs01-r2");

        // Ensure the assistant message in history was stripped of raw XML and paired with Tool msg.
        let assistant_with_tc = messages.iter().find_map(|m| match m {
            ChatMessage::Assistant { content, tool_calls, .. } if !tool_calls.is_empty() => {
                Some((content.clone(), tool_calls.clone()))
            }
            _ => None,
        });
        let (a_content, a_tcs) = assistant_with_tc.expect("paired assistant tool_calls message");
        assert!(a_content.is_none(), "leaked XML should be stripped from assistant content");
        assert_eq!(a_tcs.len(), 1);
        assert!(messages.iter().any(|m| matches!(m, ChatMessage::Tool { tool_call_id, .. } if tool_call_id == &a_tcs[0].id)));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
