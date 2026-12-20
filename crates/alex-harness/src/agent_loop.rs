//! Automagik-native append-only agent loop with Full-Think replay, native lossless PNG vision,
//! parallel N-slot subagent orchestration, and mandatory Visual QC loop gating.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use alex_agentd::alex_llm::{
    AlexLlmClient, AlexLlmConfig, CONTEXT_SAFETY_MARGIN, ChatMessage, ContentPart, DEFAULT_OUTAGE_BUDGET_SECS,
    GatewayHeaders, LlmError, RequestOverrides, StreamEvent, StreamTurnOpts, ThinkingLevel, TokenUsage, ToolCall,
    ToolDef, WORKER_DEFAULT_MAX_TOKENS, WORKER_HARD_CONTEXT_WINDOW, clamp_max_tokens, compute_tok_s,
    estimate_messages_tokens, resolve_worker_model, stub_images_in_messages,
};
use alex_agentd::media::{Store as MediaStore, StoredPng};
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
    decide_radix_compaction,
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
    MIN_VERIFIER_HEADROOM_TURNS, VerifierConfig, VerifierDecision, VerifierState, run_visual_verifier,
};
use crate::workflows::{
    WorkflowRegistry, resolve_workflow_agent_model, resolve_workflow_agent_thinking,
    resolve_workflow_plugin_bin,
};

pub const DEFAULT_MAX_TURNS: u64 = 300;
/// Hard safety ceiling when `--max-turns 0` (flexible progress-bounded mode) is requested.
pub const FLEXIBLE_MAX_TURNS_CEILING: u64 = 1_000;
pub const DEFAULT_SUBAGENT_MAX_TURNS: u64 = 40;
/// Silicon-derived optimal default concurrency `X` on standard `alex` / `alex-eco` pools.
pub const DEFAULT_MAX_PARALLEL: usize = 4;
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    #[serde(default)]
    pub verifier_prefill_tokens: u64,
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
            workspace: cfg.workspace.clone(),
            turn_progress: None,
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
        verifier_prefill_tokens: outcome.verifier_prefill_tokens,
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
    if usage.prompt_tokens == 0 {
        return None;
    }
    Some(((usage.cached_tokens as f64 / usage.prompt_tokens as f64) * 100.0).clamp(0.0, 100.0))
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
    prefix_mutated: bool,
    header_changed: bool,
    media_set_changed: bool,
    served_by_changed: bool,
    prior_prompt_boundaries: &[u64],
) -> Option<&'static str> {
    if compacted_before_turn || !had_prev_turn {
        return None;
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

/// Build the append-only user message attaching `pending_pngs`, deduplicating any PNG whose
/// `sha256` is already live in the active message history with a compact text back-reference
/// (Lab Job 38 H-a: prevents redundant multimodal token bloat and image-namespace churn).
fn build_pending_png_message(
    pending_pngs: Vec<(String, StoredPng)>,
    turn: u64,
    after_last_edit: &str,
    live_png_turns: &mut HashMap<String, (u64, String)>,
) -> ChatMessage {
    let mut parts: Vec<ContentPart> = Vec::with_capacity(pending_pngs.len() * 2 + 1);
    parts.push(ContentPart::Text(REATTACH_BOUNDARY.to_string()));
    for (label, png) in pending_pngs {
        let sha12 = &png.sha256[..png.sha256.len().min(12)];
        if let Some((prev_turn, prev_label)) = live_png_turns.get(&png.sha256) {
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
            live_png_turns.insert(png.sha256.clone(), (turn, label));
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
    pub workspace: PathBuf,
    /// Optional live turn-progress recorder for interactive cancellation recovery (TUI).
    pub turn_progress: Option<Arc<std::sync::Mutex<TurnProgress>>>,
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
        workspace: opts.workspace,
        turn_progress: None,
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
    pub verifier_prefill_tokens: u64,
    pub pngs_inspected: u64,
    pub turn_latencies: Vec<TurnLatency>,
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
    let mut live_png_turns: HashMap<String, (u64, String)> = HashMap::new();
    let mut kv_thrash_turns: u64 = 0;
    let mut prev_prefix_tokens: Option<u64> = None;
    let mut peak_context_tokens: u64 = 0;
    let mut dynamic_recommended_workers: Option<usize> = None;
    let mut gate = GateState::new(&opts.workspace, opts.gate.clone());
    let mut verifier = VerifierState::new(opts.verifier.clone());
    let mut turn_guard = TurnGuardState::default();

    // Optional RFC 0003 DataGuard + System-1 Lego Pipeline (0 B overhead when .alex/ config absent!).
    let mut dataguard = DataGuardSession::maybe_start(&opts.workspace).await?;
    let dg_session_id = opts.run_id.clone();
    let mut turn_tool_payloads: Vec<Value> = Vec::new();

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
                                verifier_prefill_tokens: 0,
                                pngs_inspected: 0,
                                turn_latencies: Vec::new(),
                                effective_context_window: client.config.context_window,
                                last_ttft_ms: None,
                                last_decode_tok_s: 0.0,
                                observed_http_status: None,
                                observed_retries: 0,
                                error_detail: None,
                                cancelled: false,
                            });
                        }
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
    let mut last_clean_len = messages.len();
    let mut final_answer = String::new();
    let mut final_reasoning: Option<String> = None;
    let mut status = "completed".to_string();
    let mut turns = 0u64;
    let mut turn_latencies: Vec<TurnLatency> = Vec::new();
    let mut effective_ctx_window = opts
        .single_window_budget
        .map(|(_, hard)| hard)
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
    let mut last_fail_sig: Option<(String, u64, u64)> = None;
    let mut consecutive_fail_streak: u32 = 0;
    let mut budget_notice_sent = false;
    let mut worker_soft_notice_sent = false;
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

        let est_before = estimate_messages_tokens(messages, &tools).max(*known_input_tokens);
        if let Some((soft_tokens, hard_window)) = opts.single_window_budget {
            // Disposable single-window worker contract: ZERO compaction!
            // Wrap up at `soft_tokens` (48K default) and exit cleanly at `hard_window` (64K).
            let hard_cutoff = (hard_window as u64).saturating_sub(CONTEXT_SAFETY_MARGIN);
            if est_before >= hard_cutoff {
                status = "worker_window_exhausted".to_string();
                final_answer = format!(
                    "Disposable task reached its single-window context limit ({est_before}/{hard_window} tokens) without compaction; split into smaller scoped tasks or summarize partial progress."
                );
                break;
            }
            if est_before >= soft_tokens && !worker_soft_notice_sent {
                worker_soft_notice_sent = true;
                let notice = ChatMessage::user_text(format_user_turn_with_context(
                    &[format!(
                        "<worker_budget used_tokens=\"{est_before}\" soft_tokens=\"{soft_tokens}\" hard_window=\"{hard_window}\">\n\
                         You have reached your single-window soft context budget (disposable task workers do not compact).\n\
                         </worker_budget>"
                    )],
                    "Finish any remaining minimal check and deliver your concise final report now before hitting the hard window limit.",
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
            let decision = decide_radix_compaction(&RadixCompactionInput {
                est_tokens: est_before,
                context_window: effective_ctx_window,
                message_count: messages.len(),
                last_kv_hit_pct,
                last_kv_pressure,
            });
            should_prewarm_this_turn = decision.should_prewarm;
            prewarm_prefer_warm_fork = decision.prefer_warm_fork;

            if decision.should_compact {
                let before_msgs = messages.len();
                let comp_started = Instant::now();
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
                }
            }
        }

        let turn_started = Instant::now();
        opts.view.on_turn_start(&opts.agent_label, turn);
        let thinking_override = turn_guard.take_next_thinking_override();
        let max_tokens_override = turn_guard
            .take_next_max_tokens_override()
            .map(|cap| cap.min(client.config.max_tokens));
        let mut emergency_attempts = 0usize;
        let mut tried_media_degrade = false;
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
                        TurnProgress::sync_messages(&opts.turn_progress, messages, *known_input_tokens);
                        continue;
                    }
                    if let Some(LlmError::MediaBadRequest { .. }) = err.downcast_ref::<LlmError>()
                        && !tried_media_degrade
                    {
                        let stubbed = stub_images_in_messages(messages);
                        if stubbed > 0 {
                            tried_media_degrade = true;
                            media_degraded = true;
                            compacted_before_turn = true;
                            prev_prefix_tokens = None;
                            live_png_turns.clear();
                            log.write_record(&json!({
                                "type": "media_degraded",
                                "ts_utc_ms": utc_ms(),
                                "turn": turn,
                                "stubbed_images": stubbed,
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
            Ok(r) => r,
            Err(err) => {
                observed_http_status = http_status_from_llm_error(&err);
                let err_str = format!("{err:#}");
                error_detail = Some(err_str.clone());
                if opts.single_window_budget.is_some()
                    && matches!(err.downcast_ref::<LlmError>(), Some(LlmError::ContextOverflow(_)))
                {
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
        if opts.single_window_budget.is_none()
            && let Some(gw_ctx) = result.timing.gateway_headers.x_alex_context_window
            && gw_ctx >= 4_096
        {
            effective_ctx_window = gw_ctx;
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
            turn_started.elapsed(),
            &result.usage,
            &result.timing,
            result.tool_calls.len(),
            !result.content.is_empty(),
            result.finish_reason.as_deref(),
        );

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
            // Skip (auto-approve with note) when fewer than `MIN_VERIFIER_HEADROOM_TURNS` remain
            // so the agent is never forced into a mid-refactor cutoff at `max_turns`.
            if verifier.config.enabled && !verifier.latest_fresh_pngs.is_empty() {
                let remaining_turns = opts.max_turns.saturating_sub(turn);
                if remaining_turns < MIN_VERIFIER_HEADROOM_TURNS {
                    verifier.status = "skipped_low_headroom".to_string();
                    log.write_record(&json!({
                        "type": "visual_verifier",
                        "ts_utc_ms": utc_ms(),
                        "turn": turn,
                        "decision": "skipped_low_headroom",
                        "remaining_turns": remaining_turns,
                        "min_headroom_turns": MIN_VERIFIER_HEADROOM_TURNS,
                        "reason": format!(
                            "auto-approved: {remaining_turns} turns remaining (< {MIN_VERIFIER_HEADROOM_TURNS} headroom required)"
                        ),
                        "prefill_tokens": verifier.prefill_tokens,
                    }));
                } else {
                    match run_visual_verifier(client, &mut verifier, &opts.raw_task_prompt, &final_answer).await {
                        VerifierDecision::Approve { reason } => {
                            log.write_record(&json!({
                                "type": "visual_verifier",
                                "ts_utc_ms": utc_ms(),
                                "turn": turn,
                                "decision": "approve",
                                "reason": reason,
                                "prefill_tokens": verifier.prefill_tokens,
                            }));
                        }
                        VerifierDecision::Unverified { reason } => {
                            log.write_record(&json!({
                                "type": "visual_verifier",
                                "ts_utc_ms": utc_ms(),
                                "turn": turn,
                                "decision": "unverified",
                                "reason": reason,
                                "prefill_tokens": verifier.prefill_tokens,
                            }));
                        }
                        VerifierDecision::Reject { reason } => {
                            log.write_record(&json!({
                                "type": "visual_verifier",
                                "ts_utc_ms": utc_ms(),
                                "turn": turn,
                                "decision": "reject",
                                "rejects": verifier.rejects,
                                "reason": reason,
                                "prefill_tokens": verifier.prefill_tokens,
                            }));
                            // Allow up to `max_rejects` polish rounds (default: 1 single high-leverage round).
                            if (verifier.rejects as u32) > verifier.config.max_rejects {
                                status = "verifier_rejected".to_string();
                                break;
                            }
                            let msg = format_user_turn_with_context(
                                &[format!(
                                    "<visual_verifier_feedback attempt=\"{}/{}\">\n{reason}\n</visual_verifier_feedback>",
                                    verifier.rejects, verifier.config.max_rejects
                                )],
                                "The independent Visual Verifier rejected the rendered checkpoint. Fix the specific visual defect above, render fresh shots, inspect them with `view_image`/`zoom_image`, and re-verify.",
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
        orch.tool_calls_total += tool_calls.len() as u64;
        let mut subagents_in_turn = 0u64;
        for tc in &tool_calls {
            if is_task_tool(&tc.name) {
                let n = serde_json::from_str::<Value>(&tc.arguments)
                    .ok()
                    .and_then(|v| v.get("tasks").and_then(Value::as_array).map(|a| a.len() as u64))
                    .unwrap_or(1)
                    .max(1);
                subagents_in_turn += n;
            }
        }
        if subagents_in_turn > 0 {
            orch.subagents_spawned += subagents_in_turn;
            orch.max_parallel_subagents = orch.max_parallel_subagents.max(subagents_in_turn);
        }
        if subagents_in_turn >= 2 || tool_calls.len() >= 2 {
            orch.parallel_tool_batches += 1;
        }

        // Execute tool calls: parallel for read-only/task batches, sequential if mutating calls coexist.
        // If this turn hit `finish_reason=length`, refuse every mutating call with an ERROR tool result!
        let mut pending_pngs: Vec<(String, StoredPng)> = Vec::new();
        let mut pending_media: Vec<(String, ContentPart)> = Vec::new();
        let all_parallel_safe = !refuse_mutating_from_cut
            && tool_calls
                .iter()
                .all(|tc| matches!(tc.name.as_str(), "read" | "grep" | "glob" | "view_image" | "zoom_image" | "task" | "spawn_agent"));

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
        let mut cancelled_mid_tools = false;
        let use_parallel_tools = all_parallel_safe
            && tool_calls.len() > 1
            && hooks.cancel_rx.is_none()
            && hooks.tool_executor.is_none();
        let outcomes: Vec<(ToolCall, ToolOutcome, u64, Vec<TaskBenchRecord>)> = if use_parallel_tools {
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
                let fast_c = opts.fast;
                let task_types_c = opts.task_types.clone();
                let workflows_c = opts.workflows.clone();
                let include_caps_c = opts.include_capabilities;
                let run_id = opts.run_id.clone();
                let session_id_c = opts.session_id.clone();
                let turn_id_c = hooks.turn_id.clone();
                let on_event_c = hooks.on_event.clone();
                let event_sink_c = hooks.event_sink.clone();
                let ws = opts.workspace.clone();
                handles.push(tokio::spawn(async move {
                    view_c.on_tool_start(&agent_c, turn, &tc.name, &tc.arguments);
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
                                    view_c.clone(),
                                    &run_id,
                                    &ws,
                                    &tc.arguments,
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
                    view_c.on_tool_end(&agent_c, turn, &tc.name, elapsed, out.ok, out.output.len(), png_info, err_line.as_deref());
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
                    (tc, out, dur_ms, bench_rows)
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
            let mut ordered_out: Vec<(ToolCall, ToolOutcome, u64, Vec<TaskBenchRecord>)> = Vec::with_capacity(tool_calls.len());
            for (tc, denied_msg) in tool_calls.into_iter().zip(denied_before_tool) {
                if hooks.is_cancelled() {
                    cancelled_mid_tools = true;
                    break;
                }
                opts.view.on_tool_start(&opts.agent_label, turn, &tc.name, &tc.arguments);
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
                                    opts.view.clone(),
                                    &opts.run_id,
                                    &opts.workspace,
                                    &tc.arguments,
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
                opts.view.on_tool_end_with_diff(
                    &opts.agent_label,
                    turn,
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
                ordered_out.push((tc, out, dur_ms, bench_rows));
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
                verifier.clear_stale_pngs();
            }
        }

        for (tc, out, tool_wall_ms, bench_rows) in outcomes {
            for rec in bench_rows {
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
                gate.record_png_inspected(&opts.workspace);
                // Only full-frame `view_image` PNGs feed the Visual Verifier (never `zoom_image` crops).
                if tc.name != "zoom_image" && !label.contains("#zoom(") {
                    verifier.record_png(label.clone(), png.clone());
                }
                pending_pngs.push((label, png));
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

        // Attach all lossless PNG frames inline behind REATTACH_BOUNDARY with turn & freshness metadata,
        // deduplicating identical live PNG sha256s with a compact text back-reference (Lab Job 38 H-a).
        if !pending_pngs.is_empty() {
            let after_last_edit = if gate.config.enabled {
                if gate.last_png_digest.as_deref() == Some(last_seen_digest.as_str()) { "yes" } else { "no" }
            } else {
                "yes"
            };
            let png_msg = build_pending_png_message(pending_pngs, turn, after_last_edit, &mut live_png_turns);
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
    let visual_qc_passed = (!gate.config.enabled || gate.passed) && status == "completed";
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
        verifier_prefill_tokens: verifier.prefill_tokens,
        pngs_inspected: gate.pngs_inspected,
        turn_latencies,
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
    view_c: LiveView,
    parent_session_id: String,
    ws: PathBuf,
    task: ValidatedWorkerTask,
    model_override: Option<String>,
    thinking_override: Option<ThinkingLevel>,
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
    } = task;
    let parent_model = parent_cfg.model.clone();
    let target_worker_model = model_override.unwrap_or_else(|| resolve_worker_model(&parent_model));
    let rid = format!("{parent_session_id}-{id}-{}", utc_ms() % 100_000);

    let _batch_permit = sem_batch.acquire_owned().await.expect("batch semaphore open");
    let _global_permit = sem_global.acquire_owned().await.expect("semaphore open");
    view_c.on_subagent_start(&id, &display_role);
    let sub_log = match plog.open_subagent(&id) {
        Ok(l) => l,
        Err(e) => {
            let rec = TaskBenchRecord {
                task_id: id.clone(),
                task_type: task_type_name.clone(),
                parent_model,
                worker_model: target_worker_model.clone(),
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

    let make_worker_client = |model_id: &str| -> Result<AlexLlmClient> {
        let mut wcfg = parent_cfg.clone();
        wcfg.model = model_id.to_string();
        if let Some(thinking) = thinking_override {
            wcfg.thinking = thinking;
        }
        wcfg.context_window = WORKER_HARD_CONTEXT_WINDOW;
        wcfg.max_tokens = parent_cfg.max_tokens.min(WORKER_DEFAULT_MAX_TOKENS);
        AlexLlmClient::new(wcfg)
    };

    let mut effective_worker_model = target_worker_model.clone();
    let worker_client = match make_worker_client(&effective_worker_model) {
        Ok(c) => c,
        Err(e) => {
            let rec = TaskBenchRecord {
                task_id: id.clone(),
                task_type: task_type_name.clone(),
                parent_model,
                worker_model: effective_worker_model.clone(),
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
        single_window_budget: Some((soft_context_tokens, WORKER_HARD_CONTEXT_WINDOW)),
        task_types: task_types_c.clone(),
        workflows: workflows_c.clone(),
        agent_label: format!("task:{id}"),
        view: view_c.clone(),
        sem: Arc::new(Semaphore::new(1)),
        run_id: rid.clone(),
        session_id: parent_session_id.clone(),
        workspace: ws.clone(),
        turn_progress: None,
    };

    let mut loop_res = run_loop(&worker_client, child_ctx.clone(), sub_log.clone(), make_opts()).await;

    // Graceful fallback when virtual key does not allowlist internal `alex-swarm` (t41h contract).
    if let Ok(ref res) = loop_res
        && effective_worker_model != parent_model
        && should_fallback_worker_model(&res.status, res.turns, res.usage.prompt_tokens, &res.final_answer)
        && let Ok(fallback_client) = make_worker_client(&parent_model)
    {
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
            let peak_pct = compute_context_pct(res.peak_context_tokens, WORKER_HARD_CONTEXT_WINDOW);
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
            let worker_ok = res.status == "completed";
            view_c.on_subagent_end(&id, worker_ok, res.turns, elapsed, &res.usage);
            let reason_line = if worker_ok {
                String::new()
            } else {
                format!("reason=task did not complete cleanly (status={})\n", res.status)
            };
            let bounded_answer = truncate_worker_summary_tail(&res.final_answer, MAX_WORKER_SUMMARY_CHARS);
            let summary = format!(
                "status={} ok={} task_type={} worker_model={} turns={} wall_ms={} tokens(in={},cached={},out={}) session={}\n{}{}",
                res.status,
                worker_ok,
                task_type_name,
                effective_worker_model,
                res.turns,
                wall_ms,
                res.usage.uncached_input(),
                res.usage.cached_tokens,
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
            view_c.on_subagent_end(&id, false, 0, started.elapsed(), &TokenUsage::default());
            let bench_rec = TaskBenchRecord {
                task_id: id.clone(),
                task_type: task_type_name.clone(),
                parent_model,
                worker_model: effective_worker_model.clone(),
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
    view: LiveView,
    run_id: &str,
    workspace: &PathBuf,
    workflow_name: &str,
    workflow_args: Value,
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
                let parent_session_id = run_id.to_string();
                let ws = workspace.clone();
                let wf_name = spec.name.clone();
                let bench_sink = bench_records.clone();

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
                    let model_override = Some(resolve_workflow_agent_model(
                        &parent_cfg.model,
                        request.model.as_deref(),
                    ));
                    let thinking_override = request
                        .effort
                        .as_deref()
                        .map(|eff| resolve_workflow_agent_thinking(parent_cfg.thinking, Some(eff)));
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
                        view_c,
                        parent_session_id,
                        ws,
                        worker_task,
                        model_override,
                        thinking_override,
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
        view,
        run_id,
        workspace,
        raw_args,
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
    view: LiveView,
    run_id: &str,
    workspace: &PathBuf,
    raw_args: &str,
) -> (ToolOutcome, Vec<TaskBenchRecord>) {
    let args: Value = match serde_json::from_str(raw_args) {
        Ok(v) => v,
        Err(e) => return (ToolOutcome::err(format!("task invalid JSON: {e}")), Vec::new()),
    };

    // Route dynamic workflow invocations (`task({ workflow: "<name>", args: ... })`)
    // cleanly to the standalone `alex-workflow` plugin over stdio JSON-RPC.
    let top_workflow = args
        .get("workflow")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let has_nonempty_tasks = args
        .get("tasks")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty());
    if let Some(wf_name) = top_workflow {
        if has_nonempty_tasks {
            return (
                ToolOutcome::err(
                    "task cannot combine top-level `workflow` and non-empty `tasks` in one call; invoke either `workflow` or `tasks`",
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
            view,
            run_id,
            workspace,
            wf_name,
            wf_args,
        )
        .await;
    }

    let Some(tasks) = args.get("tasks").and_then(Value::as_array) else {
        return (
            ToolOutcome::err("task requires either `workflow` or a non-empty `tasks` array"),
            Vec::new(),
        );
    };
    if tasks.is_empty() {
        return (ToolOutcome::err("task `tasks` array must not be empty"), Vec::new());
    }
    // Ergonomic fallback: if a model wraps a single workflow invocation inside `tasks: [{ workflow, args }]`.
    if tasks.len() == 1
        && let Some(wf_name) = tasks[0]
            .get("workflow")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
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
            view,
            run_id,
            workspace,
            wf_name,
            wf_args,
        )
        .await;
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
        let owned_files: Vec<String> = item
            .get("files")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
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
        let view_c = view.clone();
        let parent_session_id = run_id.to_string();
        let ws = workspace.clone();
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
                view_c,
                parent_session_id,
                ws,
                task,
                None,
                None,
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
