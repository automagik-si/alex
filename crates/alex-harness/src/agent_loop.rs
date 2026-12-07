//! Automagik-native append-only agent loop with Full-Think replay, native lossless PNG vision,
//! parallel N-slot subagent orchestration, and mandatory Visual QC loop gating.

use std::collections::{BTreeMap, HashSet};
use std::future::Future;
use std::path::PathBuf;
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
use alex_protocol::utc_ms;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

use crate::compaction::compact_messages_tiered_async;
use crate::gate::{GateConfig, GateState, GateVerdict, compute_workspace_digest};
use crate::live_view::{LiveView, ViewMode, first_error_line};
use crate::prompt::{
    PromptProfile, REATTACH_BOUNDARY, build_initial_user_message_with_task_types, build_system_prompt,
    build_task_worker_initial_user_message, build_worker_system_prompt, format_user_turn_with_context,
};
use crate::session_log::{
    EditStats, EconomicsLedger, IncidentStats, OrchestrationStats, RecoveryStats, SessionLog, TaskBenchRecord,
    TimeBreakdown, ToolExecStats, TurnKvMetrics, bounded_tool_preview,
};
use crate::task_types::TaskTypeRegistry;
use crate::tools::{ToolContext, ToolOutcome, tool_definitions};
use crate::turn_guard::{
    RecoveryAction, TurnGuardState, TurnRetryStats, classify_turn, is_mutating_or_side_effect_tool,
};
use crate::verifier::{
    MIN_VERIFIER_HEADROOM_TURNS, VerifierConfig, VerifierDecision, VerifierState, run_visual_verifier,
};

pub const DEFAULT_MAX_TURNS: u64 = 300;
/// Hard safety ceiling when `--max-turns 0` (flexible progress-bounded mode) is requested.
pub const FLEXIBLE_MAX_TURNS_CEILING: u64 = 1_000;
pub const DEFAULT_SUBAGENT_MAX_TURNS: u64 = 40;
/// Silicon-derived optimal default concurrency `X` on standard `alex` / `alex-eco` pools.
pub const DEFAULT_MAX_PARALLEL: usize = 4;
const MAX_WORKER_SUMMARY_CHARS: usize = 8_000;
/// Trigger proactive context compaction when estimated/measured input reaches 78% of context window
/// (staying strictly append-only below 78% so RadixAttention keeps 99-100% KV cache hit).
const PROACTIVE_COMPACT_PCT: u64 = 78;
const MAX_EMERGENCY_COMPACTIONS_PER_TURN: usize = 3;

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

    let system = cfg.system_prompt.clone().unwrap_or_else(|| {
        build_system_prompt(PromptProfile {
            enable_tools: cfg.enable_tools,
            enable_subagents: cfg.enable_tools && cfg.enable_subagents,
            visual_qc: cfg.visual_qc,
            has_completion_gate: gate_cfg.enabled,
        })
    });

    let task_types = Arc::new(TaskTypeRegistry::discover(&cfg.workspace));
    let task_types_index = if cfg.enable_tools && cfg.enable_subagents {
        task_types.format_available_index()
    } else {
        None
    };

    let initial_user_prompt = build_initial_user_message_with_task_types(
        &cfg.workspace,
        cfg.enable_tools,
        task_types_index.as_deref(),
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
            agent_label: "orchestrator".to_string(),
            view: view.clone(),
            sem,
            run_id: cfg.run_id.clone(),
            session_id: cfg.run_id.clone(),
            workspace: cfg.workspace.clone(),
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

    let report = RunReport {
        run_id: cfg.run_id,
        status: outcome.status,
        cap_exit_reason,
        model: cfg.llm.model,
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

struct PrefixFingerprint {
    msg_hashes: Vec<[u8; 32]>,
    header_hash: [u8; 32],
    inline_images: usize,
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
    for m in messages {
        if let ChatMessage::User { parts } = m {
            inline_images += parts.iter().filter(|p| p.is_multimodal()).count();
        }
        let mut h = Sha256::new();
        if let Ok(bytes) = serde_json::to_vec(&m.to_wire_json()) {
            h.update(&bytes);
        }
        msg_hashes.push(h.finalize().into());
    }

    PrefixFingerprint {
        msg_hashes,
        header_hash,
        inline_images,
        request_effort: effort_str,
        request_max_tokens,
    }
}

/// Compute per-turn actual vs predicted KV-cache hit rate `(N - delta) / N` plus mathematical
/// prefix-mutation attribution (Telemetry v2 / P0-1).
fn compute_turn_kv_metrics(
    usage: &TokenUsage,
    prev_prefix_tokens: Option<u64>,
    compacted_before_turn: bool,
    prev_fp: Option<&PrefixFingerprint>,
    cur_fp: &PrefixFingerprint,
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
    let (prefix_mutated, first_diff_msg_idx, header_changed) = match prev_fp {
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
            (diff_idx.is_some(), diff_idx, hdr_diff)
        }
        None => (false, None, false),
    };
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
        inline_images: cur_fp.inline_images,
        request_effort: Some(cur_fp.request_effort.clone()),
        request_max_tokens: Some(cur_fp.request_max_tokens),
    }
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
    pub agent_label: String,
    pub view: LiveView,
    pub sem: Arc<Semaphore>,
    pub run_id: String,
    /// Stable session identifier sent via `X-Alex-Session-ID` (+ `X-Session-ID`) for KV replica affinity.
    pub session_id: String,
    pub workspace: PathBuf,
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
    Box::pin(async move {
    let tools = if opts.enable_tools {
        tool_definitions(opts.allow_subagents || opts.shared_tool_schema)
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
    let mut kv_thrash_turns: u64 = 0;
    let mut prev_prefix_tokens: Option<u64> = None;
    let mut peak_context_tokens: u64 = 0;
    let mut dynamic_recommended_workers: Option<usize> = None;
    let mut gate = GateState::new(&opts.workspace, opts.gate.clone());
    let mut verifier = VerifierState::new(opts.verifier.clone());
    let mut turn_guard = TurnGuardState::default();
    let mut last_seen_digest = gate.initial_digest.digest.clone();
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

    for turn in 1..=opts.max_turns {
        turns = turn;
        let mut compacted_before_turn = false;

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
            }
        } else {
            // Strictly append-only below 78% of context window (Lab Job 37 P0-4/P0-5):
            // NEVER fold images in-place between compactions; let Stage-2 compaction with a
            // 30K-60K verbatim token tail handle both history & excess image folding in one clean event.
            let proactive_threshold = (effective_ctx_window as u64 * PROACTIVE_COMPACT_PCT) / 100;
            if est_before >= proactive_threshold && messages.len() > 6 {
                let before_msgs = messages.len();
                let comp_started = Instant::now();
                let stage = compact_messages_tiered_async(
                    client,
                    messages,
                    &tools,
                    effective_ctx_window,
                    false,
                    log.path(),
                )
                .await;
                let comp_wall_ms = comp_started.elapsed().as_millis() as u64;
                let est_after = estimate_messages_tokens(messages, &tools);
                if est_after < est_before || messages.len() < before_msgs {
                    *known_input_tokens = est_after;
                    compacted_before_turn = true;
                    prev_prefix_tokens = None;
                    time_breakdown.compaction_wall_ms = time_breakdown.compaction_wall_ms.saturating_add(comp_wall_ms);
                    recovery_stats.compactions += 1;
                    record_compaction_in_economics(&mut economics, &mut active_op_tokens, comp_wall_ms, est_before, est_after);
                    opts.view.on_compaction(&opts.agent_label, turn, stage, est_before, est_after, "proactive 78% threshold");
                    log.record_compaction(turn, "proactive", stage, est_before, est_after, before_msgs, messages.len(), comp_wall_ms);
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
            let mut reasoning_chars = 0usize;
            let mut saw_reasoning = false;
            let mut last_tick = Instant::now();
            let agent_label = opts.agent_label.as_str();
            let view = &opts.view;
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
                context_budget_hint: Some(
                    opts.single_window_budget
                        .map(|(soft, _)| soft)
                        .unwrap_or(effective_ctx_window as u64),
                ),
                replay_after_deltas: true,
                outage_budget: outage_budget_remaining,
                ..StreamTurnOpts::default()
            };
            let run_id_ref = opts.run_id.as_str();
            match client
                .stream_turn_with_opts(messages, &tools, stream_opts, |ev| match ev {
                    StreamEvent::ReasoningDelta(chunk) => {
                        let first = !saw_reasoning;
                        saw_reasoning = true;
                        reasoning_chars += chunk.chars().count();
                        view.on_reasoning_delta(agent_label, turn, chunk, reasoning_chars, turn_started.elapsed(), &mut last_tick, first);
                    }
                    StreamEvent::ContentDelta(chunk) => {
                        view.on_content_delta(agent_label, turn, chunk);
                    }
                    StreamEvent::RetryIncident(inc) => {
                        log.record_retry_incident(run_id_ref, turn, inc);
                        incident_stats.record(inc);
                        if !inc.exhausted {
                            outage_budget_remaining =
                                outage_budget_remaining.saturating_sub(Duration::from_millis(inc.delay_ms));
                        }
                    }
                })
                .await
            {
                Ok(r) => break Ok(r),
                Err(err) => {
                    if let Some(LlmError::ContextOverflow(ov)) = err.downcast_ref::<LlmError>()
                        && opts.single_window_budget.is_none()
                        && emergency_attempts < MAX_EMERGENCY_COMPACTIONS_PER_TURN
                        && messages.len() > 3
                    {
                        emergency_attempts += 1;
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
                        prev_prefix_tokens = None;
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
                            log.write_record(&json!({
                                "type": "media_degraded",
                                "ts_utc_ms": utc_ms(),
                                "turn": turn,
                                "stubbed_images": stubbed,
                                "detail": err.to_string(),
                            }));
                            continue;
                        }
                    }
                    break Err(err);
                }
            }
        };

        let result = match turn_result {
            Ok(r) => r,
            Err(err) => {
                if opts.single_window_budget.is_some()
                    && matches!(err.downcast_ref::<LlmError>(), Some(LlmError::ContextOverflow(_)))
                {
                    status = "worker_window_exhausted".to_string();
                    final_answer = format!("Disposable task exceeded single-window context limit on turn {turn}: {err:#}");
                } else {
                    status = "llm_error".to_string();
                    final_answer = format!("LLM error on turn {turn}: {err:#}");
                }
                log.write_record(&json!({
                    "type": "llm_error",
                    "ts_utc_ms": utc_ms(),
                    "turn": turn,
                    "status": status,
                    "error": format!("{err:#}"),
                }));
                break;
            }
        };
        transport_retries = transport_retries.saturating_add(result.timing.transport_retries);
        if result.timing.transport_retries > 0 {
            incident_stats.recovered_turns += 1;
        }
        time_breakdown.llm_wall_ms = time_breakdown.llm_wall_ms.saturating_add(result.timing.wall_ms);
        time_breakdown.retry_outage_ms = time_breakdown.retry_outage_ms.saturating_add(result.timing.retry_outage_ms);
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
        let kv_metrics = compute_turn_kv_metrics(
            &result.usage,
            prev_prefix_tokens,
            compacted_before_turn,
            prev_prefix_fp.as_ref(),
            &cur_fp,
        );
        prev_prefix_fp = Some(cur_fp);
        if kv_metrics.kv_thrash {
            kv_thrash_turns += 1;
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

        let outcomes: Vec<(ToolCall, ToolOutcome, u64, Vec<TaskBenchRecord>)> = if all_parallel_safe && tool_calls.len() > 1 {
            let mut handles = Vec::with_capacity(tool_calls.len());
            for tc in tool_calls {
                let ctx = tool_ctx.clone();
                let client_c = client.clone();
                let log_c = log.clone();
                let sem_c = opts.sem.clone();
                let view_c = opts.view.clone();
                let agent_c = opts.agent_label.clone();
                let allow_sub = opts.allow_subagents;
                let fast_c = opts.fast;
                let task_types_c = opts.task_types.clone();
                let run_id = opts.run_id.clone();
                let ws = opts.workspace.clone();
                handles.push(tokio::spawn(async move {
                    view_c.on_tool_start(&agent_c, turn, &tc.name, &tc.arguments);
                    let t0 = Instant::now();
                    let (out, bench_rows) = if is_task_tool(&tc.name) && allow_sub {
                        execute_task_tool(
                            &client_c,
                            ctx,
                            log_c,
                            sem_c,
                            effective_batch_parallel,
                            fast_c,
                            task_types_c,
                            view_c.clone(),
                            &run_id,
                            &ws,
                            &tc.arguments,
                        )
                        .await
                    } else {
                        (ctx.execute(&tc.name, &tc.arguments).await, Vec::new())
                    };
                    let elapsed = t0.elapsed();
                    let err_line = (!out.ok).then(|| first_error_line(&out.output));
                    let png_info = out.attached_png.as_ref().map(|(l, p)| (l.as_str(), p.width, p.height, p.sha256.as_str()));
                    view_c.on_tool_end(&agent_c, turn, &tc.name, elapsed, out.ok, out.output.len(), png_info, err_line.as_deref());
                    (tc, out, elapsed.as_millis() as u64, bench_rows)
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
            for tc in tool_calls {
                opts.view.on_tool_start(&opts.agent_label, turn, &tc.name, &tc.arguments);
                let diff_before = if opts.view.has_tui_sink() && matches!(tc.name.as_str(), "edit" | "write") {
                    snapshot_file_for_diff(&opts.workspace, &tc.arguments)
                } else {
                    None
                };
                let t0 = Instant::now();
                let (out, bench_rows) = if refuse_mutating_from_cut && is_mutating_or_side_effect_tool(&tc.name) {
                    turn_guard.stats.truncated_mutating_refusals += 1;
                    (
                        ToolOutcome::err_with_class(
                            format!(
                                "refused `{}` from truncated turn (finish_reason=length); retry with smaller or surgical edits",
                                tc.name
                            ),
                            "truncated_turn",
                        ),
                        Vec::new(),
                    )
                } else if is_task_tool(&tc.name) && opts.allow_subagents {
                    execute_task_tool(
                        client,
                        tool_ctx.clone(),
                        log.clone(),
                        opts.sem.clone(),
                        effective_batch_parallel,
                        opts.fast,
                        opts.task_types.clone(),
                        opts.view.clone(),
                        &opts.run_id,
                        &opts.workspace,
                        &tc.arguments,
                    )
                    .await
                } else {
                    (tool_ctx.execute(&tc.name, &tc.arguments).await, Vec::new())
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
                ordered_out.push((tc, out, elapsed.as_millis() as u64, bench_rows));
            }
            ordered_out
        };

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
                if consecutive_fail_streak >= 3 && consecutive_fail_streak % 3 == 0 {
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
        }

        // Attach all lossless PNG frames inline behind REATTACH_BOUNDARY with turn & freshness metadata.
        if !pending_pngs.is_empty() {
            let after_last_edit = if gate.config.enabled {
                if gate.last_png_digest.as_deref() == Some(last_seen_digest.as_str()) { "yes" } else { "no" }
            } else {
                "yes"
            };
            let mut parts: Vec<ContentPart> = Vec::with_capacity(pending_pngs.len() * 2 + 1);
            parts.push(ContentPart::Text(REATTACH_BOUNDARY.to_string()));
            for (label, png) in pending_pngs {
                parts.push(ContentPart::Text(format!(
                    "Lossless native PNG checkpoint `{label}` ({}x{}, turn={turn}, after_last_edit={after_last_edit}, sha256={} — zero WebP conversion):",
                    png.width,
                    png.height,
                    &png.sha256[..12]
                )));
                parts.push(ContentPart::from_png(&png));
            }
            let png_msg = ChatMessage::User { parts };
            *known_input_tokens = known_input_tokens.saturating_add(estimate_messages_tokens(std::slice::from_ref(&png_msg), &[]));
            messages.push(png_msg);
        }
        if !pending_media.is_empty() {
            let mut parts: Vec<ContentPart> = Vec::with_capacity(pending_media.len() * 2);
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

fn truncate_worker_summary_tail(raw: &str, max_chars: usize) -> String {
    let total = raw.chars().count();
    if total <= max_chars {
        return raw.to_string();
    }
    let tail: String = raw.chars().skip(total - max_chars).collect();
    format!("... [truncated {} leading chars] ...\n{tail}", total - max_chars)
}

#[allow(clippy::too_many_arguments)]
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
    let args: Value = match serde_json::from_str(raw_args) {
        Ok(v) => v,
        Err(e) => return (ToolOutcome::err(format!("task invalid JSON: {e}")), Vec::new()),
    };
    let Some(tasks) = args.get("tasks").and_then(Value::as_array) else {
        return (ToolOutcome::err("task requires non-empty `tasks` array"), Vec::new());
    };
    if tasks.is_empty() {
        return (ToolOutcome::err("task `tasks` array must not be empty"), Vec::new());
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
        let explicit_ro = item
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
        let read_only = spec.read_only || explicit_ro;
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
        let parent_cfg = client.config.clone();
        let parent_model = parent_cfg.model.clone();
        let target_worker_model = resolve_worker_model(&parent_model);
        let parent_ctx = tool_ctx.clone();
        let plog = parent_log.clone();
        let sem_global = sem.clone();
        let sem_batch = batch_sem.clone();
        let task_types_c = task_types.clone();
        let view_c = view.clone();
        let rid = format!("{run_id}-{id}-{}", utc_ms() % 100_000);
        let parent_session_id = run_id.to_string();
        let ws = workspace.clone();
        handles.push(tokio::spawn(async move {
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
                    return (
                        id,
                        task_type_name,
                        target_worker_model,
                        false,
                        "log_error".to_string(),
                        format!("failed to open task log: {e}"),
                        String::new(),
                        rec,
                    );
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
                    return (
                        id,
                        task_type_name,
                        target_worker_model,
                        false,
                        "ctx_error".to_string(),
                        format!("failed to init task tool context: {e}"),
                        log_path,
                        rec,
                    );
                }
            };

            let make_worker_client = |model_id: &str| -> Result<AlexLlmClient> {
                let mut wcfg = parent_cfg.clone();
                wcfg.model = model_id.to_string();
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
                    return (
                        id,
                        task_type_name,
                        effective_worker_model,
                        false,
                        "client_error".to_string(),
                        format!("failed to init task LLM client: {e}"),
                        log_path,
                        rec,
                    );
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
                agent_label: format!("task:{id}"),
                view: view_c.clone(),
                sem: Arc::new(Semaphore::new(1)),
                run_id: rid.clone(),
                session_id: parent_session_id.clone(),
                workspace: ws.clone(),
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
                    (id, task_type_name, effective_worker_model, worker_ok, res.status, summary, log_path, bench_rec)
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
                    (id, task_type_name, effective_worker_model, false, "error".to_string(), format!("task error: {e:#}"), log_path, bench_rec)
                }
            }
        }));
    }

    let mut report_rows = Vec::with_capacity(handles.len());
    let mut bench_records = Vec::with_capacity(handles.len());
    let mut all_ok = true;
    for h in handles {
        match h.await {
            Ok((id, task_type, worker_model, ok, st, summary, session_log, bench_rec)) => {
                if !ok {
                    all_ok = false;
                }
                bench_records.push(bench_rec);
                report_rows.push(json!({
                    "id": id,
                    "task_type": task_type,
                    "worker_model": worker_model,
                    "ok": ok,
                    "status": st,
                    "session_log": session_log,
                    "summary": summary,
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
mod tests {
    use super::*;
    use alex_agentd::alex_llm::ThinkingLevel;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn minimal_png(w: u32, h: u32) -> Vec<u8> {
        let mut raw = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        raw.extend_from_slice(&13u32.to_be_bytes());
        raw.extend_from_slice(b"IHDR");
        raw.extend_from_slice(&w.to_be_bytes());
        raw.extend_from_slice(&h.to_be_bytes());
        raw.extend_from_slice(&[8, 2, 0, 0, 0]);
        raw.extend_from_slice(&0u32.to_be_bytes());
        raw
    }

    async fn read_request_headers_and_body(stream: &mut tokio::net::TcpStream) -> (String, Value) {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            let n = stream.read(&mut tmp).await.unwrap();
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
        (headers, serde_json::from_slice(&buf[header_end..header_end + cl]).unwrap())
    }

    async fn read_body(stream: &mut tokio::net::TcpStream) -> Value {
        read_request_headers_and_body(stream).await.1
    }

    async fn send_sse(stream: &mut tokio::net::TcpStream, body: &str) {
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(resp.as_bytes()).await.unwrap();
    }

    #[tokio::test]
    async fn visual_qc_gate_blocks_premature_done_and_replays_full_think_and_inline_png() {
        let dir = std::env::temp_dir().join(format!("alex-loop-qc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("shot.png"), minimal_png(1280, 720)).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_requests: Arc<Mutex<Vec<Value>>> = Arc::default();
        let seen_c = seen_requests.clone();

        let server = tokio::spawn(async move {
            // Turn 1: model writes src/scene.js
            let (mut s, _) = listener.accept().await.unwrap();
            let req1 = read_body(&mut s).await;
            seen_c.lock().unwrap().push(req1);
            send_sse(
                &mut s,
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"Turn 1 write scene.\"}}]}\n\n",
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"type\":\"function\",\"function\":{\"name\":\"write\",\"arguments\":\"{\\\"path\\\":\\\"src/scene.js\\\",\\\"content\\\":\\\"export const x = 1;\\\\n\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                    "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":30,\"prompt_tokens_details\":{\"cached_tokens\":0},\"completion_tokens_details\":{\"reasoning_tokens\":15}}}\n\n",
                    "data: [DONE]\n\n"
                ),
            )
            .await;

            // Turn 2: model tries to stop prematurely WITHOUT inspecting PNG or running realism-bench check!
            let (mut s, _) = listener.accept().await.unwrap();
            let req2 = read_body(&mut s).await;
            // Verify Turn 1 Full-Think replay!
            assert_eq!(req2["messages"][2]["reasoning_content"], "Turn 1 write scene.");
            seen_c.lock().unwrap().push(req2);
            send_sse(
                &mut s,
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"Looks done.\"}}]}\n\n",
                    "data: {\"choices\":[{\"delta\":{\"content\":\"Finished early!\"},\"finish_reason\":\"stop\"}]}\n\n",
                    "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":140,\"completion_tokens\":15,\"prompt_tokens_details\":{\"cached_tokens\":90},\"completion_tokens_details\":{\"reasoning_tokens\":5}}}\n\n",
                    "data: [DONE]\n\n"
                ),
            )
            .await;

            // Turn 3: harness intercepted! Model receives Completion Gate message (context ahead of user prompt), calls view_image
            let (mut s, _) = listener.accept().await.unwrap();
            let req3 = read_body(&mut s).await;
            let last_msg = req3["messages"].as_array().unwrap().last().unwrap()["content"].as_str().unwrap();
            assert!(last_msg.contains("<completion_gate") && last_msg.contains("[Completion Gate"));
            assert!(last_msg.find("<completion_gate").unwrap() < last_msg.find("[Completion Gate").unwrap());
            seen_c.lock().unwrap().push(req3);
            send_sse(
                &mut s,
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"Running visual QC now.\"}}]}\n\n",
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c2\",\"type\":\"function\",\"function\":{\"name\":\"view_image\",\"arguments\":\"{\\\"path\\\":\\\"shot.png\\\"}\"}},{\"index\":1,\"id\":\"c3\",\"type\":\"function\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"command\\\":\\\"true # realism-bench check\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                    "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":200,\"completion_tokens\":35,\"prompt_tokens_details\":{\"cached_tokens\":140},\"completion_tokens_details\":{\"reasoning_tokens\":10}}}\n\n",
                    "data: [DONE]\n\n"
                ),
            )
            .await;

            // Turn 4: verify REATTACH_BOUNDARY + inline raw PNG arrived in request 4 AND Turn 3 reasoning_content was replayed!
            let (mut s, _) = listener.accept().await.unwrap();
            let req4 = read_body(&mut s).await;
            let msgs4 = req4["messages"].as_array().unwrap();
            assert_eq!(msgs4[msgs4.len() - 4]["reasoning_content"], "Running visual QC now.");
            let png_content = msgs4.last().unwrap()["content"].as_array().unwrap();
            assert_eq!(png_content[0]["text"], REATTACH_BOUNDARY);
            assert!(png_content[2]["image_url"]["url"].as_str().unwrap().starts_with("data:image/png;base64,"));
            seen_c.lock().unwrap().push(req4);
            send_sse(
                &mut s,
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"PNG verified and check passed.\"}}]}\n\n",
                    "data: {\"choices\":[{\"delta\":{\"content\":\"Verified and complete.\"},\"finish_reason\":\"stop\"}]}\n\n",
                    "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":260,\"completion_tokens\":20,\"prompt_tokens_details\":{\"cached_tokens\":190},\"completion_tokens_details\":{\"reasoning_tokens\":8}}}\n\n",
                    "data: [DONE]\n\n"
                ),
            )
            .await;
        });

        let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
        llm.api_key = Some("test-key".into());
        let report = run_agent(RunConfig {
            llm,
            workspace: ws.clone(),
            sessions_root: dir.join("sessions"),
            run_id: "qc-test".into(),
            prompt: "Create src/scene.js and verify visually.".into(),
            system_prompt: None,
            enable_tools: true,
            enable_subagents: false,
            visual_qc: true,
            visual_verifier: false,
            verify_after_edit: false,
            check_cmd: Some("grep -q 'export const x = 1' src/scene.js".into()),
            in_realism_bench: false,
            max_turns: 10,
            max_parallel: 2,
            fast: false,
            delivery_attempt: 1,
            view_mode: ViewMode::Quiet,
        })
        .await
        .unwrap();

        server.await.unwrap();
        assert_eq!(report.status, "completed");
        assert_eq!(report.turns, 4);
        assert!(report.visual_qc_passed);
        assert!(report.gate_checked);
        assert_eq!(report.gate_blocks, 1);
        assert_eq!(report.pngs_inspected, 1);
        assert_eq!(report.final_answer, "Verified and complete.");
        assert_eq!(report.orchestration.tool_calls_total, 3);
        assert_eq!(report.orchestration.parallel_tool_batches, 1);
        assert!(PathBuf::from(&report.session_log).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn parallel_spawn_agent_fans_out_workers_and_writes_subagent_logs() {
        let dir = std::env::temp_dir().join(format!("alex-loop-swarm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // 1. Orchestrator spawns 2 parallel workers in one batched spawn_agent call
            let (mut s, _) = listener.accept().await.unwrap();
            let (hdr_parent, req_parent) = read_request_headers_and_body(&mut s).await;
            assert!(
                hdr_parent.to_ascii_lowercase().contains("x-session-id: swarm-test"),
                "P1-4: parent request must send X-Session-ID header: {hdr_parent}"
            );
            let parent_tools = req_parent["tools"].clone();
            send_sse(
                &mut s,
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"Split into 2 parallel modules.\"}}]}\n\n",
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"sp1\",\"type\":\"function\",\"function\":{\"name\":\"spawn_agent\",\"arguments\":\"{\\\"tasks\\\":[{\\\"id\\\":\\\"w1\\\",\\\"role\\\":\\\"Rain\\\",\\\"prompt\\\":\\\"Say rain ok\\\"},{\\\"id\\\":\\\"w2\\\",\\\"role\\\":\\\"Neon\\\",\\\"prompt\\\":\\\"Say neon ok\\\"}]}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                    "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":80,\"completion_tokens\":30,\"prompt_tokens_details\":{\"cached_tokens\":0},\"completion_tokens_details\":{\"reasoning_tokens\":10}}}\n\n",
                    "data: [DONE]\n\n"
                ),
            )
            .await;

            // 2 & 3. Two worker requests arrive (in any order) — verify P1-2 shared prefix + P1-4 X-Session-ID!
            let mut worker_sys_prompts: Vec<String> = Vec::new();
            for _ in 0..2 {
                let (mut sw, _) = listener.accept().await.unwrap();
                let (hdr_w, body) = read_request_headers_and_body(&mut sw).await;
                assert!(
                    hdr_w.to_ascii_lowercase().contains("x-session-id: swarm-test"),
                    "P1-4: worker must inherit parent X-Session-ID for replica affinity: {hdr_w}"
                );
                assert_eq!(body["tools"], parent_tools, "P1-2: workers MUST share byte-identical tool schema with parent");
                let sys = body["messages"][0]["content"].as_str().unwrap_or("").to_string();
                worker_sys_prompts.push(sys);
                let user_msg = body["messages"][1]["content"].as_str().unwrap_or("");
                let reply = if user_msg.contains("id=\"w1\"") { "rain module ok" } else { "neon module ok" };
                let sse = format!(
                    "data: {{\"choices\":[{{\"delta\":{{\"content\":\"{reply}\"}},\"finish_reason\":\"stop\"}}]}}\n\n\
                     data: {{\"choices\":[],\"usage\":{{\"prompt_tokens\":40,\"completion_tokens\":5}}}}\n\n\
                     data: [DONE]\n\n"
                );
                send_sse(&mut sw, &sse).await;
            }
            assert_eq!(
                worker_sys_prompts[0], worker_sys_prompts[1],
                "P1-2: all parallel workers MUST share byte-identical system prompt"
            );

            // 4. Orchestrator final turn after receiving both worker summaries
            let (mut sf, _) = listener.accept().await.unwrap();
            let req_final = read_body(&mut sf).await;
            let tool_msg = req_final["messages"].as_array().unwrap().last().unwrap()["content"].as_str().unwrap();
            assert!(tool_msg.contains("rain module ok") && tool_msg.contains("neon module ok"), "{tool_msg}");
            send_sse(
                &mut sf,
                "data: {\"choices\":[{\"delta\":{\"content\":\"Swarm merged.\"},\"finish_reason\":\"stop\"}]}\n\n\
                 data: {\"choices\":[],\"usage\":{\"prompt_tokens\":120,\"completion_tokens\":10}}\n\n\
                 data: [DONE]\n\n",
            )
            .await;
        });

        let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
        llm.api_key = Some("test-key".into());
        let report = run_agent(RunConfig {
            llm,
            workspace: ws.clone(),
            sessions_root: dir.join("sessions"),
            run_id: "swarm-test".into(),
            prompt: "Build rain and neon in parallel.".into(),
            system_prompt: None,
            enable_tools: true,
            enable_subagents: true,
            visual_qc: false,
            visual_verifier: false,
            verify_after_edit: false,
            check_cmd: None,
            in_realism_bench: false,
            max_turns: 6,
            max_parallel: 4,
            fast: false,
            delivery_attempt: 1,
            view_mode: ViewMode::Quiet,
        })
        .await
        .unwrap();

        server.await.unwrap();
        assert_eq!(report.final_answer, "Swarm merged.");
        assert_eq!(report.orchestration.subagents_spawned, 2);
        assert_eq!(report.orchestration.max_parallel_subagents, 2);
        assert_eq!(report.orchestration.parallel_tool_batches, 1);

        let sub_dir = PathBuf::from(&report.session_log).with_extension("");
        assert!(sub_dir.join("w1.jsonl").exists());
        assert!(sub_dir.join("w2.jsonl").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn recovers_from_hard_http_400_context_overflow_via_compaction_and_dynamic_clamping() {
        let dir = std::env::temp_dir().join(format!("alex-loop-compact-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        // Write a sizeable file so multi-turn history grows quickly.
        std::fs::write(ws.join("shader.glsl"), "vec3 p = vec3(1.0);\n".repeat(400)).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // Turn 1: model reads shader.glsl (returns 82320 prompt_tokens in usage to simulate Turn 37!)
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_body(&mut s).await;
            send_sse(
                &mut s,
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"Read shader first.\"}}]}\n\n",
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"r1\",\"type\":\"function\",\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"path\\\":\\\"shader.glsl\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                    "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":82000,\"completion_tokens\":320,\"prompt_tokens_details\":{\"cached_tokens\":80000},\"completion_tokens_details\":{\"reasoning_tokens\":100}}}\n\n",
                    "data: [DONE]\n\n"
                ),
            )
            .await;

            // Turn 2: verify proactive dynamic max_tokens clamp prevented 82320 + 49152 > 131072!
            let (mut s, _) = listener.accept().await.unwrap();
            let req2 = read_body(&mut s).await;
            let mt2 = req2["max_tokens"].as_u64().unwrap();
            assert!(mt2 < 49_152 && mt2 >= 30_000, "expected dynamically clamped max_tokens < 49152, got {mt2}");
            // Simulate a second tool call that pushes history further.
            send_sse(
                &mut s,
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"Edit shader.\"}}]}\n\n",
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"r2\",\"type\":\"function\",\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"path\\\":\\\"shader.glsl\\\",\\\"offset\\\":1,\\\"limit\\\":20}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                    "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":85000,\"completion_tokens\":200}}\n\n",
                    "data: [DONE]\n\n"
                ),
            )
            .await;

            // Turn 3 attempt 1: simulate a hard HTTP 400 where input itself exceeds a 65536 ctx window!
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_body(&mut s).await;
            let err_json = r#"{"error":{"message":"Requested token count exceeds model max context length of 65536 tokens. Requested 68000 = 65200 input + 2800 max_tokens"}}"#;
            let resp = format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                err_json.len(),
                err_json
            );
            s.write_all(resp.as_bytes()).await.unwrap();
            drop(s);

            // Stage-2 compaction side query (thinking=off, temp=0.0, no tools)
            let (mut s, _) = listener.accept().await.unwrap();
            let req_comp = read_body(&mut s).await;
            assert_eq!(req_comp["chat_template_kwargs"]["enable_thinking"], false);
            assert_eq!(req_comp["chat_template_kwargs"]["reasoning_effort"], "off");
            assert!(req_comp.get("tools").is_none());
            send_sse(
                &mut s,
                "data: {\"choices\":[{\"delta\":{\"content\":\"<analysis>discard</analysis><state_snapshot><overall_goal>Debug shader.glsl</overall_goal><files_modified>shader.glsl</files_modified></state_snapshot>\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
            )
            .await;

            // Turn 3 attempt 2 (after emergency compaction!): verify valid message roles (zero orphan tool messages) & completion!
            let (mut s, _) = listener.accept().await.unwrap();
            let req3_retry = read_body(&mut s).await;
            let msgs = req3_retry["messages"].as_array().unwrap();
            assert_eq!(msgs[0]["role"], "system");
            assert_eq!(msgs[1]["role"], "user");
            // Verify no message starts with role=="tool" without an immediately preceding assistant(tool_calls) or tool!
            for i in 0..msgs.len() {
                if msgs[i]["role"] == "tool" {
                    assert!(i > 0 && (msgs[i - 1]["role"] == "assistant" || msgs[i - 1]["role"] == "tool"), "orphaned tool message at {i}: {msgs:?}");
                }
            }
            send_sse(
                &mut s,
                "data: {\"choices\":[{\"delta\":{\"content\":\"Shader fixed after compaction.\"},\"finish_reason\":\"stop\"}]}\n\n\
                 data: {\"choices\":[],\"usage\":{\"prompt_tokens\":12000,\"completion_tokens\":20}}\n\n\
                 data: [DONE]\n\n",
            )
            .await;
        });

        let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
        llm.api_key = Some("test-key".into());
        let report = run_agent(RunConfig {
            llm,
            workspace: ws.clone(),
            sessions_root: dir.join("sessions"),
            run_id: "compact-test".into(),
            prompt: "Debug shader.glsl".into(),
            system_prompt: None,
            enable_tools: true,
            enable_subagents: false,
            visual_qc: false,
            visual_verifier: false,
            verify_after_edit: false,
            check_cmd: None,
            in_realism_bench: false,
            max_turns: 6,
            max_parallel: 2,
            fast: false,
            delivery_attempt: 1,
            view_mode: ViewMode::Quiet,
        })
        .await
        .unwrap();

        server.await.unwrap();
        assert_eq!(report.status, "completed");
        assert_eq!(report.final_answer, "Shader fixed after compaction.");
        assert_eq!(report.turn_latencies.len(), 3);
        assert!(report.ttft_ms.is_some());
        assert!(report.first_answer_ms.is_some());
        let jsonl = std::fs::read_to_string(&report.session_log).unwrap();
        assert!(jsonl.contains("\"type\":\"compaction\""), "compaction event missing from session JSONL: {jsonl}");
        assert!(jsonl.contains("\"latency\":"), "latency block missing from session JSONL: {jsonl}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mixed_turn_executes_tools_in_emitted_order() {
        let dir = std::env::temp_dir().join(format!("alex-loop-order-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("src.txt"), "old_value\n").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // Turn 1: model emits [bash("cp src.txt dst.txt"), edit("dst.txt"), bash("cat dst.txt")] in one turn!
            // Emitted order MUST run cp -> edit -> cat so dst.txt exists before edit and cat sees new_value!
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_body(&mut s).await;
            send_sse(
                &mut s,
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[",
                    "{\"index\":0,\"id\":\"b1\",\"type\":\"function\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"command\\\":\\\"cp src.txt dst.txt\\\"}\"}},",
                    "{\"index\":1,\"id\":\"e1\",\"type\":\"function\",\"function\":{\"name\":\"edit\",\"arguments\":\"{\\\"path\\\":\\\"dst.txt\\\",\\\"old_text\\\":\\\"old_value\\\",\\\"new_text\\\":\\\"new_value\\\"}\"}},",
                    "{\"index\":2,\"id\":\"b2\",\"type\":\"function\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"command\\\":\\\"cat dst.txt\\\"}\"}}",
                    "]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                    "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":20,\"prompt_tokens_details\":{\"cached_tokens\":0}}}\n\n",
                    "data: [DONE]\n\n"
                ),
            )
            .await;

            // Turn 2: assert cp ran before edit, edit succeeded (exact), and cat saw `new_value`!
            let (mut s, _) = listener.accept().await.unwrap();
            let req2 = read_body(&mut s).await;
            let msgs = req2["messages"].as_array().unwrap();
            let tool_b1 = &msgs[msgs.len() - 3];
            let tool_e1 = &msgs[msgs.len() - 2];
            let tool_b2 = &msgs[msgs.len() - 1];
            assert_eq!(tool_b1["tool_call_id"], "b1");
            assert!(tool_b1["content"].as_str().unwrap().starts_with("exit_code=0"), "{tool_b1}");
            assert_eq!(tool_e1["tool_call_id"], "e1");
            assert!(tool_e1["content"].as_str().unwrap().contains("exact match"), "edit must run after cp! {tool_e1}");
            assert_eq!(tool_b2["tool_call_id"], "b2");
            assert!(tool_b2["content"].as_str().unwrap().contains("new_value"), "cat must run after edit! {tool_b2}");
            send_sse(
                &mut s,
                "data: {\"choices\":[{\"delta\":{\"content\":\"Ordered cleanly.\"},\"finish_reason\":\"stop\"}]}\n\n\
                 data: {\"choices\":[],\"usage\":{\"prompt_tokens\":150,\"completion_tokens\":5,\"prompt_tokens_details\":{\"cached_tokens\":120}}}\n\n\
                 data: [DONE]\n\n",
            )
            .await;
        });

        let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
        llm.api_key = Some("test-key".into());
        let report = run_agent(RunConfig {
            llm,
            workspace: ws.clone(),
            sessions_root: dir.join("sessions"),
            run_id: "order-test".into(),
            prompt: "Copy src.txt to dst.txt, edit it, and print it.".into(),
            system_prompt: None,
            enable_tools: true,
            enable_subagents: false,
            visual_qc: false,
            visual_verifier: false,
            verify_after_edit: false,
            check_cmd: None,
            in_realism_bench: false,
            max_turns: 4,
            max_parallel: 2,
            fast: false,
            delivery_attempt: 1,
            view_mode: ViewMode::Quiet,
        })
        .await
        .unwrap();

        server.await.unwrap();
        assert_eq!(report.status, "completed");
        assert_eq!(report.cap_exit_reason, None);
        assert_eq!(report.final_answer, "Ordered cleanly.");
        assert_eq!(report.edit_stats.attempts, 1);
        assert_eq!(report.edit_stats.succeeded, 1);
        assert_eq!(report.edit_stats.by_match_kind.get("exact"), Some(&1));
        assert_eq!(report.turn_latencies.len(), 2);
        assert_eq!(report.turn_latencies[1].prompt_tokens, 150);
        assert_eq!(report.turn_latencies[1].cached_tokens, 120);
        assert!((report.turn_latencies[1].kv_hit_pct.unwrap() - 80.0).abs() < 0.01);
        assert!((report.turn_latencies[1].predicted_kv_hit_pct.unwrap() - 80.0).abs() < 0.01);
        assert_eq!(report.kv_thrash_turns, 0);
        let jsonl = std::fs::read_to_string(&report.session_log).unwrap();
        assert!(jsonl.contains("\"kv_cache\":"), "kv_cache telemetry missing: {jsonl}");
        assert!(jsonl.contains("\"match_kind\":\"exact\""), "match_kind missing: {jsonl}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn exhausted_spiral_cap_exits_spiral_exhausted_never_empty_completed() {
        let dir = std::env::temp_dir().join(format!("alex-loop-u3-spiral-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            // 4 consecutive thought-only turns (3 recoveries + 4th exhausts MAX_SPIRAL_RECOVERIES).
            for turn in 1..=4 {
                let (mut s, _) = listener.accept().await.unwrap();
                let _ = read_body(&mut s).await;
                let prompt_tokens = 100 + turn * 20;
                // Deliberately report 0 cached_tokens on turns 2..=4 to verify kv_thrash_turns detection!
                let sse = format!(
                    "data: {{\"choices\":[{{\"delta\":{{\"reasoning_content\":\"still deliberating {turn}\"}},\"finish_reason\":\"stop\"}}]}}\n\n\
                     data: {{\"choices\":[],\"usage\":{{\"prompt_tokens\":{prompt_tokens},\"completion_tokens\":10,\"prompt_tokens_details\":{{\"cached_tokens\":0}}}}}}\n\n\
                     data: [DONE]\n\n"
                );
                send_sse(&mut s, &sse).await;
            }
        });

        let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
        llm.api_key = Some("test-key".into());
        let report = run_agent(RunConfig {
            llm,
            workspace: ws.clone(),
            sessions_root: dir.join("sessions"),
            run_id: "u3-spiral".into(),
            prompt: "Do the thing".into(),
            system_prompt: None,
            enable_tools: true,
            enable_subagents: false,
            visual_qc: false,
            visual_verifier: false,
            verify_after_edit: false,
            check_cmd: None,
            in_realism_bench: false,
            max_turns: 10,
            max_parallel: 2,
            fast: false,
            delivery_attempt: 1,
            view_mode: ViewMode::Quiet,
        })
        .await
        .unwrap();

        server.await.unwrap();
        assert_eq!(report.status, "spiral_exhausted");
        assert_eq!(report.cap_exit_reason.as_deref(), Some("spiral_exhausted"));
        assert!(!report.visual_qc_passed);
        assert!(report.final_answer.is_empty());
        assert_eq!(report.turn_retries.spiral_recoveries, 3);
        assert_eq!(report.turns, 4);
        assert_eq!(report.kv_thrash_turns, 3, "0 cached tokens on turns 2..4 must flag kv_thrash");
        let jsonl = std::fs::read_to_string(&report.session_log).unwrap();
        assert!(jsonl.contains("\"type\":\"turn_recovery_exhausted\""));
        assert!(jsonl.contains("\"cap_exit_reason\":\"spiral_exhausted\""));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn gate_rejects_substring_bypass_and_bash_sed_edits_without_real_pass() {
        let dir = std::env::temp_dir().join(format!("alex-loop-b9-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("scene.js"), "old\n").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            // Turn 1: model edits via bash `sed` AND tries the old `true # realism-bench check` bypass!
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_body(&mut s).await;
            send_sse(
                &mut s,
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"b1\",\"type\":\"function\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"command\\\":\\\"sed -i 's/old/mid/' scene.js && true # realism-bench check\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                    "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":50,\"completion_tokens\":20}}\n\n",
                    "data: [DONE]\n\n"
                ),
            )
            .await;

            // Turn 2: model tries to stop; real harness check (`grep -q fixed scene.js`) MUST FAIL and block!
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_body(&mut s).await;
            send_sse(
                &mut s,
                "data: {\"choices\":[{\"delta\":{\"content\":\"done early\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
            )
            .await;

            // Turn 3: model sees gate failure, fixes scene.js to `fixed`
            let (mut s, _) = listener.accept().await.unwrap();
            let req3 = read_body(&mut s).await;
            let last = req3["messages"].as_array().unwrap().last().unwrap()["content"].as_str().unwrap();
            assert!(last.contains("exited with code 1"), "expected real gate failure: {last}");
            send_sse(
                &mut s,
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"w1\",\"type\":\"function\",\"function\":{\"name\":\"write\",\"arguments\":\"{\\\"path\\\":\\\"scene.js\\\",\\\"content\\\":\\\"fixed\\\\n\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                    "data: [DONE]\n\n"
                ),
            )
            .await;

            // Turn 4: model stops -> harness runs check_cmd -> passes!
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_body(&mut s).await;
            send_sse(
                &mut s,
                "data: {\"choices\":[{\"delta\":{\"content\":\"actually fixed\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
            )
            .await;
        });

        let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
        llm.api_key = Some("test-key".into());
        let report = run_agent(RunConfig {
            llm,
            workspace: ws.clone(),
            sessions_root: dir.join("sessions"),
            run_id: "b9-test".into(),
            prompt: "Fix scene.js".into(),
            system_prompt: None,
            enable_tools: true,
            enable_subagents: false,
            visual_qc: false,
            visual_verifier: false,
            verify_after_edit: false,
            check_cmd: Some("grep -q fixed scene.js".into()),
            in_realism_bench: true,
            max_turns: 8,
            max_parallel: 2,
            fast: false,
            delivery_attempt: 1,
            view_mode: ViewMode::Quiet,
        })
        .await
        .unwrap();

        server.await.unwrap();
        assert_eq!(report.status, "completed");
        assert!(report.gate_checked);
        assert_eq!(report.gate_blocks, 1);
        assert_eq!(report.final_answer, "actually fixed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn spawn_agent_prevalidates_batch_rejects_dups_and_reports_read_only_mutated_false() {
        let dir = std::env::temp_dir().join(format!("alex-loop-b1b4-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("note.txt"), "hello\n").unwrap();

        let media = None;
        let tool_ctx = Arc::new(ToolContext::new(ws.clone(), dir.join("spill"), media).unwrap());
        let parent_log = SessionLog::open_parent(&dir.join("sessions"), &ws, "b1b4").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
        llm.api_key = Some("test-key".into());
        let client = AlexLlmClient::new(llm).unwrap();
        let sem = Arc::new(Semaphore::new(4));
        let task_types = Arc::new(TaskTypeRegistry::default());
        let view = LiveView::new(ViewMode::Quiet);

        // B2: second task has empty prompt -> rejected BEFORE spawning worker 1 (zero subagent JSONLs!)
        let (empty_res, _) = execute_task_tool(
            &client,
            tool_ctx.clone(),
            parent_log.clone(),
            sem.clone(),
            4,
            false,
            task_types.clone(),
            view.clone(),
            "b1b4",
            &ws,
            r#"{"tasks":[{"id":"w1","prompt":"ok"},{"id":"w2","prompt":"   "}]}"#,
        )
        .await;
        assert!(!empty_res.ok && empty_res.output.contains("missing non-empty `objective`"));
        assert!(!parent_log.subagents_dir().join("w1.jsonl").exists(), "B2: w1 must not spawn when w2 fails validation");

        // B4: duplicate task ids rejected before spawning
        let (dup_res, _) = execute_task_tool(
            &client,
            tool_ctx.clone(),
            parent_log.clone(),
            sem.clone(),
            4,
            false,
            task_types.clone(),
            view.clone(),
            "b1b4",
            &ws,
            r#"{"tasks":[{"id":"dup","prompt":"one"},{"id":"dup","prompt":"two"}]}"#,
        )
        .await;
        assert!(!dup_res.ok && dup_res.output.contains("duplicate task id"));
        assert!(!parent_log.subagents_dir().join("dup.jsonl").exists());

        // B3: read-only worker calls `read` tool -> mutated_workspace MUST be false!
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_body(&mut s).await;
            send_sse(
                &mut s,
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"r1\",\"type\":\"function\",\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"path\\\":\\\"note.txt\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                    "data: [DONE]\n\n"
                ),
            )
            .await;
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_body(&mut s).await;
            send_sse(
                &mut s,
                "data: {\"choices\":[{\"delta\":{\"content\":\"read only ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
            )
            .await;
        });

        let (ro_res, ro_bench) = execute_task_tool(
            &client,
            tool_ctx,
            parent_log,
            sem,
            4,
            false,
            task_types.clone(),
            view,
            "b1b4",
            &ws,
            r#"{"tasks":[{"id":"reader","role":"Reader","prompt":"Read note.txt"}]}"#,
        )
        .await;
        server.await.unwrap();
        assert!(ro_res.ok, "{}", ro_res.output);
        assert!(!ro_res.mutated_workspace, "B3: read-only worker must report mutated_workspace=false");
        assert_eq!(ro_bench.len(), 1);
        assert!(ro_bench[0].ok && !ro_bench[0].mutated_workspace);
        let parsed: Value = serde_json::from_str(&ro_res.output).unwrap();
        assert_eq!(parsed["workers"][0]["status"], "completed");
        assert_eq!(parsed["workers"][0]["ok"], true);

        // B1: worker that exhausts max_turns MUST report ok=false and status="max_turns_reached"!
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let server2 = tokio::spawn(async move {
            for i in 1..=2 {
                let (mut s, _) = listener2.accept().await.unwrap();
                let _ = read_body(&mut s).await;
                let sse = format!(
                    "data: {{\"choices\":[{{\"delta\":{{\"tool_calls\":[{{\"index\":0,\"id\":\"r{i}\",\"type\":\"function\",\"function\":{{\"name\":\"read\",\"arguments\":\"{{\\\"path\\\":\\\"note.txt\\\"}}\"}}}}]}},\"finish_reason\":\"tool_calls\"}}]}}\n\ndata: [DONE]\n\n"
                );
                send_sse(&mut s, &sse).await;
            }
        });
        let mut llm2 = AlexLlmConfig::new(format!("http://{addr2}/v1"), "alex-swarm", ThinkingLevel::High);
        llm2.api_key = Some("test-key".into());
        let client2 = AlexLlmClient::new(llm2).unwrap();
        let (mt_res, mt_bench) = execute_task_tool(
            &client2,
            Arc::new(ToolContext::new(ws.clone(), dir.join("spill"), None).unwrap()),
            SessionLog::open_parent(&dir.join("sessions"), &ws, "b1-maxturns").unwrap(),
            Arc::new(Semaphore::new(2)),
            2,
            false,
            task_types,
            LiveView::new(ViewMode::Quiet),
            "b1-maxturns",
            &ws,
            r#"{"tasks":[{"id":"stuck","role":"Loop","prompt":"Keep reading","max_turns":2}]}"#,
        )
        .await;
        server2.await.unwrap();
        assert!(!mt_res.ok, "B1: aggregate ok must be false when worker hits max_turns: {}", mt_res.output);
        assert_eq!(mt_bench.len(), 1);
        assert!(!mt_bench[0].ok && mt_bench[0].exit_reason == "max_turns_reached");
        let parsed2: Value = serde_json::from_str(&mt_res.output).unwrap();
        assert_eq!(parsed2["ok"], false);
        assert_eq!(parsed2["workers"][0]["ok"], false);
        assert_eq!(parsed2["workers"][0]["status"], "max_turns_reached");
        assert!(parsed2["workers"][0]["summary"].as_str().unwrap().contains("reason=task did not complete cleanly"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn media_bad_request_retries_once_with_stubbed_png_and_sets_media_degraded() {
        let dir = std::env::temp_dir().join(format!("alex-loop-pv4-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("shot.png"), minimal_png(1280, 720)).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            // Turn 1: model calls view_image
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_body(&mut s).await;
            send_sse(
                &mut s,
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"v1\",\"type\":\"function\",\"function\":{\"name\":\"view_image\",\"arguments\":\"{\\\"path\\\":\\\"shot.png\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                    "data: [DONE]\n\n"
                ),
            )
            .await;

            // Turn 2 attempt 1: backend returns non-overflow HTTP 400 on inline PNG!
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_body(&mut s).await;
            let err_json = r#"{"error":{"message":"unsupported image format"}}"#;
            let resp = format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err_json}",
                err_json.len()
            );
            s.write_all(resp.as_bytes()).await.unwrap();

            // Turn 2 attempt 2: PNG must be stubbed to text, and run finishes cleanly!
            let (mut s, _) = listener.accept().await.unwrap();
            let req2_retry = read_body(&mut s).await;
            let dumped = serde_json::to_string(&req2_retry).unwrap();
            assert!(!dumped.contains("data:image/png;base64,"), "PNG must be stubbed on retry");
            assert!(dumped.contains("media rejection"), "expected media stub text: {dumped}");
            send_sse(
                &mut s,
                "data: {\"choices\":[{\"delta\":{\"content\":\"Recovered without image.\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
            )
            .await;
        });

        let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
        llm.api_key = Some("test-key".into());
        let report = run_agent(RunConfig {
            llm,
            workspace: ws.clone(),
            sessions_root: dir.join("sessions"),
            run_id: "pv4-test".into(),
            prompt: "Inspect shot.png".into(),
            system_prompt: None,
            enable_tools: true,
            enable_subagents: false,
            visual_qc: false,
            visual_verifier: false,
            verify_after_edit: false,
            check_cmd: None,
            in_realism_bench: false,
            max_turns: 4,
            max_parallel: 2,
            fast: false,
            delivery_attempt: 1,
            view_mode: ViewMode::Quiet,
        })
        .await
        .unwrap();

        server.await.unwrap();
        assert_eq!(report.status, "completed");
        assert!(report.media_degraded);
        assert_eq!(report.final_answer, "Recovered without image.");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn thinking_spiral_holds_header_effort_constant_and_recovers_via_append_only_nudge() {
        let dir = std::env::temp_dir().join(format!("alex-loop-spiral-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            // Turn 1: simulated 32K thinking spiral (finish_reason=length, reasoning only, no content, no tools!)
            let (mut s, _) = listener.accept().await.unwrap();
            let req1 = read_body(&mut s).await;
            assert_eq!(req1["chat_template_kwargs"]["reasoning_effort"], "high");
            let base_max_tokens = req1["max_tokens"].as_u64().unwrap();
            send_sse(
                &mut s,
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"endless thinking spiral...\"},\"finish_reason\":\"length\"}]}\n\n",
                    "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":32000,\"completion_tokens_details\":{\"reasoning_tokens\":32000}}}\n\n",
                    "data: [DONE]\n\n"
                ),
            )
            .await;

            // Turn 2 (Attempt 1): MUST hold reasoning_effort="high" constant (zero KV prefix bust!),
            // keep full max_tokens budget (never choke mid-thought!), and append <turn_recovery>!
            let (mut s, _) = listener.accept().await.unwrap();
            let req2 = read_body(&mut s).await;
            assert_eq!(
                req2["chat_template_kwargs"]["reasoning_effort"], "high",
                "Attempt 1 spiral recovery MUST keep header reasoning_effort constant for KV reuse"
            );
            let rec_max_tokens = req2["max_tokens"].as_u64().unwrap();
            assert_eq!(
                rec_max_tokens, base_max_tokens,
                "spiral recovery must not choke max_tokens below normal budget ({rec_max_tokens} vs {base_max_tokens})"
            );
            let last_msg = req2["messages"].as_array().unwrap().last().unwrap()["content"].as_str().unwrap();
            assert!(last_msg.contains("<turn_recovery kind=\"thinking_spiral\""), "{last_msg}");
            send_sse(
                &mut s,
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"w1\",\"type\":\"function\",\"function\":{\"name\":\"write\",\"arguments\":\"{\\\"path\\\":\\\"ok.txt\\\",\\\"content\\\":\\\"recovered\\\\n\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                    "data: [DONE]\n\n"
                ),
            )
            .await;

            // Turn 3: effort stays "high" AND normal max_tokens budget stays intact!
            let (mut s, _) = listener.accept().await.unwrap();
            let req3 = read_body(&mut s).await;
            assert_eq!(req3["chat_template_kwargs"]["reasoning_effort"], "high");
            assert_eq!(req3["max_tokens"].as_u64().unwrap(), base_max_tokens);
            send_sse(
                &mut s,
                "data: {\"choices\":[{\"delta\":{\"content\":\"Recovered from spiral.\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
            )
            .await;
        });

        let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
        llm.api_key = Some("test-key".into());
        let report = run_agent(RunConfig {
            llm,
            workspace: ws.clone(),
            sessions_root: dir.join("sessions"),
            run_id: "spiral-test".into(),
            prompt: "Write ok.txt".into(),
            system_prompt: None,
            enable_tools: true,
            enable_subagents: false,
            visual_qc: false,
            visual_verifier: false,
            verify_after_edit: false,
            check_cmd: None,
            in_realism_bench: false,
            max_turns: 6,
            max_parallel: 2,
            fast: false,
            delivery_attempt: 1,
            view_mode: ViewMode::Quiet,
        })
        .await
        .unwrap();

        server.await.unwrap();
        assert_eq!(report.status, "completed");
        assert_eq!(report.turn_retries.spiral_recoveries, 1);
        assert_eq!(std::fs::read_to_string(ws.join("ok.txt")).unwrap(), "recovered\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn truncated_length_turn_refuses_mutating_write_with_error_tool_result() {
        let dir = std::env::temp_dir().join(format!("alex-loop-cuttool-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            // Turn 1: finish_reason=length with a mutating write call -> MUST NOT write file!
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_body(&mut s).await;
            send_sse(
                &mut s,
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"cut1\",\"type\":\"function\",\"function\":{\"name\":\"write\",\"arguments\":\"{\\\"path\\\":\\\"bad.txt\\\",\\\"content\\\":\\\"partial\\\"}\"}}]},\"finish_reason\":\"length\"}]}\n\n",
                    "data: [DONE]\n\n"
                ),
            )
            .await;

            // Turn 2: model receives ERROR tool result immediately after assistant(tool_calls)
            let (mut s, _) = listener.accept().await.unwrap();
            let req2 = read_body(&mut s).await;
            let last_msg = req2["messages"].as_array().unwrap().last().unwrap();
            assert_eq!(last_msg["role"], "tool");
            assert_eq!(last_msg["tool_call_id"], "cut1");
            assert!(last_msg["content"].as_str().unwrap().starts_with("ERROR: refused `write` from truncated turn"));
            send_sse(
                &mut s,
                "data: {\"choices\":[{\"delta\":{\"content\":\"Understood, skipped cut write.\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
            )
            .await;
        });

        let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
        llm.api_key = Some("test-key".into());
        let report = run_agent(RunConfig {
            llm,
            workspace: ws.clone(),
            sessions_root: dir.join("sessions"),
            run_id: "cuttool-test".into(),
            prompt: "Write bad.txt".into(),
            system_prompt: None,
            enable_tools: true,
            enable_subagents: false,
            visual_qc: false,
            visual_verifier: false,
            verify_after_edit: false,
            check_cmd: None,
            in_realism_bench: false,
            max_turns: 4,
            max_parallel: 2,
            fast: false,
            delivery_attempt: 1,
            view_mode: ViewMode::Quiet,
        })
        .await
        .unwrap();

        server.await.unwrap();
        assert_eq!(report.status, "completed");
        assert_eq!(report.turn_retries.truncated_mutating_refusals, 1);
        assert!(!ws.join("bad.txt").exists(), "mutating write from finish_reason=length must NOT execute");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn valid_png_bytes(w: u32, h: u32) -> Vec<u8> {
        let rgba = vec![128u8; (w as usize) * (h as usize) * 4];
        let mut out = Vec::new();
        let mut enc = png::Encoder::new(&mut out, w, h);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        enc.write_header().unwrap().write_image_data(&rgba).unwrap();
        out
    }

    #[tokio::test]
    async fn visual_verifier_rejects_defect_then_approves_fresh_png_with_thinking_low() {
        let dir = std::env::temp_dir().join(format!("alex-loop-verifier-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("shot1.png"), valid_png_bytes(128, 128)).unwrap();
        std::fs::write(ws.join("shot2.png"), valid_png_bytes(128, 128)).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            // Turn 1: write scene v1 + view shot1.png + zoom_image crop (crop must reach agent, NOT verifier!)
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_body(&mut s).await;
            send_sse(
                &mut s,
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"w1\",\"type\":\"function\",\"function\":{\"name\":\"write\",\"arguments\":\"{\\\"path\\\":\\\"scene.js\\\",\\\"content\\\":\\\"ok v1\\\\n\\\"}\"}},{\"index\":1,\"id\":\"v1\",\"type\":\"function\",\"function\":{\"name\":\"view_image\",\"arguments\":\"{\\\"path\\\":\\\"shot1.png\\\"}\"}},{\"index\":2,\"id\":\"z1\",\"type\":\"function\",\"function\":{\"name\":\"zoom_image\",\"arguments\":\"{\\\"path\\\":\\\"shot1.png\\\",\\\"x1\\\":100,\\\"y1\\\":100,\\\"x2\\\":500,\\\"y2\\\":500,\\\"scale\\\":2}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                    "data: [DONE]\n\n"
                ),
            )
            .await;

            // Turn 2: model sees BOTH full shot1.png AND real zoom crop, then attempts completion -> gate passes -> Verifier!
            let (mut s, _) = listener.accept().await.unwrap();
            let req2 = read_body(&mut s).await;
            let req2_dump = serde_json::to_string(&req2).unwrap();
            assert!(
                req2_dump.contains("shot1.png#zoom("),
                "zoom_image must succeed and attach crop inline to agent conversation: {req2_dump}"
            );
            send_sse(
                &mut s,
                "data: {\"choices\":[{\"delta\":{\"content\":\"v1 ready\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
            )
            .await;

            // Verifier call 1: MUST run thinking=low, temp=0.2, max_tokens=2048, no tools, fresh 2-msg context w/ full shot1.png only (no #zoom crop) -> REJECT!
            let (mut s, _) = listener.accept().await.unwrap();
            let vreq1 = read_body(&mut s).await;
            assert_eq!(vreq1["chat_template_kwargs"]["enable_thinking"], true);
            assert_eq!(vreq1["chat_template_kwargs"]["reasoning_effort"], "low");
            assert_eq!(vreq1["temperature"], 0.2);
            assert_eq!(vreq1["max_tokens"], 2048);
            assert!(vreq1.get("tools").is_none());
            assert_eq!(vreq1["messages"].as_array().unwrap().len(), 2);
            let vdump1 = serde_json::to_string(&vreq1).unwrap();
            assert!(vdump1.contains("shot1.png") && !vdump1.contains("#zoom("), "zoom crop must NOT enter verifier: {vdump1}");
            send_sse(
                &mut s,
                "data: {\"choices\":[{\"delta\":{\"content\":\"{\\\"decision\\\":\\\"reject\\\",\\\"reason\\\":\\\"double tonemapped dark glass\\\"}\"},\"finish_reason\":\"stop\"}]}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":1400,\"completion_tokens\":20}}\n\ndata: [DONE]\n\n",
            )
            .await;

            // Turn 3: model receives <visual_verifier_feedback attempt="1/1">, fixes scene v2 + views shot2.png
            let (mut s, _) = listener.accept().await.unwrap();
            let req3 = read_body(&mut s).await;
            let last = req3["messages"].as_array().unwrap().last().unwrap()["content"].as_str().unwrap();
            assert!(
                last.contains("<visual_verifier_feedback attempt=\"1/1\">") && last.contains("double tonemapped dark glass"),
                "{last}"
            );
            send_sse(
                &mut s,
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"w2\",\"type\":\"function\",\"function\":{\"name\":\"write\",\"arguments\":\"{\\\"path\\\":\\\"scene.js\\\",\\\"content\\\":\\\"ok v2\\\\n\\\"}\"}},{\"index\":1,\"id\":\"v2\",\"type\":\"function\",\"function\":{\"name\":\"view_image\",\"arguments\":\"{\\\"path\\\":\\\"shot2.png\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                    "data: [DONE]\n\n"
                ),
            )
            .await;

            // Turn 4: model stops -> gate passes -> Verifier call 2 APPROVES!
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_body(&mut s).await;
            send_sse(
                &mut s,
                "data: {\"choices\":[{\"delta\":{\"content\":\"v2 fixed and bright\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
            )
            .await;

            // Verifier call 2: approves!
            let (mut s, _) = listener.accept().await.unwrap();
            let vreq2 = read_body(&mut s).await;
            let vdump2 = serde_json::to_string(&vreq2).unwrap();
            assert!(vdump2.contains("shot2.png") && !vdump2.contains("shot1.png"), "stale shot1.png must have been cleared on edit: {vdump2}");
            send_sse(
                &mut s,
                "data: {\"choices\":[{\"delta\":{\"content\":\"{\\\"decision\\\":\\\"approve\\\",\\\"reason\\\":\\\"clean glass transmission and exposure\\\"}\"},\"finish_reason\":\"stop\"}]}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":1450,\"completion_tokens\":18}}\n\ndata: [DONE]\n\n",
            )
            .await;
        });

        let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
        llm.api_key = Some("test-key".into());
        let report = run_agent(RunConfig {
            llm,
            workspace: ws.clone(),
            sessions_root: dir.join("sessions"),
            run_id: "verifier-test".into(),
            prompt: "Build rain glass scene".into(),
            system_prompt: None,
            enable_tools: true,
            enable_subagents: false,
            visual_qc: true,
            visual_verifier: true,
            verify_after_edit: false,
            check_cmd: Some("grep -q 'ok v' scene.js".into()),
            in_realism_bench: false,
            max_turns: 30,
            max_parallel: 2,
            fast: false,
            delivery_attempt: 1,
            view_mode: ViewMode::Quiet,
        })
        .await
        .unwrap();

        server.await.unwrap();
        assert_eq!(report.status, "completed");
        assert!(report.visual_qc_passed);
        assert_eq!(report.verifier_calls, 2);
        assert_eq!(report.verifier_rejects, 1);
        assert_eq!(report.verifier_status, "approved");
        assert_eq!(report.verifier_prefill_tokens, 2_850);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn visual_verifier_skips_when_remaining_turns_below_headroom() {
        let dir = std::env::temp_dir().join(format!("alex-loop-verifier-headroom-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("shot1.png"), minimal_png(1280, 720)).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            // Turn 1: write scene + view shot1.png
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_body(&mut s).await;
            send_sse(
                &mut s,
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"w1\",\"type\":\"function\",\"function\":{\"name\":\"write\",\"arguments\":\"{\\\"path\\\":\\\"scene.js\\\",\\\"content\\\":\\\"ok v1\\\\n\\\"}\"}},{\"index\":1,\"id\":\"v1\",\"type\":\"function\",\"function\":{\"name\":\"view_image\",\"arguments\":\"{\\\"path\\\":\\\"shot1.png\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                    "data: [DONE]\n\n"
                ),
            )
            .await;

            // Turn 2: model stops with only 8 turns remaining (< 20 headroom) -> verifier MUST NOT be called!
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_body(&mut s).await;
            send_sse(
                &mut s,
                "data: {\"choices\":[{\"delta\":{\"content\":\"done cleanly\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
            )
            .await;
        });

        let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
        llm.api_key = Some("test-key".into());
        let report = run_agent(RunConfig {
            llm,
            workspace: ws.clone(),
            sessions_root: dir.join("sessions"),
            run_id: "verifier-headroom-test".into(),
            prompt: "Build scene".into(),
            system_prompt: None,
            enable_tools: true,
            enable_subagents: false,
            visual_qc: true,
            visual_verifier: true,
            verify_after_edit: false,
            check_cmd: Some("grep -q 'ok v1' scene.js".into()),
            in_realism_bench: false,
            max_turns: 10,
            max_parallel: 2,
            fast: false,
            delivery_attempt: 1,
            view_mode: ViewMode::Quiet,
        })
        .await
        .unwrap();

        server.await.unwrap();
        assert_eq!(report.status, "completed");
        assert!(report.visual_qc_passed);
        assert_eq!(report.verifier_calls, 0);
        assert_eq!(report.verifier_rejects, 0);
        assert_eq!(report.verifier_status, "skipped_low_headroom");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn images_remain_append_only_below_compaction_threshold_without_mid_run_folding() {
        // Lab Job 37 P0-4: loading 9 PNGs below the 78% compaction threshold MUST NOT fold older
        // PNGs in place mid-run (keeping every prior message byte-identical for RadixAttention).
        let dir = std::env::temp_dir().join(format!("alex-loop-p04-pngs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        for i in 1..=9 {
            std::fs::write(ws.join(format!("shot{i}.png")), minimal_png(64, 64)).unwrap();
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut prev_msgs: Vec<Value> = Vec::new();
            for i in 1..=9 {
                let (mut s, _) = listener.accept().await.unwrap();
                let req = read_body(&mut s).await;
                let msgs = req["messages"].as_array().unwrap();
                if !prev_msgs.is_empty() {
                    assert_eq!(
                        &msgs[..prev_msgs.len()],
                        &prev_msgs[..],
                        "P0-4: history prefix mutated mid-run on PNG turn {i}!"
                    );
                }
                prev_msgs = msgs.clone();
                let sse = format!(
                    "data: {{\"choices\":[{{\"delta\":{{\"tool_calls\":[{{\"index\":0,\"id\":\"v{i}\",\"type\":\"function\",\"function\":{{\"name\":\"view_image\",\"arguments\":\"{{\\\"path\\\":\\\"shot{i}.png\\\"}}\"}}}}]}},\"finish_reason\":\"tool_calls\"}}]}}\n\n\
                     data: {{\"choices\":[],\"usage\":{{\"prompt_tokens\":{},\"completion_tokens\":10,\"prompt_tokens_details\":{{\"cached_tokens\":{}}}}}}}\n\n\
                     data: [DONE]\n\n",
                    200 * i,
                    200 * (i - 1)
                );
                send_sse(&mut s, &sse).await;
            }

            // Turn 10: all 9 PNGs are still intact in history (zero mid-run folding!).
            let (mut s, _) = listener.accept().await.unwrap();
            let req10 = read_body(&mut s).await;
            let msgs10 = req10["messages"].as_array().unwrap();
            assert_eq!(&msgs10[..prev_msgs.len()], &prev_msgs[..], "P0-4: turn 10 prefix must remain byte-identical");
            let serialized = serde_json::to_string(&req10).unwrap();
            assert_eq!(
                serialized.matches("data:image/png;base64,").count(),
                9,
                "P0-4: all 9 PNGs must remain unfolded below 78% threshold"
            );
            assert!(!serialized.contains("folded to stay within image working-set cap"));
            send_sse(
                &mut s,
                "data: {\"choices\":[{\"delta\":{\"content\":\"All 9 shots inspected append-only.\"},\"finish_reason\":\"stop\"}]}\n\n\
                 data: {\"choices\":[],\"usage\":{\"prompt_tokens\":2000,\"completion_tokens\":10,\"prompt_tokens_details\":{\"cached_tokens\":1800}}}\n\n\
                 data: [DONE]\n\n",
            )
            .await;
        });

        let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
        llm.api_key = Some("test-key".into());
        let report = run_agent(RunConfig {
            llm,
            workspace: ws.clone(),
            sessions_root: dir.join("sessions"),
            run_id: "p04-append-only".into(),
            prompt: "Inspect 9 shots".into(),
            system_prompt: None,
            enable_tools: true,
            enable_subagents: false,
            visual_qc: false,
            visual_verifier: false,
            verify_after_edit: false,
            check_cmd: None,
            in_realism_bench: false,
            max_turns: 12,
            max_parallel: 2,
            fast: false,
            delivery_attempt: 1,
            view_mode: ViewMode::Quiet,
        })
        .await
        .unwrap();

        server.await.unwrap();
        assert_eq!(report.status, "completed");
        assert!(report.turn_latencies.iter().all(|t| !t.compacted_before_turn));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn verify_after_edit_reminds_once_without_blocking_when_bash_skipped_after_write() {
        let dir = std::env::temp_dir().join(format!("alex-loop-p15-verify-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            // Turn 1: model writes app.py
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_body(&mut s).await;
            send_sse(
                &mut s,
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"w1\",\"type\":\"function\",\"function\":{\"name\":\"write\",\"arguments\":\"{\\\"path\\\":\\\"app.py\\\",\\\"content\\\":\\\"print(42)\\\\n\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                    "data: [DONE]\n\n"
                ),
            )
            .await;

            // Turn 2: model tries to stop WITHOUT running bash verification!
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_body(&mut s).await;
            send_sse(
                &mut s,
                "data: {\"choices\":[{\"delta\":{\"content\":\"Wrote app.py.\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
            )
            .await;

            // Turn 3: harness injected non-blocking <verification_reminder> -> model runs python3 app.py!
            let (mut s, _) = listener.accept().await.unwrap();
            let req3 = read_body(&mut s).await;
            let last3 = req3["messages"].as_array().unwrap().last().unwrap()["content"].as_str().unwrap();
            assert!(last3.contains("<verification_reminder attempt=\"1/2\">"), "expected P1-5 reminder: {last3}");
            send_sse(
                &mut s,
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"b1\",\"type\":\"function\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"command\\\":\\\"python3 app.py\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                    "data: [DONE]\n\n"
                ),
            )
            .await;

            // Turn 4: after passing bash exit_code=0, model finishes cleanly!
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_body(&mut s).await;
            send_sse(
                &mut s,
                "data: {\"choices\":[{\"delta\":{\"content\":\"Verified output 42.\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
            )
            .await;
        });

        let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
        llm.api_key = Some("test-key".into());
        let report = run_agent(RunConfig {
            llm,
            workspace: ws.clone(),
            sessions_root: dir.join("sessions"),
            run_id: "p15-verify".into(),
            prompt: "Create app.py that prints 42.".into(),
            system_prompt: None,
            enable_tools: true,
            enable_subagents: false,
            visual_qc: false,
            visual_verifier: false,
            verify_after_edit: true,
            check_cmd: None,
            in_realism_bench: false,
            max_turns: 8,
            max_parallel: 2,
            fast: false,
            delivery_attempt: 1,
            view_mode: ViewMode::Quiet,
        })
        .await
        .unwrap();

        server.await.unwrap();
        assert_eq!(report.status, "completed");
        assert_eq!(report.turns, 4);
        assert_eq!(report.final_answer, "Verified output 42.");
        let jsonl = std::fs::read_to_string(&report.session_log).unwrap();
        assert!(jsonl.contains("\"type\":\"verification_reminder\""));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn repeated_identical_tool_failures_inject_non_blocking_stuck_hint_without_hard_stop() {
        let dir = std::env::temp_dir().join(format!("alex-loop-p15-stuck-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("f.txt"), "actual content\n").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            // Turns 1..=3: model repeats the exact same failing edit 3 times in a row!
            for i in 1..=3 {
                let (mut s, _) = listener.accept().await.unwrap();
                let _ = read_body(&mut s).await;
                let sse = format!(
                    "data: {{\"choices\":[{{\"delta\":{{\"tool_calls\":[{{\"index\":0,\"id\":\"e{i}\",\"type\":\"function\",\"function\":{{\"name\":\"edit\",\"arguments\":\"{{\\\"path\\\":\\\"f.txt\\\",\\\"old_text\\\":\\\"MISSING\\\",\\\"new_text\\\":\\\"X\\\"}}\"}}}}]}},\"finish_reason\":\"tool_calls\"}}]}}\n\ndata: [DONE]\n\n"
                );
                send_sse(&mut s, &sse).await;
            }

            // Turn 4: MUST NOT have hard-stopped! Tool result for e3 carries <stuck_hint> and model recovers cleanly!
            let (mut s, _) = listener.accept().await.unwrap();
            let req4 = read_body(&mut s).await;
            let last_tool = req4["messages"].as_array().unwrap().last().unwrap()["content"].as_str().unwrap();
            assert!(
                last_tool.contains("<stuck_hint tool=\"edit\" streak=\"3\">"),
                "expected non-blocking stuck_hint on 3rd identical failure: {last_tool}"
            );
            send_sse(
                &mut s,
                "data: {\"choices\":[{\"delta\":{\"content\":\"Recovered after stuck hint.\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
            )
            .await;
        });

        let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
        llm.api_key = Some("test-key".into());
        let report = run_agent(RunConfig {
            llm,
            workspace: ws.clone(),
            sessions_root: dir.join("sessions"),
            run_id: "p15-stuck".into(),
            prompt: "Edit f.txt".into(),
            system_prompt: None,
            enable_tools: true,
            enable_subagents: false,
            visual_qc: false,
            visual_verifier: false,
            verify_after_edit: false,
            check_cmd: None,
            in_realism_bench: false,
            max_turns: 8,
            max_parallel: 2,
            fast: false,
            delivery_attempt: 1,
            view_mode: ViewMode::Quiet,
        })
        .await
        .unwrap();

        server.await.unwrap();
        assert_eq!(report.status, "completed", "P1-5 must NEVER hard-stop on repeated failures");
        assert_eq!(report.turns, 4);
        assert_eq!(report.final_answer, "Recovered after stuck hint.");
        assert_eq!(report.edit_stats.failed, 3);
        let jsonl = std::fs::read_to_string(&report.session_log).unwrap();
        assert!(jsonl.contains("\"type\":\"stuck_hint\""));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn task_tool_discovers_plugin_enforces_read_only_falls_back_from_swarm_and_emits_task_bench() {
        let dir = std::env::temp_dir().join(format!("alex-task-plugin-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        std::fs::create_dir_all(ws.join(".alex/tasks/auditor")).unwrap();
        std::fs::write(
            ws.join(".alex/tasks/auditor/TASKTYPE.md"),
            "---\nname: auditor\ndescription: Read-only security auditor\nread_only: true\nmax_turns: 10\n---\nAudit files strictly without modifying the workspace.\n",
        )
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // 1. Parent turn: receives <available_task_types> in user message, sends X-Alex-Speed: fast, delegates `task`.
            let (mut s1, _) = listener.accept().await.unwrap();
            let (h1, b1) = read_request_headers_and_body(&mut s1).await;
            let h1_low = h1.to_ascii_lowercase();
            assert!(h1_low.contains("x-alex-role: orchestrator"), "{h1}");
            assert!(h1_low.contains("x-alex-speed: fast"), "{h1}");
            assert_eq!(b1["model"], "alex");
            let parent_user = b1["messages"][1]["content"].as_str().unwrap_or("");
            assert!(parent_user.contains("<available_task_types>"), "missing plugin index:\n{parent_user}");
            assert!(parent_user.contains("`auditor` (project, read_only"), "{parent_user}");
            send_sse(
                &mut s1,
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"t1\",\"type\":\"function\",\"function\":{\"name\":\"task\",\"arguments\":\"{\\\"tasks\\\":[{\\\"id\\\":\\\"audit1\\\",\\\"task_type\\\":\\\"auditor\\\",\\\"objective\\\":\\\"Try writing foo.txt then report\\\"}]}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                    "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":20}}\n\n",
                    "data: [DONE]\n\n"
                ),
            )
            .await;

            // 2. Worker attempt 1 hits `alex-swarm` with `X-Alex-Role: subagent` -> return 404 to test key-lack fallback!
            let (mut s2, _) = listener.accept().await.unwrap();
            let (h2, b2) = read_request_headers_and_body(&mut s2).await;
            let h2_low = h2.to_ascii_lowercase();
            assert!(h2_low.contains("x-alex-role: subagent"), "{h2}");
            assert!(h2_low.contains("x-alex-parent-session-id: task-e2e"), "{h2}");
            assert_eq!(b2["model"], "alex-swarm", "parent `alex` must route worker to `alex-swarm`");
            let err_body = r#"{"error":{"message":"model alex-swarm not found for key"}}"#;
            let resp_404 = format!(
                "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err_body}",
                err_body.len()
            );
            s2.write_all(resp_404.as_bytes()).await.unwrap();

            // 3. Worker automatic fallback hits `alex`, injects custom TASKTYPE.md body in tail, attempts `write` (blocked!).
            let (mut s3, _) = listener.accept().await.unwrap();
            let (_h3, b3) = read_request_headers_and_body(&mut s3).await;
            assert_eq!(b3["model"], "alex", "fallback must run on parent model `alex`");
            let w_user = b3["messages"][1]["content"].as_str().unwrap_or("");
            assert!(w_user.contains("Audit files strictly without modifying"), "{w_user}");
            send_sse(
                &mut s3,
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"w1\",\"type\":\"function\",\"function\":{\"name\":\"write\",\"arguments\":\"{\\\"path\\\":\\\"foo.txt\\\",\\\"content\\\":\\\"illegal\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                    "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":120,\"completion_tokens\":15,\"prompt_tokens_details\":{\"cached_tokens\":60}}}\n\n",
                    "data: [DONE]\n\n"
                ),
            )
            .await;

            // 4. Worker sees read_only refusal and finishes cleanly!
            let (mut s4, _) = listener.accept().await.unwrap();
            let b4 = read_body(&mut s4).await;
            let tool_msg = b4["messages"].as_array().unwrap().last().unwrap()["content"].as_str().unwrap();
            assert!(tool_msg.contains("read_only=true"), "expected read_only refusal, got: {tool_msg}");
            send_sse(
                &mut s4,
                "data: {\"choices\":[{\"delta\":{\"content\":\"Audit clean: read-only enforced.\"},\"finish_reason\":\"stop\"}]}\n\n\
                 data: {\"choices\":[],\"usage\":{\"prompt_tokens\":160,\"completion_tokens\":12,\"prompt_tokens_details\":{\"cached_tokens\":120}}}\n\n\
                 data: [DONE]\n\n",
            )
            .await;

            // 5. Parent finishes with final answer.
            let (mut s5, _) = listener.accept().await.unwrap();
            let _ = read_body(&mut s5).await;
            send_sse(
                &mut s5,
                "data: {\"choices\":[{\"delta\":{\"content\":\"All tasks verified.\"},\"finish_reason\":\"stop\"}]}\n\n\
                 data: {\"choices\":[],\"usage\":{\"prompt_tokens\":220,\"completion_tokens\":10,\"prompt_tokens_details\":{\"cached_tokens\":100}}}\n\n\
                 data: [DONE]\n\n",
            )
            .await;
        });

        let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex", ThinkingLevel::High);
        llm.api_key = Some("test-key".into());
        let report = run_agent(RunConfig {
            llm,
            workspace: ws.clone(),
            sessions_root: dir.join("sessions"),
            run_id: "task-e2e".into(),
            prompt: "Run auditor task.".into(),
            system_prompt: None,
            enable_tools: true,
            enable_subagents: true,
            visual_qc: false,
            visual_verifier: false,
            verify_after_edit: false,
            check_cmd: None,
            in_realism_bench: false,
            max_turns: 0, // also exercises flexible turns!
            max_parallel: 6,
            fast: true,
            delivery_attempt: 1,
            view_mode: ViewMode::Quiet,
        })
        .await
        .unwrap();

        server.await.unwrap();
        assert_eq!(report.status, "completed");
        assert!(report.fast);
        assert!(report.single_window_solved);
        assert!(!ws.join("foo.txt").exists(), "read_only worker MUST NOT write files");
        assert_eq!(report.task_bench.len(), 1);
        let tb = &report.task_bench[0];
        assert_eq!(tb.task_id, "audit1");
        assert_eq!(tb.task_type, "auditor");
        assert_eq!(tb.parent_model, "alex");
        assert_eq!(tb.worker_model, "alex"); // fell back cleanly from alex-swarm
        assert!(tb.read_only);
        assert!(tb.fast);
        assert!(tb.ok);
        assert_eq!(tb.exit_reason, "completed");
        assert_eq!(tb.peak_ctx_tokens, 160);
        let jsonl = std::fs::read_to_string(&report.session_log).unwrap();
        assert!(jsonl.contains("\"type\":\"task_bench\""));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn disposable_eco_worker_stays_on_eco_and_exits_without_compaction_on_overflow() {
        let dir = std::env::temp_dir().join(format!("alex-task-singlewin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // 1. Parent (`alex-eco`) delegates one `task`
            let (mut s1, _) = listener.accept().await.unwrap();
            let _ = read_body(&mut s1).await;
            send_sse(
                &mut s1,
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"t1\",\"type\":\"function\",\"function\":{\"name\":\"task\",\"arguments\":\"{\\\"tasks\\\":[{\\\"id\\\":\\\"big1\\\",\\\"objective\\\":\\\"Huge scope\\\"}]}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                    "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":80,\"completion_tokens\":20}}\n\n",
                    "data: [DONE]\n\n"
                ),
            )
            .await;

            // 2. Worker MUST stay on `alex-eco` (never silently upgrade to `alex-swarm`); server returns 400 overflow.
            let (mut s2, _) = listener.accept().await.unwrap();
            let b2 = read_body(&mut s2).await;
            assert_eq!(b2["model"], "alex-eco", "alex-eco worker MUST remain on alex-eco");
            let err_body = r#"{"error":{"message":"This model's maximum context length is 65536 tokens. However, you requested 70000 tokens (66000 in the messages, 4000 in the completion)."}}"#;
            let resp_400 = format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err_body}",
                err_body.len()
            );
            s2.write_all(resp_400.as_bytes()).await.unwrap();

            // 3. Parent receives honest `worker_window_exhausted` without worker ever compacting!
            let (mut s3, _) = listener.accept().await.unwrap();
            let b3 = read_body(&mut s3).await;
            let tool_msg = b3["messages"].as_array().unwrap().last().unwrap()["content"].as_str().unwrap();
            assert!(tool_msg.contains("worker_window_exhausted"), "expected worker_window_exhausted, got: {tool_msg}");
            send_sse(
                &mut s3,
                "data: {\"choices\":[{\"delta\":{\"content\":\"Need to split scope.\"},\"finish_reason\":\"stop\"}]}\n\n\
                 data: {\"choices\":[],\"usage\":{\"prompt_tokens\":140,\"completion_tokens\":10}}\n\n\
                 data: [DONE]\n\n",
            )
            .await;
        });

        let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-eco", ThinkingLevel::High);
        llm.api_key = Some("test-key".into());
        let report = run_agent(RunConfig {
            llm,
            workspace: ws.clone(),
            sessions_root: dir.join("sessions"),
            run_id: "eco-singlewin".into(),
            prompt: "Run eco task.".into(),
            system_prompt: None,
            enable_tools: true,
            enable_subagents: true,
            visual_qc: false,
            visual_verifier: false,
            verify_after_edit: false,
            check_cmd: None,
            in_realism_bench: false,
            max_turns: 6,
            max_parallel: 4,
            fast: false,
            delivery_attempt: 1,
            view_mode: ViewMode::Quiet,
        })
        .await
        .unwrap();

        server.await.unwrap();
        assert_eq!(report.status, "completed");
        assert_eq!(report.task_bench.len(), 1);
        let tb = &report.task_bench[0];
        assert_eq!(tb.worker_model, "alex-eco");
        assert!(!tb.ok);
        assert_eq!(tb.exit_reason, "worker_window_exhausted");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn economics_ledger_attributes_read_injection_kv_carriage_and_gateway_cost_energy() {
        let dir = std::env::temp_dir().join(format!("alex-econ-ledger-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("big.txt"), "hello world ".repeat(120)).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let send_sse_with_econ = |sse: &'static str, speed: &'static str, usd: f64, wh: f64| {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nX-Alex-Speed-Applied: {speed}\r\nX-Alex-Cost-USD: {usd}\r\nX-Alex-Energy-Wh: {wh}\r\nConnection: close\r\n\r\n{sse}"
                )
            };

            // Turn 1: agent calls `read` on big.txt
            let (mut s1, _) = listener.accept().await.unwrap();
            let _ = read_body(&mut s1).await;
            let r1 = send_sse_with_econ(
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"r1\",\"type\":\"function\",\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"path\\\":\\\"big.txt\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                    "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":20,\"prompt_tokens_details\":{\"cached_tokens\":0}}}\n\n",
                    "data: [DONE]\n\n"
                ),
                "fast",
                0.0010,
                0.050,
            );
            s1.write_all(r1.as_bytes()).await.unwrap();
            let _ = s1.shutdown().await;

            // Turn 2: read output sits in context, agent calls `glob`
            let (mut s2, _) = listener.accept().await.unwrap();
            let _ = read_body(&mut s2).await;
            let r2 = send_sse_with_econ(
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"g1\",\"type\":\"function\",\"function\":{\"name\":\"glob\",\"arguments\":\"{\\\"pattern\\\":\\\"*.txt\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                    "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":650,\"completion_tokens\":15,\"prompt_tokens_details\":{\"cached_tokens\":500}}}\n\n",
                    "data: [DONE]\n\n"
                ),
                "fast-tasks-only",
                0.0015,
                0.075,
            );
            s2.write_all(r2.as_bytes()).await.unwrap();
            let _ = s2.shutdown().await;

            // Turn 3: both read + glob sit in KV cache; agent finishes cleanly
            let (mut s3, _) = listener.accept().await.unwrap();
            let _ = read_body(&mut s3).await;
            let r3 = send_sse_with_econ(
                "data: {\"choices\":[{\"delta\":{\"content\":\"Done.\"},\"finish_reason\":\"stop\"}]}\n\n\
                 data: {\"choices\":[],\"usage\":{\"prompt_tokens\":720,\"completion_tokens\":10,\"prompt_tokens_details\":{\"cached_tokens\":660}}}\n\n\
                 data: [DONE]\n\n",
                "fast-tasks-only",
                0.0005,
                0.025,
            );
            s3.write_all(r3.as_bytes()).await.unwrap();
            let _ = s3.shutdown().await;
        });

        let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex", ThinkingLevel::High);
        llm.api_key = Some("test-key".into());
        let report = run_agent(RunConfig {
            llm,
            workspace: ws.clone(),
            sessions_root: dir.join("sessions"),
            run_id: "econ-test".into(),
            prompt: "Inspect big.txt".into(),
            system_prompt: None,
            enable_tools: true,
            enable_subagents: false,
            visual_qc: false,
            visual_verifier: false,
            verify_after_edit: false,
            check_cmd: None,
            in_realism_bench: false,
            max_turns: 8,
            max_parallel: 4,
            fast: true,
            delivery_attempt: 1,
            view_mode: ViewMode::Quiet,
        })
        .await
        .unwrap();

        server.await.unwrap();
        assert_eq!(report.status, "completed");
        let econ = &report.economics;
        assert_eq!(econ.speed_applied.as_deref(), Some("fast-tasks-only"));
        assert!((econ.total_cost_usd.unwrap() - 0.0030).abs() < 1e-9);
        assert!((econ.total_energy_wh.unwrap() - 0.150).abs() < 1e-9);
        assert_eq!(econ.kv_cache_avoided_prefill_tokens, 1_160);

        let read_op = econ.by_operation.get("read").expect("read op in economics ledger");
        let glob_op = econ.by_operation.get("glob").expect("glob op in economics ledger");
        assert_eq!(read_op.calls, 1);
        assert!(read_op.injected_tokens > 400, "big.txt read should inject >400 tokens, got {}", read_op.injected_tokens);
        // `read` output was carried in KV across turns 2 and 3 (2x its injected_tokens!)
        assert_eq!(read_op.carried_kv_token_turns, read_op.injected_tokens * 2);
        // `glob` output was carried in KV only on turn 3 (1x its injected_tokens)
        assert_eq!(glob_op.carried_kv_token_turns, glob_op.injected_tokens);
        assert!(read_op.context_share_pct > glob_op.context_share_pct);
        assert!(read_op.attributed_cost_usd.unwrap() > glob_op.attributed_cost_usd.unwrap());
        assert!(read_op.attributed_energy_wh.unwrap() > glob_op.attributed_energy_wh.unwrap());
        let sum_cost = read_op.attributed_cost_usd.unwrap() + glob_op.attributed_cost_usd.unwrap();
        assert!((sum_cost - 0.0030).abs() < 1e-6);

        let jsonl = std::fs::read_to_string(&report.session_log).unwrap();
        assert!(jsonl.contains("\"economics\""));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
