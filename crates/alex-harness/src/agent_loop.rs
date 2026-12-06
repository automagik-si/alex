//! Automagik-native append-only agent loop with Full-Think replay, native lossless PNG vision,
//! parallel N-slot subagent orchestration, and mandatory Visual QC loop gating.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

use alex_agentd::alex_llm::{
    AlexLlmClient, AlexLlmConfig, ChatMessage, ContentPart, ContextOverflowError, GatewayHeaders, StreamEvent, TokenUsage,
    ToolCall, compute_tok_s, estimate_messages_tokens,
};
use alex_agentd::media::{Store as MediaStore, StoredPng};
use alex_protocol::utc_ms;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Semaphore;

use crate::live_view::{LiveView, ViewMode, first_error_line};
use crate::session_log::{OrchestrationStats, SessionLog};
use crate::tools::{ToolContext, ToolOutcome, tool_definitions};

pub const DEFAULT_MAX_TURNS: u64 = 120;
pub const DEFAULT_SUBAGENT_MAX_TURNS: u64 = 40;
pub const DEFAULT_MAX_PARALLEL: usize = 6;
const MAX_VISUAL_QC_NUDGES: u32 = 3;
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
    pub max_turns: u64,
    pub max_parallel: usize,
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
    pub completion_tokens: u64,
    pub reasoning_tokens: u64,
    #[serde(default, skip_serializing_if = "GatewayHeaders::is_empty")]
    pub gateway_headers: GatewayHeaders,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunReport {
    pub run_id: String,
    pub status: String,
    pub model: String,
    pub base_url: String,
    pub thinking: String,
    pub turns: u64,
    pub wall_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttft_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_answer_ms: Option<u64>,
    pub decode_tok_s: f64,
    pub e2e_tok_s: f64,
    #[serde(default, skip_serializing_if = "GatewayHeaders::is_empty")]
    pub gateway_headers: GatewayHeaders,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub turn_latencies: Vec<TurnLatency>,
    pub final_answer: String,
    pub final_reasoning: Option<String>,
    pub usage: TokenUsage,
    pub orchestration: OrchestrationStats,
    pub visual_qc_passed: bool,
    pub pngs_inspected: u64,
    pub session_log: String,
}

#[derive(Default)]
struct VisualQcState {
    edits_count: u64,
    last_edit_turn: Option<u64>,
    last_check_pass_turn: Option<u64>,
    last_png_inspect_turn: Option<u64>,
    pngs_inspected: u64,
    nudges: u32,
}

impl VisualQcState {
    fn missing_requirements(&self) -> Vec<&'static str> {
        if self.edits_count == 0 {
            return vec![];
        }
        let mut missing = Vec::new();
        let edit_turn = self.last_edit_turn.unwrap_or(0);
        if self.last_png_inspect_turn.is_none_or(|t| t < edit_turn) {
            missing.push("render fresh checkpoint PNG(s) (e.g. `realism-bench shot`) and visually inspect them inline using `view_image` after your latest edit");
        }
        if self.last_check_pass_turn.is_none_or(|t| t < edit_turn) {
            missing.push("run `realism-bench check` and verify it exits with code 0 after your latest edit");
        }
        missing
    }
}

pub fn default_system_prompt(visual_qc: bool, enable_subagents: bool) -> String {
    let mut s = String::from(
        "You are Alex Harness, an Automagik-native engineering agent running on Qwen4.\n\
         Work methodically, keep code clean and modular, and verify every change with real tool output.\n\
         Prefer targeted reads (`read` with offset/limit) and concise edits (`edit`) over dumping huge files.\n\
         Keep setup/discovery reasoning brief (do not overthink trivial shell or file-read steps); save deep thinking for architecture, shaders, physics, and visual debugging.",
    );
    if enable_subagents {
        s.push_str(
            "\n\nParallel Orchestration: For multi-module tasks, decompose independent modules/shaders/files and delegate them concurrently in a SINGLE batched `spawn_agent` tool call (`tasks: [...]`) so parallel workers absorb churn in fresh contexts while your orchestrator context stays lean.",
        );
    }
    if visual_qc {
        s.push_str(
            "\n\nMandatory Visual QC Gate: Before concluding after editing scene/visual code, you MUST:\n\
             1. Render checkpoint PNG shots (e.g. `realism-bench shot --t ...` including off-rail angles).\n\
             2. Call `view_image` directly on the rendered PNG files to inspect real lossless pixels yourself and fix any visual artifacts, dark frames, geometry glitches, or lighting flaws.\n\
             3. Run `realism-bench check` after your final edit and verify it passes with exit_code=0.\n\
             4. Time-box debugging: cap any single visual bisect to at most 5 turns (never leave temporary diagnostic bypasses active); reserve your final 10 turns for holistic polish and a clean final `realism-bench check`.",
        );
    }
    s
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

    let system = cfg
        .system_prompt
        .clone()
        .unwrap_or_else(|| default_system_prompt(cfg.visual_qc, cfg.enable_tools && cfg.enable_subagents));

    let sem = Arc::new(Semaphore::new(cfg.max_parallel.max(1)));
    let outcome = run_loop(
        &client,
        tool_ctx,
        session_log.clone(),
        LoopOpts {
            system_prompt: system,
            user_prompt: cfg.prompt.clone(),
            enable_tools: cfg.enable_tools,
            allow_subagents: cfg.enable_tools && cfg.enable_subagents,
            visual_qc: cfg.visual_qc,
            max_turns: cfg.max_turns.max(1),
            agent_label: "orchestrator".to_string(),
            view: view.clone(),
            sem,
            run_id: cfg.run_id.clone(),
            workspace: cfg.workspace.clone(),
        },
    )
    .await?;

    let wall_ms = started.elapsed().as_millis() as u64;
    let (ttft_ms, first_answer_ms, decode_tok_s, e2e_tok_s, gateway_headers) =
        summarize_run_latency(&outcome.turn_latencies, &outcome.usage, wall_ms);
    session_log.record_summary(
        &outcome.status,
        outcome.turns,
        wall_ms,
        ttft_ms,
        first_answer_ms,
        decode_tok_s,
        e2e_tok_s,
        &gateway_headers,
        &outcome.usage,
        &outcome.orch,
    );

    let report = RunReport {
        run_id: cfg.run_id,
        status: outcome.status,
        model: cfg.llm.model,
        base_url: cfg.llm.base_url,
        thinking: cfg.llm.thinking.as_str().to_string(),
        turns: outcome.turns,
        wall_ms,
        ttft_ms,
        first_answer_ms,
        decode_tok_s,
        e2e_tok_s,
        gateway_headers,
        turn_latencies: outcome.turn_latencies,
        final_answer: outcome.final_answer,
        final_reasoning: outcome.final_reasoning,
        usage: outcome.usage,
        orchestration: outcome.orch,
        visual_qc_passed: outcome.visual_qc_passed,
        pngs_inspected: outcome.pngs_inspected,
        session_log: session_log.path().display().to_string(),
    };
    view.on_run_end(&report);
    Ok(report)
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
    pub enable_tools: bool,
    pub allow_subagents: bool,
    pub visual_qc: bool,
    pub max_turns: u64,
    pub agent_label: String,
    pub view: LiveView,
    pub sem: Arc<Semaphore>,
    pub run_id: String,
    pub workspace: PathBuf,
}

#[allow(dead_code)]
pub(crate) struct LoopOutcome {
    pub status: String,
    pub turns: u64,
    pub final_answer: String,
    pub final_reasoning: Option<String>,
    pub usage: TokenUsage,
    pub orch: OrchestrationStats,
    pub visual_qc_passed: bool,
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
    let tools = if opts.enable_tools { tool_definitions(opts.allow_subagents) } else { vec![] };

    let mut total_usage = TokenUsage::default();
    let mut orch = OrchestrationStats::default();
    let mut qc = VisualQcState::default();
    let mut final_answer = String::new();
    let mut final_reasoning: Option<String> = None;
    let mut status = "completed".to_string();
    let mut turns = 0u64;
    let mut turn_latencies: Vec<TurnLatency> = Vec::new();
    let mut effective_ctx_window = client.config.context_window;

    for turn in 1..=opts.max_turns {
        turns = turn;

        // Proactive context management: stay 100% append-only below 78% of context window
        // (preserving 99-100% RadixAttention KV cache), then fold old PNGs/tool outputs or
        // compact middle history before hitting context limits.
        let est_before = estimate_messages_tokens(messages, &tools).max(*known_input_tokens);
        let proactive_threshold = (effective_ctx_window as u64 * PROACTIVE_COMPACT_PCT) / 100;
        if est_before >= proactive_threshold && messages.len() > 6 {
            let before_msgs = messages.len();
            let stage = compact_messages_tiered(messages, &tools, effective_ctx_window, false);
            let est_after = estimate_messages_tokens(messages, &tools);
            if est_after < est_before || messages.len() < before_msgs {
                *known_input_tokens = est_after;
                opts.view.on_compaction(&opts.agent_label, turn, stage, est_before, est_after, "proactive 78% threshold");
                log.record_compaction(turn, "proactive", stage, est_before, est_after, before_msgs, messages.len());
            }
        }

        let turn_started = Instant::now();
        opts.view.on_turn_start(&opts.agent_label, turn);
        let mut emergency_attempts = 0usize;
        let result = loop {
            let mut reasoning_chars = 0usize;
            let mut saw_reasoning = false;
            let mut last_tick = Instant::now();
            let agent_label = opts.agent_label.as_str();
            let view = &opts.view;
            let cur_known = estimate_messages_tokens(messages, &tools).max(*known_input_tokens);
            match client
                .stream_turn_with_budget(messages, &tools, Some(cur_known), Some(effective_ctx_window), |ev| match ev {
                    StreamEvent::ReasoningDelta(chunk) => {
                        let first = !saw_reasoning;
                        saw_reasoning = true;
                        reasoning_chars += chunk.chars().count();
                        view.on_reasoning_delta(agent_label, turn, chunk, reasoning_chars, turn_started.elapsed(), &mut last_tick, first);
                    }
                    StreamEvent::ContentDelta(chunk) => {
                        view.on_content_delta(agent_label, turn, chunk);
                    }
                })
                .await
            {
                Ok(r) => break r,
                Err(err) => {
                    if let Some(ov) = err.downcast_ref::<ContextOverflowError>()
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
                        let stage = compact_messages_tiered(messages, &tools, effective_ctx_window, true);
                        let after_tokens = estimate_messages_tokens(messages, &tools);
                        *known_input_tokens = after_tokens;
                        opts.view.on_compaction(
                            &opts.agent_label,
                            turn,
                            stage,
                            before_tokens,
                            after_tokens,
                            "HTTP 400 context-overflow recovery",
                        );
                        log.record_compaction(turn, "http_400_overflow", stage, before_tokens, after_tokens, before_msgs, messages.len());
                        continue;
                    }
                    return Err(err);
                }
            }
        };

        // Ground-truth token accounting for next turn's dynamic max_tokens clamping.
        if result.usage.prompt_tokens > 0 {
            *known_input_tokens = result.usage.prompt_tokens.saturating_add(result.usage.completion_tokens);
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
            result.finish_reason.as_deref(),
        );

        let tool_calls = result.tool_calls.clone();
        final_answer = result.content.clone();
        final_reasoning = result.reasoning_content.clone();

        // CRITICAL: Always push the full assistant turn including verbatim `reasoning_content`!
        messages.push(result.into_assistant_message());

        if tool_calls.is_empty() {
            if opts.visual_qc {
                let missing = qc.missing_requirements();
                if !missing.is_empty() && qc.nudges < MAX_VISUAL_QC_NUDGES {
                    qc.nudges += 1;
                    let reason = missing.join("; and ");
                    opts.view.on_visual_qc(turn, false, qc.nudges, MAX_VISUAL_QC_NUDGES, &reason);
                    log.record_visual_qc(turn, false, &reason, qc.last_check_pass_turn >= qc.last_edit_turn, qc.pngs_inspected);
                    messages.push(ChatMessage::user_text(format!(
                        "[Visual QC Gate — attempt {}/{}] Do not finish yet. Before concluding you must: {reason}.",
                        qc.nudges, MAX_VISUAL_QC_NUDGES
                    )));
                    continue;
                }
                let ok = missing.is_empty();
                let detail = if ok { "all visual QC checks satisfied" } else { "visual QC nudge budget exhausted" };
                opts.view.on_visual_qc(turn, ok, qc.nudges, MAX_VISUAL_QC_NUDGES, detail);
                log.record_visual_qc(turn, ok, detail, qc.last_check_pass_turn >= qc.last_edit_turn, qc.pngs_inspected);
            }
            break;
        }

        // Track orchestration metrics matching Realism Mark v2.0 accounting.
        orch.tool_calls_total += tool_calls.len() as u64;
        let mut subagents_in_turn = 0u64;
        for tc in &tool_calls {
            if tc.name == "spawn_agent" {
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

        // Execute tool calls: parallel for read-only/subagent batches, sequential if mutating calls coexist.
        let mut pending_pngs: Vec<(String, StoredPng)> = Vec::new();
        let all_parallel_safe = tool_calls
            .iter()
            .all(|tc| matches!(tc.name.as_str(), "read" | "grep" | "glob" | "view_image" | "spawn_agent"));

        let outcomes: Vec<(ToolCall, ToolOutcome)> = if all_parallel_safe && tool_calls.len() > 1 {
            let mut handles = Vec::with_capacity(tool_calls.len());
            for tc in tool_calls {
                let ctx = tool_ctx.clone();
                let client_c = client.clone();
                let log_c = log.clone();
                let sem_c = opts.sem.clone();
                let view_c = opts.view.clone();
                let agent_c = opts.agent_label.clone();
                let allow_sub = opts.allow_subagents;
                let run_id = opts.run_id.clone();
                let ws = opts.workspace.clone();
                handles.push(tokio::spawn(async move {
                    view_c.on_tool_start(&agent_c, turn, &tc.name, &tc.arguments);
                    let t0 = Instant::now();
                    let out = if tc.name == "spawn_agent" && allow_sub {
                        execute_spawn_agent(&client_c, ctx, log_c, sem_c, view_c.clone(), &run_id, &ws, &tc.arguments).await
                    } else {
                        ctx.execute(&tc.name, &tc.arguments).await
                    };
                    let err_line = (!out.ok).then(|| first_error_line(&out.output));
                    let png_info = out.attached_png.as_ref().map(|(l, p)| (l.as_str(), p.width, p.height, p.sha256.as_str()));
                    view_c.on_tool_end(&agent_c, turn, &tc.name, t0.elapsed(), out.ok, out.output.len(), png_info, err_line.as_deref());
                    (tc, out)
                }));
            }
            let mut results = Vec::with_capacity(handles.len());
            for h in handles {
                results.push(h.await?);
            }
            results
        } else {
            // Execute file mutations (`write`/`edit`) strictly before shell/read/view calls
            // in the same turn so `edit(file)` + `bash(realism-bench shot)` never races,
            // while returning outcomes in the original `tool_calls` order.
            let mut exec_order: Vec<usize> = (0..tool_calls.len()).collect();
            exec_order.sort_by_key(|&idx| if matches!(tool_calls[idx].name.as_str(), "write" | "edit") { 0u8 } else { 1u8 });
            let mut ordered_out: Vec<Option<ToolOutcome>> = vec![None; tool_calls.len()];
            for idx in exec_order {
                let tc = &tool_calls[idx];
                opts.view.on_tool_start(&opts.agent_label, turn, &tc.name, &tc.arguments);
                let diff_before = if opts.view.has_tui_sink() && matches!(tc.name.as_str(), "edit" | "write") {
                    snapshot_file_for_diff(&opts.workspace, &tc.arguments)
                } else {
                    None
                };
                let t0 = Instant::now();
                let out = if tc.name == "spawn_agent" && opts.allow_subagents {
                    execute_spawn_agent(client, tool_ctx.clone(), log.clone(), opts.sem.clone(), opts.view.clone(), &opts.run_id, &opts.workspace, &tc.arguments).await
                } else {
                    tool_ctx.execute(&tc.name, &tc.arguments).await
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
                let err_line = (!out.ok).then(|| first_error_line(&out.output));
                let png_info = out.attached_png.as_ref().map(|(l, p)| (l.as_str(), p.width, p.height, p.sha256.as_str()));
                opts.view.on_tool_end_with_diff(
                    &opts.agent_label,
                    turn,
                    &tc.name,
                    t0.elapsed(),
                    out.ok,
                    out.output.len(),
                    png_info,
                    err_line.as_deref(),
                    diff_text,
                );
                ordered_out[idx] = Some(out);
            }
            tool_calls
                .into_iter()
                .zip(ordered_out)
                .map(|(tc, out)| (tc, out.expect("executed")))
                .collect()
        };

        for (tc, out) in outcomes {
            if out.mutated_workspace {
                qc.edits_count += 1;
                qc.last_edit_turn = Some(turn);
            }
            if out.realism_check_passed {
                qc.last_check_pass_turn = Some(turn);
            }
            let png_sha = out.attached_png.as_ref().map(|(_, p)| p.sha256.clone());
            log.record_tool_result(turn, &tc.id, &tc.name, out.ok, out.output.len(), png_sha.as_deref());
            if let Some((label, png)) = out.attached_png {
                qc.pngs_inspected += 1;
                qc.last_png_inspect_turn = Some(turn);
                pending_pngs.push((label, png));
            }
            let msg = ChatMessage::Tool {
                tool_call_id: tc.id,
                name: tc.name,
                content: out.output,
            };
            *known_input_tokens = known_input_tokens.saturating_add(estimate_messages_tokens(std::slice::from_ref(&msg), &[]));
            messages.push(msg);
        }

        // Attach all lossless PNG frames inline immediately after the tool results batch.
        if !pending_pngs.is_empty() {
            let mut parts: Vec<ContentPart> = Vec::with_capacity(pending_pngs.len() * 2);
            for (label, png) in pending_pngs {
                parts.push(ContentPart::Text(format!(
                    "Lossless native PNG checkpoint `{label}` ({}x{}, sha256={} — zero WebP conversion):",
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

        if turn == opts.max_turns {
            status = "max_turns_reached".to_string();
        }
    }

    let visual_qc_passed = !opts.visual_qc || qc.missing_requirements().is_empty();
    Ok(LoopOutcome {
        status,
        turns,
        final_answer,
        final_reasoning,
        usage: total_usage,
        orch,
        visual_qc_passed,
        pngs_inspected: qc.pngs_inspected,
        turn_latencies,
    })
    })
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

#[allow(clippy::too_many_arguments)]
async fn execute_spawn_agent(
    client: &AlexLlmClient,
    tool_ctx: Arc<ToolContext>,
    parent_log: SessionLog,
    sem: Arc<Semaphore>,
    view: LiveView,
    run_id: &str,
    workspace: &PathBuf,
    raw_args: &str,
) -> ToolOutcome {
    let args: Value = match serde_json::from_str(raw_args) {
        Ok(v) => v,
        Err(e) => return ToolOutcome::err(format!("spawn_agent invalid JSON: {e}")),
    };
    let Some(tasks) = args.get("tasks").and_then(Value::as_array) else {
        return ToolOutcome::err("spawn_agent requires non-empty `tasks` array");
    };
    if tasks.is_empty() {
        return ToolOutcome::err("spawn_agent `tasks` array must not be empty");
    }

    let mut handles = Vec::with_capacity(tasks.len());
    for (idx, item) in tasks.iter().enumerate() {
        let id = item
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("worker-{}", idx + 1));
        let role = item.get("role").and_then(Value::as_str).unwrap_or("Scoped Worker").to_string();
        let prompt = match item.get("prompt").and_then(Value::as_str) {
            Some(p) if !p.trim().is_empty() => p.to_string(),
            _ => return ToolOutcome::err(format!("spawn_agent task {id:?} missing non-empty `prompt`")),
        };

        let c = client.clone();
        let ctx = tool_ctx.clone();
        let plog = parent_log.clone();
        let sem_c = sem.clone();
        let view_c = view.clone();
        let rid = format!("{run_id}-{id}-{}", utc_ms() % 100_000);
        let ws = workspace.clone();
        handles.push(tokio::spawn(async move {
            let _permit = sem_c.acquire_owned().await.expect("semaphore open");
            view_c.on_subagent_start(&id, &role);
            let sub_log = match plog.open_subagent(&id) {
                Ok(l) => l,
                Err(e) => return (id, false, format!("failed to open subagent log: {e}"), false),
            };
            sub_log.record_meta(&rid, &ws, &c.config, false, &role);
            let sys = format!(
                "You are `{id}` ({role}), a scoped parallel worker for Alex Harness.\n\
                 Complete ONLY your assigned scope cleanly in the workspace and return a concise factual summary of files edited and checks run."
            );
            let started = Instant::now();
            match run_loop(
                &c,
                ctx,
                sub_log.clone(),
                LoopOpts {
                    system_prompt: sys,
                    user_prompt: prompt,
                    enable_tools: true,
                    allow_subagents: false,
                    visual_qc: false,
                    max_turns: DEFAULT_SUBAGENT_MAX_TURNS,
                    agent_label: format!("sub:{id}"),
                    view: view_c.clone(),
                    sem: Arc::new(Semaphore::new(1)),
                    run_id: rid,
                    workspace: ws,
                },
            )
            .await
            {
                Ok(res) => {
                    let elapsed = started.elapsed();
                    let wall_ms = elapsed.as_millis() as u64;
                    let (ttft_ms, first_answer_ms, decode_tok_s, e2e_tok_s, gw) =
                        summarize_run_latency(&res.turn_latencies, &res.usage, wall_ms);
                    sub_log.record_summary(
                        &res.status,
                        res.turns,
                        wall_ms,
                        ttft_ms,
                        first_answer_ms,
                        decode_tok_s,
                        e2e_tok_s,
                        &gw,
                        &res.usage,
                        &res.orch,
                    );
                    view_c.on_subagent_end(&id, true, res.turns, elapsed, &res.usage);
                    let summary = format!(
                        "status={} turns={} wall_ms={} tokens(in={},cached={},out={})\n{}",
                        res.status,
                        res.turns,
                        wall_ms,
                        res.usage.uncached_input(),
                        res.usage.cached_tokens,
                        res.usage.completion_tokens,
                        res.final_answer
                    );
                    (id, true, summary, res.orch.tool_calls_total > 0)
                }
                Err(e) => {
                    view_c.on_subagent_end(&id, false, 0, started.elapsed(), &TokenUsage::default());
                    (id, false, format!("worker error: {e:#}"), false)
                }
            }
        }));
    }

    let mut report_rows = Vec::with_capacity(handles.len());
    let mut all_ok = true;
    let mut any_work = false;
    for h in handles {
        match h.await {
            Ok((id, ok, summary, did_work)) => {
                if !ok {
                    all_ok = false;
                }
                if did_work {
                    any_work = true;
                }
                report_rows.push(json!({ "id": id, "ok": ok, "summary": summary }));
            }
            Err(e) => {
                all_ok = false;
                report_rows.push(json!({ "ok": false, "summary": format!("worker join error: {e}") }));
            }
        }
    }
    ToolOutcome {
        output: serde_json::to_string_pretty(&json!({ "workers": report_rows })).unwrap_or_default(),
        ok: all_ok,
        mutated_workspace: any_work,
        realism_check_passed: false,
        attached_png: None,
    }
}

/// 2-stage prefix-safe context compaction:
/// - Stage 1 (`prune_media_and_tools`): replaces older inline PNGs (keeping the 2 most recent) and
///   truncates oversized older tool outputs without deleting any message or breaking `tool_call_id` pairs.
/// - Stage 2 (`fold_middle`): if still above 68% of `context_window` (or `force_fold` on HTTP 400),
///   folds middle turns into a concise factual digest while preserving the system prompt, original
///   user task prompt, and the most recent turns verbatim (including recent `reasoning_content`).
pub(crate) fn compact_messages_tiered(
    messages: &mut Vec<ChatMessage>,
    tools: &[alex_agentd::alex_llm::ToolDef],
    context_window: u32,
    force_fold: bool,
) -> &'static str {
    prune_old_pngs_and_tool_outputs(messages, 6);
    let after_stage1 = estimate_messages_tokens(messages, tools);
    let target_tokens = (context_window as u64 * 68) / 100;
    if !force_fold && after_stage1 < target_tokens {
        return "stage1_prune";
    }
    let keep_recent = if force_fold && after_stage1 >= target_tokens { 4 } else { 8 };
    fold_middle_history(messages, keep_recent);
    "stage2_fold"
}

fn prune_old_pngs_and_tool_outputs(messages: &mut [ChatMessage], keep_recent_msgs: usize) {
    let cutoff = messages.len().saturating_sub(keep_recent_msgs);
    // Keep at most the 2 most recent PNG user turns intact anywhere in history.
    let mut png_user_indices: Vec<usize> = messages
        .iter()
        .enumerate()
        .filter_map(|(idx, m)| match m {
            ChatMessage::User { parts } if parts.iter().any(|p| matches!(p, ContentPart::ImagePng { .. })) => Some(idx),
            _ => None,
        })
        .collect();
    if png_user_indices.len() > 2 {
        png_user_indices.truncate(png_user_indices.len() - 2);
        for idx in png_user_indices {
            if let ChatMessage::User { parts } = &mut messages[idx] {
                for p in parts.iter_mut() {
                    if let ContentPart::ImagePng { sha256, width, height, .. } = p {
                        let short = &sha256[..sha256.len().min(12)];
                        *p = ContentPart::Text(format!(
                            "[earlier PNG checkpoint ({width}x{height}, sha256={short}) folded to save context; re-open with view_image if needed]"
                        ));
                    }
                }
            }
        }
    }
    for msg in messages.iter_mut().take(cutoff) {
        if let ChatMessage::Tool { content, .. } = msg
            && content.len() > 1_200
        {
            let head: String = content.chars().take(500).collect();
            let tail_chars: Vec<char> = content.chars().collect();
            let tail: String = tail_chars[tail_chars.len().saturating_sub(400)..].iter().collect();
            let dropped = content.len().saturating_sub(head.len() + tail.len());
            *content = format!("{head}\n... [compacted {dropped} bytes of older tool output] ...\n{tail}");
        }
    }
}

/// Find a safe tail start index `>= min_start` that never starts on a `ChatMessage::Tool` or
/// post-tool PNG attachment, guaranteeing valid `assistant(tool_calls) -> tool` pairing.
fn safe_tail_start(messages: &[ChatMessage], min_start: usize, target_tail: usize) -> usize {
    let mut idx = messages.len().saturating_sub(target_tail).max(min_start);
    while idx < messages.len() {
        let is_tool = matches!(messages[idx], ChatMessage::Tool { .. });
        let is_post_tool_png = matches!(&messages[idx], ChatMessage::User { parts } if parts.iter().any(|p| matches!(p, ContentPart::ImagePng { .. })))
            && idx > 0
            && matches!(messages[idx - 1], ChatMessage::Tool { .. });
        if !is_tool && !is_post_tool_png {
            break;
        }
        idx += 1;
    }
    idx
}

fn fold_middle_history(messages: &mut Vec<ChatMessage>, keep_recent_msgs: usize) {
    // Preserve leading system prompt (if any) + original user prompt.
    let prefix_len = if messages.first().is_some_and(|m| matches!(m, ChatMessage::System(_))) {
        2.min(messages.len())
    } else {
        1.min(messages.len())
    };
    if messages.len() <= prefix_len + 2 {
        return;
    }
    let tail_start = safe_tail_start(messages, prefix_len + 1, keep_recent_msgs);
    if tail_start <= prefix_len + 1 {
        return;
    }

    let mut summary = String::from("[Compacted session history — earlier turns summarized to stay within model context window]\n");
    let mut files_touched: Vec<String> = Vec::new();
    let mut cmds_run: Vec<String> = Vec::new();
    let mut pngs_seen: usize = 0;
    let mut folded_turns: usize = 0;

    for m in &messages[prefix_len..tail_start] {
        match m {
            ChatMessage::Assistant { tool_calls, content, .. } => {
                folded_turns += 1;
                for tc in tool_calls {
                    if let Ok(v) = serde_json::from_str::<Value>(&tc.arguments) {
                        if matches!(tc.name.as_str(), "write" | "edit")
                            && let Some(p) = v.get("path").or_else(|| v.get("file_path")).and_then(Value::as_str)
                            && !files_touched.iter().any(|x| x == p)
                        {
                            files_touched.push(p.to_string());
                        }
                        if tc.name == "bash"
                            && let Some(c) = v.get("command").or_else(|| v.get("cmd")).and_then(Value::as_str)
                        {
                            let short: String = c.chars().take(72).collect();
                            cmds_run.push(short.replace('\n', " "));
                        }
                    }
                }
                if let Some(c) = content
                    && !c.trim().is_empty()
                    && summary.len() < 2_400
                {
                    let snippet: String = c.trim().chars().take(180).collect();
                    summary.push_str(&format!("- Assistant note: {snippet}\n"));
                }
            }
            ChatMessage::User { parts } => {
                if parts.iter().any(|p| matches!(p, ContentPart::ImagePng { .. })) {
                    pngs_seen += 1;
                }
            }
            ChatMessage::Tool { .. } | ChatMessage::System(_) => {}
        }
    }
    summary.push_str(&format!("- Folded assistant turns: {folded_turns}\n"));
    if !files_touched.is_empty() {
        summary.push_str(&format!("- Workspace files written/edited: {}\n", files_touched.join(", ")));
    }
    if !cmds_run.is_empty() {
        let last_cmds = &cmds_run[cmds_run.len().saturating_sub(6)..];
        summary.push_str(&format!("- Recent shell commands: {}\n", last_cmds.join(" | ")));
    }
    if pngs_seen > 0 {
        summary.push_str(&format!("- Earlier PNG checkpoints inspected: {pngs_seen}\n"));
    }
    summary.push_str("Continue from the current workspace files on disk and the verbatim recent turns below.");

    let mut next = Vec::with_capacity(prefix_len + 2 + (messages.len() - tail_start));
    next.extend(messages[..prefix_len].iter().cloned());
    // Maintain strict role alternation if the tail starts with an Assistant turn vs User turn.
    if tail_start < messages.len() && matches!(messages[tail_start], ChatMessage::Assistant { .. }) {
        next.push(ChatMessage::Assistant {
            content: Some("Checkpoint reached; summarizing earlier work before continuing.".into()),
            reasoning_content: None,
            tool_calls: vec![],
        });
        next.push(ChatMessage::user_text(summary));
    } else {
        next.push(ChatMessage::Assistant {
            content: Some(summary),
            reasoning_content: None,
            tool_calls: vec![],
        });
    }
    next.extend(messages[tail_start..].iter().cloned());
    *messages = next;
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

    async fn read_body(stream: &mut tokio::net::TcpStream) -> Value {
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
        serde_json::from_slice(&buf[header_end..header_end + cl]).unwrap()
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

            // Turn 3: harness intercepted! Model receives Visual QC Gate message, calls view_image + bash realism-bench check
            let (mut s, _) = listener.accept().await.unwrap();
            let req3 = read_body(&mut s).await;
            let last_msg = req3["messages"].as_array().unwrap().last().unwrap();
            assert!(last_msg["content"].as_str().unwrap().contains("Visual QC Gate"));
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

            // Turn 4: verify inline raw PNG arrived in request 4 AND Turn 3 reasoning_content was replayed!
            let (mut s, _) = listener.accept().await.unwrap();
            let req4 = read_body(&mut s).await;
            let msgs4 = req4["messages"].as_array().unwrap();
            assert_eq!(msgs4[msgs4.len() - 4]["reasoning_content"], "Running visual QC now.");
            let img_block = &msgs4.last().unwrap()["content"][1];
            assert!(img_block["image_url"]["url"].as_str().unwrap().starts_with("data:image/png;base64,"));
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
            max_turns: 10,
            max_parallel: 2,
            view_mode: ViewMode::Quiet,
        })
        .await
        .unwrap();

        server.await.unwrap();
        assert_eq!(report.status, "completed");
        assert_eq!(report.turns, 4);
        assert!(report.visual_qc_passed);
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
            let _ = read_body(&mut s).await;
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

            // 2 & 3. Two worker requests arrive (in any order)
            for _ in 0..2 {
                let (mut sw, _) = listener.accept().await.unwrap();
                let body = read_body(&mut sw).await;
                let sys = body["messages"][0]["content"].as_str().unwrap_or("");
                let reply = if sys.contains("`w1`") { "rain module ok" } else { "neon module ok" };
                let sse = format!(
                    "data: {{\"choices\":[{{\"delta\":{{\"content\":\"{reply}\"}},\"finish_reason\":\"stop\"}}]}}\n\n\
                     data: {{\"choices\":[],\"usage\":{{\"prompt_tokens\":40,\"completion_tokens\":5}}}}\n\n\
                     data: [DONE]\n\n"
                );
                send_sse(&mut sw, &sse).await;
            }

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
            max_turns: 6,
            max_parallel: 4,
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
            max_turns: 6,
            max_parallel: 2,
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
    async fn mixed_turn_executes_file_edits_strictly_before_bash_even_if_emitted_after() {
        let dir = std::env::temp_dir().join(format!("alex-loop-order-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("val.txt"), "old_value\n").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // Turn 1: model emits bash(cat val.txt) FIRST and edit(val.txt -> new_value) SECOND in the same turn!
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_body(&mut s).await;
            send_sse(
                &mut s,
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[",
                    "{\"index\":0,\"id\":\"b1\",\"type\":\"function\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"command\\\":\\\"cat val.txt\\\"}\"}},",
                    "{\"index\":1,\"id\":\"e1\",\"type\":\"function\",\"function\":{\"name\":\"edit\",\"arguments\":\"{\\\"path\\\":\\\"val.txt\\\",\\\"old_text\\\":\\\"old_value\\\",\\\"new_text\\\":\\\"new_value\\\"}\"}}",
                    "]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                    "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":50,\"completion_tokens\":20}}\n\n",
                    "data: [DONE]\n\n"
                ),
            )
            .await;

            // Turn 2: assert bash saw `new_value` (edit ran first!) AND tool_call_id order stays [b1, e1]!
            let (mut s, _) = listener.accept().await.unwrap();
            let req2 = read_body(&mut s).await;
            let msgs = req2["messages"].as_array().unwrap();
            let tool_b = &msgs[msgs.len() - 2];
            let tool_e = &msgs[msgs.len() - 1];
            assert_eq!(tool_b["tool_call_id"], "b1");
            assert!(tool_b["content"].as_str().unwrap().contains("new_value"), "bash ran before edit! {tool_b}");
            assert_eq!(tool_e["tool_call_id"], "e1");
            send_sse(
                &mut s,
                "data: {\"choices\":[{\"delta\":{\"content\":\"Ordered cleanly.\"},\"finish_reason\":\"stop\"}]}\n\n\
                 data: {\"choices\":[],\"usage\":{\"prompt_tokens\":70,\"completion_tokens\":5}}\n\n\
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
            prompt: "Update val.txt and print it.".into(),
            system_prompt: None,
            enable_tools: true,
            enable_subagents: false,
            visual_qc: false,
            max_turns: 4,
            max_parallel: 2,
            view_mode: ViewMode::Quiet,
        })
        .await
        .unwrap();

        server.await.unwrap();
        assert_eq!(report.final_answer, "Ordered cleanly.");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
