//! Interactive multi-turn Alex Harness backend driving `alex-tui`.
//!
//! Connects `TuiCommand` / `TuiEvent` channels directly to our lean Alex harness
//! (`AlexLlmClient`, `run_loop_on_messages`, `ToolContext`, `SessionLog`) with:
//! - Persistent append-only multi-turn conversation history + Full-Think replay
//! - Workspace-confined `@file` mention attachment (max 64 KB per file)
//! - Live `/model`, `/thinking`, `/compact`, `/clear`, `/tools` hot-swapping
//! - Instant `Ctrl+C` cancellation that aborts in-flight LLM/tool tasks while retaining
//!   the interrupted user turn, completed tool results, and any streamed partial response
//!   at a strictly valid OpenAI message boundary (never leaving unpaired `tool_calls`)

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use alex_agentd::alex_llm::{
    AlexLlmClient, AlexLlmConfig, ChatMessage, SamplingProfile, ThinkingLevel, TokenUsage,
    TurnTiming, build_alex_http_client, estimate_messages_tokens, validate_fast_mode_for_model,
};
use alex_agentd::reqwest;
use alex_agentd::media::Store as MediaStore;
use alex_protocol::utc_ms;
use alex_tui::{TuiCommand, TuiConfig, TuiEvent, canonical_alex_models, run_tui};
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;

use crate::agent_loop::{FLEXIBLE_MAX_TURNS_CEILING, LoopOpts, TurnProgress, run_loop_on_messages};
use crate::plugins::{
    format_available_capabilities_index_with_servers, has_paired_mcp_servers, mcp_catalog_cache_path,
    mcp_servers_file_path, plugins_dir,
};
use crate::prompt::{PromptProfile, resolve_system_prompt};
use crate::compaction::compact_messages_tiered_async;
use crate::gate::GateConfig;
use crate::live_view::LiveView;
use crate::roles::RolePolicy;
use crate::session_log::SessionLog;
use crate::sign_in::run_failure_message;
use crate::skills::SkillRegistry;
use crate::task_types::TaskTypeRegistry;
use crate::tools::{ToolContext, tool_definitions};
use crate::workflows::WorkflowRegistry;
use crate::verifier::VerifierConfig;

const MAX_ATTACHED_FILE_BYTES: u64 = 64 * 1024;
const INTERRUPTED_BY_USER_MARKER: &str = "[interrupted by user]";

#[derive(Debug, Clone)]
pub struct TuiSessionOptions {
    pub llm: AlexLlmConfig,
    /// Where `llm.api_key` came from (label from `resolve_api_key_with_source`).
    pub api_key_source: Option<String>,
    pub workspace: PathBuf,
    pub sessions_root: PathBuf,
    pub system_prompt: Option<String>,
    pub enable_tools: bool,
    pub enable_subagents: bool,
    pub visual_qc: bool,
    pub no_visual_verifier: bool,
    pub max_turns: u64,
    pub max_parallel: usize,
    pub fast: bool,
    pub role_policy: RolePolicy,
    pub compact_at_tokens: Option<u64>,
    pub max_media_request_bytes: Option<usize>,
}

/// Launch the interactive Codex-grade inline Ratatui TUI wired onto the Alex harness.
pub async fn launch_interactive_tui(opts: TuiSessionOptions) -> Result<()> {
    let run_id = format!("alex-tui-{}-{}", utc_ms(), std::process::id());
    let session_log = SessionLog::open_parent(&opts.sessions_root, &opts.workspace, &run_id)?;
    session_log.record_meta(&run_id, &opts.workspace, &opts.llm, opts.visual_qc, "tui");

    let mut tui_cfg = TuiConfig::with_defaults(
        opts.workspace.clone(),
        opts.llm.model.clone(),
        opts.llm.thinking,
        opts.llm.base_url.clone(),
    );
    tui_cfg.context_window = opts.llm.context_window;
    tui_cfg.fast = opts.fast;
    tui_cfg.tools_enabled = opts.enable_tools;
    tui_cfg.subagents_enabled = opts.enable_subagents;
    tui_cfg.visual_qc = opts.visual_qc;
    tui_cfg.session_log_path = Some(session_log.path().to_path_buf());

    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel::<TuiCommand>();
    let (ev_tx, ev_rx) = mpsc::unbounded_channel::<TuiEvent>();

    let backend_handle = tokio::spawn(run_tui_backend(opts, run_id, session_log, cmd_rx, ev_tx));
    let ui_res = run_tui(tui_cfg, cmd_tx, ev_rx).await;
    backend_handle.abort();
    let _ = backend_handle.await;
    ui_res
}

/// Pure async command/event loop for the TUI harness backend (fully testable without a real TTY).
pub async fn run_tui_backend(
    mut opts: TuiSessionOptions,
    run_id: String,
    session_log: SessionLog,
    mut cmd_rx: mpsc::UnboundedReceiver<TuiCommand>,
    ev_tx: mpsc::UnboundedSender<TuiEvent>,
) {
    let media_dir = session_log.subagents_dir().join("media");
    let media = MediaStore::open(&media_dir).ok().map(Arc::new);
    let spill_dir = session_log.subagents_dir().join("tool-outputs");
    let tool_ctx = match ToolContext::new(opts.workspace.clone(), spill_dir, media) {
        Ok(ctx) => Arc::new(ctx),
        Err(e) => {
            let _ = ev_tx.send(TuiEvent::RunError(format!("failed to initialize workspace tools: {e:#}")));
            return;
        }
    };

    let build_sys = |o: &TuiSessionOptions| -> String {
        resolve_system_prompt(
            &o.workspace,
            o.system_prompt.as_deref(),
            PromptProfile {
                enable_tools: o.enable_tools,
                enable_subagents: o.enable_tools && o.enable_subagents,
                visual_qc: o.visual_qc,
                has_completion_gate: o.visual_qc,
            },
        )
    };

    let mut messages: Vec<ChatMessage> = vec![ChatMessage::System(build_sys(&opts))];
    let mut known_input_tokens: u64 = 0;
    let mut submission_seq: u64 = 0;

    struct InFlight {
        #[allow(clippy::type_complexity)]
        handle: JoinHandle<(Vec<ChatMessage>, u64, Result<(u64, u64, String, String)>)>,
        rollback_messages: Vec<ChatMessage>,
        rollback_tokens: u64,
        progress: Arc<Mutex<TurnProgress>>,
        steering_queue: Arc<Mutex<VecDeque<(String, String)>>>,
    }
    struct InFlightCompaction {
        compaction_id: u64,
        handle: JoinHandle<(Vec<ChatMessage>, u64, &'static str, u64, u64)>,
        rollback_messages: Vec<ChatMessage>,
        rollback_tokens: u64,
    }
    let mut active: Option<InFlight> = None;
    let mut active_compaction: Option<InFlightCompaction> = None;
    let diff_inflight = Arc::new(AtomicBool::new(false));

    loop {
        if let Some(mut comp) = active_compaction.take() {
            tokio::select! {
                biased;
                maybe_cmd = cmd_rx.recv() => {
                    match maybe_cmd {
                        Some(TuiCommand::Cancel) => {
                            comp.handle.abort();
                            let _ = tokio::time::timeout(Duration::from_millis(150), comp.handle).await;
                            messages = comp.rollback_messages;
                            known_input_tokens = comp.rollback_tokens;
                            let _ = ev_tx.send(TuiEvent::CompactionCancelled {
                                compaction_id: comp.compaction_id,
                            });
                        }
                        Some(TuiCommand::Clear) => {
                            comp.handle.abort();
                            let _ = tokio::time::timeout(Duration::from_millis(150), comp.handle).await;
                            messages = vec![ChatMessage::System(build_sys(&opts))];
                            known_input_tokens = 0;
                        }
                        Some(TuiCommand::Diff) => {
                            spawn_workspace_diff(opts.workspace.clone(), ev_tx.clone(), Arc::clone(&diff_inflight));
                            active_compaction = Some(comp);
                        }
                        Some(TuiCommand::SetModel(m)) => {
                            apply_model(&mut opts.llm, &m);
                            active_compaction = Some(comp);
                        }
                        Some(TuiCommand::SetFast(f)) => {
                            opts.fast = f;
                            active_compaction = Some(comp);
                        }
                        Some(TuiCommand::SetThinking(lvl)) => {
                            opts.llm.thinking = lvl;
                            opts.llm.sampling = SamplingProfile::for_qwen4(lvl);
                            active_compaction = Some(comp);
                        }
                        Some(TuiCommand::SetTools(en)) => {
                            opts.enable_tools = en;
                            active_compaction = Some(comp);
                        }
                        Some(_) => {
                            active_compaction = Some(comp);
                        }
                        None => {
                            comp.handle.abort();
                            let _ = comp.handle.await;
                            break;
                        }
                    }
                }
                joined = &mut comp.handle => {
                    match joined {
                        Ok((new_msgs, after, stage, before, _)) => {
                            messages = new_msgs;
                            known_input_tokens = after;
                            let _ = ev_tx.send(TuiEvent::Compaction {
                                compaction_id: Some(comp.compaction_id),
                                stage: stage.to_string(),
                                before_tokens: before,
                                after_tokens: after,
                                reason: "manual /compact".to_string(),
                            });
                        }
                        Err(join_err) if join_err.is_cancelled() => {
                            messages = comp.rollback_messages;
                            known_input_tokens = comp.rollback_tokens;
                            let _ = ev_tx.send(TuiEvent::CompactionCancelled {
                                compaction_id: comp.compaction_id,
                            });
                        }
                        Err(join_err) => {
                            messages = comp.rollback_messages;
                            known_input_tokens = comp.rollback_tokens;
                            let _ = ev_tx.send(TuiEvent::CompactionError {
                                compaction_id: comp.compaction_id,
                                error: format!("compaction failed: {join_err}"),
                            });
                        }
                    }
                }
            }
            continue;
        }

        if let Some(mut flight) = active.take() {
            tokio::select! {
                biased;
                maybe_cmd = cmd_rx.recv() => {
                    match maybe_cmd {
                        Some(TuiCommand::Cancel) => {
                            flight.handle.abort();
                            // Bound join wait so Cancel is ALWAYS instant even if a blocking syscall is unwinding.
                            let _ = tokio::time::timeout(Duration::from_millis(150), flight.handle).await;
                            // Reconcile interrupted turn history so the model remembers what the user asked,
                            // any completed tool results, and partial streamed output without unpaired `tool_calls`.
                            let (reconciled, tokens) = recover_cancelled_turn(
                                &flight.progress,
                                flight.rollback_messages,
                                flight.rollback_tokens,
                            );
                            messages = reconciled;
                            known_input_tokens = tokens;
                            let _ = ev_tx.send(TuiEvent::RunCancelled);
                        }
                        Some(TuiCommand::Clear) => {
                            flight.handle.abort();
                            let _ = tokio::time::timeout(Duration::from_millis(150), flight.handle).await;
                            messages = vec![ChatMessage::System(build_sys(&opts))];
                            known_input_tokens = 0;
                        }
                        Some(TuiCommand::Steer { text, file_mentions }) => {
                            let steer_prompt = assemble_prompt_with_mentions(&opts.workspace, &text, &file_mentions);
                            let rejected = {
                                let mut g = flight.steering_queue.lock().unwrap_or_else(|e| e.into_inner());
                                if g.len() < 4 {
                                    g.push_back((text, steer_prompt));
                                    None
                                } else {
                                    Some(text)
                                }
                            };
                            if let Some(unsent) = rejected {
                                let _ = ev_tx.send(TuiEvent::SteeringRejected {
                                    text: unsent,
                                    reason: "steering queue full (4 max)".into(),
                                });
                            }
                            active = Some(flight);
                        }
                        Some(TuiCommand::Diff) => {
                            spawn_workspace_diff(opts.workspace.clone(), ev_tx.clone(), Arc::clone(&diff_inflight));
                            active = Some(flight);
                        }
                        Some(TuiCommand::SetModel(m)) => {
                            apply_model(&mut opts.llm, &m);
                            active = Some(flight);
                        }
                        Some(TuiCommand::SetFast(f)) => {
                            if !f || can_enable_fast_for_policy(&opts.llm.model, &opts.role_policy) {
                                opts.fast = f;
                            } else {
                                let _ = ev_tx.send(TuiEvent::FastModeSync(opts.fast));
                                let _ = ev_tx.send(TuiEvent::SystemNotice(
                                    "Cannot enable `/fast` when a configured role uses a restricted tier (`alex-free`/`alex-eco`).".into(),
                                ));
                            }
                            active = Some(flight);
                        }
                        Some(TuiCommand::SetThinking(lvl)) => {
                            opts.llm.thinking = lvl;
                            opts.llm.sampling = SamplingProfile::for_qwen4(lvl);
                            active = Some(flight);
                        }
                        Some(TuiCommand::SetTools(en)) => {
                            opts.enable_tools = en;
                            active = Some(flight);
                        }
                        Some(_) => {
                            active = Some(flight);
                        }
                        None => {
                            flight.handle.abort();
                            let _ = flight.handle.await;
                            break;
                        }
                    }
                }
                joined = &mut flight.handle => {
                    let undrained: Vec<String> = {
                        let mut g = flight.steering_queue.lock().unwrap_or_else(|e| e.into_inner());
                        g.drain(..).map(|(raw, _)| raw).collect()
                    };
                    match joined {
                        Ok((new_msgs, new_tokens, Ok((turns, wall_ms, status, final_answer)))) => {
                            messages = new_msgs;
                            known_input_tokens = new_tokens;
                            if status == "llm_error" {
                                let _ = ev_tx.send(TuiEvent::RunError(run_failure_message(
                                    &status,
                                    &final_answer,
                                    &opts.llm,
                                    opts.api_key_source.as_deref(),
                                )));
                            } else {
                                if status != "completed" && status != "ok" {
                                    let _ = ev_tx.send(TuiEvent::SystemNotice(format!(
                                        "Turn ended with status `{status}`."
                                    )));
                                }
                                let _ = ev_tx.send(TuiEvent::RunComplete { turns, wall_ms });
                            }
                        }
                        Ok((_new_msgs, _new_tokens, Err(err))) => {
                            messages = flight.rollback_messages;
                            known_input_tokens = flight.rollback_tokens;
                            let _ = ev_tx.send(TuiEvent::RunError(format!("{err:#}")));
                        }
                        Err(join_err) if join_err.is_cancelled() => {
                            let (reconciled, tokens) = recover_cancelled_turn(
                                &flight.progress,
                                flight.rollback_messages,
                                flight.rollback_tokens,
                            );
                            messages = reconciled;
                            known_input_tokens = tokens;
                            let _ = ev_tx.send(TuiEvent::RunCancelled);
                        }
                        Err(join_err) => {
                            messages = flight.rollback_messages;
                            known_input_tokens = flight.rollback_tokens;
                            let _ = ev_tx.send(TuiEvent::RunError(format!("agent task failed: {join_err}")));
                        }
                    }
                    for raw_text in undrained {
                        let _ = ev_tx.send(TuiEvent::SteeringRejected {
                            text: raw_text,
                            reason: "turn finished before steering could apply".into(),
                        });
                    }
                }
            }
            continue;
        }

        let Some(cmd) = cmd_rx.recv().await else {
            break;
        };

        match cmd {
            TuiCommand::Cancel | TuiCommand::RefreshPersonal => {}
            TuiCommand::Diff => {
                spawn_workspace_diff(opts.workspace.clone(), ev_tx.clone(), Arc::clone(&diff_inflight));
            }
            TuiCommand::Steer { text, .. } => {
                // Active run already finished before steering arrived: restore text to composer so nothing is lost.
                let _ = ev_tx.send(TuiEvent::SteeringRejected {
                    text,
                    reason: "turn already finished".into(),
                });
            }
            TuiCommand::SetModel(m) => {
                apply_model(&mut opts.llm, &m);
            }
            TuiCommand::SetFast(f) => {
                if !f || can_enable_fast_for_policy(&opts.llm.model, &opts.role_policy) {
                    opts.fast = f;
                } else {
                    let _ = ev_tx.send(TuiEvent::FastModeSync(opts.fast));
                    let _ = ev_tx.send(TuiEvent::SystemNotice(
                        "Cannot enable `/fast` when a configured role uses a restricted tier (`alex-free`/`alex-eco`).".into(),
                    ));
                }
            }
            TuiCommand::SetThinking(lvl) => {
                opts.llm.thinking = lvl;
                opts.llm.sampling = SamplingProfile::for_qwen4(lvl);
            }
            TuiCommand::SetTools(en) => {
                opts.enable_tools = en;
                if let Some(ChatMessage::System(sys)) = messages.first_mut() {
                    *sys = build_sys(&opts);
                }
            }
            TuiCommand::Clear => {
                messages = vec![ChatMessage::System(build_sys(&opts))];
                known_input_tokens = 0;
            }
            TuiCommand::Compact { compaction_id } => {
                let tools = if opts.enable_tools {
                    tool_definitions(opts.enable_subagents)
                } else {
                    vec![]
                };
                let rollback_messages = messages.clone();
                let rollback_tokens = known_input_tokens;
                let mut comp_messages = std::mem::take(&mut messages);
                let before = estimate_messages_tokens(&comp_messages, &tools).max(known_input_tokens);
                let llm_cfg = opts.llm.clone();
                let log_path = session_log.path().to_path_buf();
                let _ = ev_tx.send(TuiEvent::CompactionStarted {
                    compaction_id: Some(compaction_id),
                    reason: "manual /compact".to_string(),
                });
                let handle = tokio::spawn(async move {
                    let stage = match AlexLlmClient::new(llm_cfg.clone()) {
                        Ok(client) => {
                            compact_messages_tiered_async(
                                &client,
                                &mut comp_messages,
                                &tools,
                                llm_cfg.context_window,
                                true,
                                &log_path,
                            )
                            .await
                        }
                        Err(_) => "stage1_prune_p_t4",
                    };
                    let after = estimate_messages_tokens(&comp_messages, &tools);
                    (comp_messages, after, stage, before, after)
                });
                active_compaction = Some(InFlightCompaction {
                    compaction_id,
                    handle,
                    rollback_messages,
                    rollback_tokens,
                });
            }
            TuiCommand::Submit { text, file_mentions } => {
                let prompt = assemble_prompt_with_mentions(&opts.workspace, &text, &file_mentions);
                let client = match AlexLlmClient::new(opts.llm.clone()) {
                    Ok(c) => c,
                    Err(e) => {
                        let _ = ev_tx.send(TuiEvent::RunError(format!("LLM client init failed: {e:#}")));
                        continue;
                    }
                };

                let rollback_messages = messages.clone();
                let rollback_tokens = known_input_tokens;
                let mut turn_messages = std::mem::take(&mut messages);
                let cache_path = mcp_catalog_cache_path();
                let servers_path = mcp_servers_file_path();
                let plugins_locked = alex_agentd::auth::is_plugins_locked();
                let include_capabilities = opts.enable_tools
                    && (!plugins_locked || has_paired_mcp_servers(&cache_path, &servers_path));
                let task_types = Arc::new(TaskTypeRegistry::discover(&opts.workspace));
                let workflows = Arc::new(WorkflowRegistry::discover(&opts.workspace));
                let skills = SkillRegistry::discover(&opts.workspace);
                let first_user_turn = !turn_messages.iter().any(|m| matches!(m, ChatMessage::User { .. }));
                let user_text = if first_user_turn {
                    let mut idx_parts = Vec::new();
                    if opts.enable_tools
                        && let Some(sk) = skills.format_available_index()
                    {
                        idx_parts.push(sk);
                    }
                    if opts.enable_tools && opts.enable_subagents {
                        if let Some(tt) = task_types.format_available_index() {
                            idx_parts.push(tt);
                        }
                        if let Some(wf) = workflows.format_available_index() {
                            idx_parts.push(wf);
                        }
                    }
                    if include_capabilities
                        && let Some(cap_idx) = format_available_capabilities_index_with_servers(
                            &plugins_dir(),
                            &cache_path,
                            Some(&servers_path),
                            plugins_locked,
                        )
                    {
                        idx_parts.push(cap_idx);
                    }
                    if idx_parts.is_empty() {
                        prompt.clone()
                    } else {
                        format!("{}\n\n{prompt}", idx_parts.join("\n\n"))
                    }
                } else {
                    prompt.clone()
                };
                turn_messages.push(ChatMessage::user_text(user_text));
                let mut turn_tokens = known_input_tokens;
                let progress = Arc::new(Mutex::new(TurnProgress::new(turn_messages.clone(), turn_tokens)));
                let steering_queue = Arc::new(Mutex::new(VecDeque::<(String, String)>::new()));

                let flexible_turns = opts.max_turns == 0;
                let effective_max_turns = if flexible_turns { FLEXIBLE_MAX_TURNS_CEILING } else { opts.max_turns };
                submission_seq = submission_seq.saturating_add(1);
                let turn_run_id = format!("{run_id}-s{submission_seq}");
                let _ = ev_tx.send(TuiEvent::RunStart { run_id: turn_run_id.clone() });
                let loop_opts = LoopOpts {
                    system_prompt: build_sys(&opts),
                    user_prompt: prompt,
                    raw_task_prompt: text,
                    enable_tools: opts.enable_tools,
                    allow_subagents: opts.enable_tools && opts.enable_subagents,
                    shared_tool_schema: opts.enable_tools && opts.enable_subagents,
                    include_capabilities,
                    verify_after_edit: false,
                    gate: if opts.visual_qc {
                        GateConfig::for_run(opts.enable_tools, true, None, false)
                    } else {
                        GateConfig::disabled()
                    },
                    verifier: VerifierConfig::for_visual_qc(
                        opts.enable_tools && opts.visual_qc,
                        opts.no_visual_verifier,
                    ),
                    max_turns: effective_max_turns,
                    flexible_turns,
                    max_parallel: opts.max_parallel.max(1),
                    fast: opts.fast,
                    alex_role: "orchestrator",
                    parent_session_id: None,
                    single_window_budget: None,
                    task_types,
                    workflows,
                    agent_label: "orchestrator".to_string(),
                    view: LiveView::for_tui(ev_tx.clone()),
                    sem: Arc::new(Semaphore::new(opts.max_parallel.max(1))),
                    run_id: run_id.clone(),
                    session_id: run_id.clone(),
                    tui_run_id: Some(turn_run_id),
                    worker_logical_id: None,
                    workspace: opts.workspace.clone(),
                    turn_progress: Some(Arc::clone(&progress)),
                    role_policy: Arc::new(opts.role_policy.clone()),
                    compact_at_tokens: opts.compact_at_tokens,
                    max_media_request_bytes: opts.max_media_request_bytes,
                    steering_queue: Some(Arc::clone(&steering_queue)),
                };
                let tool_ctx_c = Arc::clone(&tool_ctx);
                let log_c = session_log.clone();

                let handle = tokio::spawn(async move {
                    let started = Instant::now();
                    let res = run_loop_on_messages(
                        &client,
                        tool_ctx_c,
                        log_c,
                        loop_opts,
                        &mut turn_messages,
                        &mut turn_tokens,
                    )
                    .await
                    .map(|out| (out.turns, started.elapsed().as_millis() as u64, out.status, out.final_answer));
                    (turn_messages, turn_tokens, res)
                });
                active = Some(InFlight {
                    handle,
                    rollback_messages,
                    rollback_tokens,
                    progress,
                    steering_queue,
                });
            }
        }
    }
}

fn can_enable_fast_for_policy(orch_model: &str, policy: &RolePolicy) -> bool {
    if validate_fast_mode_for_model(orch_model, true).is_err() {
        return false;
    }
    if let Some(w) = &policy.worker
        && validate_fast_mode_for_model(&w.model, true).is_err()
    {
        return false;
    }
    if let Some(v) = &policy.verifier
        && validate_fast_mode_for_model(&v.model, true).is_err()
    {
        return false;
    }
    policy
        .allowed_worker_tuples
        .iter()
        .all(|t| validate_fast_mode_for_model(&t.model, true).is_ok())
}

fn apply_model(llm: &mut AlexLlmConfig, model: &str) {
    llm.model = model.to_string();
    if let Some(choice) = canonical_alex_models().into_iter().find(|m| m.id == model) {
        llm.context_window = choice.context_window;
    }
}

struct DiffInFlightGuard(Arc<AtomicBool>);
impl Drop for DiffInFlightGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn spawn_workspace_diff(
    workspace: PathBuf,
    ev_tx: mpsc::UnboundedSender<TuiEvent>,
    inflight: Arc<AtomicBool>,
) {
    if inflight
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        let _ = ev_tx.send(TuiEvent::SystemNotice(
            "Workspace `/diff` is already running…".into(),
        ));
        return;
    }
    tokio::spawn(async move {
        let _guard = DiffInFlightGuard(inflight);
        let (summary, diff) = collect_workspace_diff(&workspace).await;
        let _ = ev_tx.send(TuiEvent::DiffOutput { summary, diff });
    });
}

enum BoundedGitResult {
    Ok { bytes: Vec<u8>, truncated: bool },
    Failed(Option<i32>),
    TimedOut,
}

async fn run_git_bounded(
    ws: &Path,
    args: &[&str],
    max_bytes: usize,
    deadline: Instant,
) -> BoundedGitResult {
    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
        return BoundedGitResult::TimedOut;
    };
    let mut cmd = tokio::process::Command::new("git");
    cmd.arg("-C")
        .arg(ws)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    let Ok(mut child) = cmd.spawn() else {
        return BoundedGitResult::Failed(None);
    };
    let Some(stdout) = child.stdout.take() else {
        let _ = child.start_kill();
        return BoundedGitResult::Failed(None);
    };
    let read_fut = async move {
        let mut buf = Vec::with_capacity(max_bytes.min(8192));
        let mut reader = stdout.take(max_bytes as u64 + 1);
        let _ = reader.read_to_end(&mut buf).await;
        let truncated = buf.len() > max_bytes;
        if truncated {
            buf.truncate(max_bytes);
            // Kill early once our streaming byte cap is reached so large diffs never spin.
            let _ = child.start_kill();
            let _ = child.wait().await;
            return BoundedGitResult::Ok { bytes: buf, truncated: true };
        }
        match child.wait().await {
            Ok(status) if status.success() => BoundedGitResult::Ok { bytes: buf, truncated: false },
            Ok(status) => BoundedGitResult::Failed(status.code()),
            Err(_) => BoundedGitResult::Failed(None),
        }
    };
    match tokio::time::timeout(remaining, read_fut).await {
        Ok(res) => res,
        Err(_) => BoundedGitResult::TimedOut,
    }
}

fn decode_utf8_prefix_lossy(bytes: &[u8], truncated: bool) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(e) if truncated && e.error_len().is_none() => {
            // Incomplete trailing multi-byte UTF-8 sequence split right at the 64 KiB cap.
            String::from_utf8_lossy(&bytes[..e.valid_up_to()]).into_owned()
        }
        Err(_) => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// Collect workspace git diff strictly excluding `.alex-scratch/` with a single shared 5s
/// deadline, streaming 64 KiB byte cap, and SHA-1/SHA-256 unborn-HEAD empty-tree diffing.
pub async fn collect_workspace_diff(workspace: &Path) -> (String, String) {
    const MAX_DIFF_LINES: usize = 200;
    const MAX_DIFF_BYTES: usize = 64 * 1024;
    const MAX_STATUS_BYTES: usize = 16 * 1024;
    const DIFF_TIMEOUT: Duration = Duration::from_secs(5);
    const SHA1_EMPTY_TREE: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

    let deadline = Instant::now() + DIFF_TIMEOUT;
    match run_git_bounded(workspace, &["rev-parse", "--is-inside-work-tree"], 64, deadline).await {
        BoundedGitResult::Ok { .. } => {}
        BoundedGitResult::TimedOut => return ("git diff timed out (5s limit)".into(), String::new()),
        BoundedGitResult::Failed(_) => return ("not a git worktree".into(), String::new()),
    }

    let diff_base = match run_git_bounded(workspace, &["rev-parse", "--verify", "HEAD"], 128, deadline).await {
        BoundedGitResult::Ok { .. } => "HEAD".to_string(),
        BoundedGitResult::TimedOut => return ("git diff timed out (5s limit)".into(), String::new()),
        BoundedGitResult::Failed(_) => {
            // Compute repo-native empty tree OID dynamically so both SHA-1 and SHA-256 repos work cleanly.
            match run_git_bounded(workspace, &["hash-object", "-t", "tree", "/dev/null"], 128, deadline).await {
                BoundedGitResult::Ok { bytes, .. } => {
                    let oid = String::from_utf8_lossy(&bytes).trim().to_string();
                    if oid.is_empty() { SHA1_EMPTY_TREE.to_string() } else { oid }
                }
                BoundedGitResult::TimedOut => return ("git diff timed out (5s limit)".into(), String::new()),
                BoundedGitResult::Failed(_) => SHA1_EMPTY_TREE.to_string(),
            }
        }
    };

    let pathspecs = ["--", ".", ":(exclude).alex-scratch", ":(exclude).alex-scratch/**"];
    let mut diff_args = vec!["diff", "--no-color", "--no-ext-diff", "--no-textconv", diff_base.as_str()];
    diff_args.extend_from_slice(&pathspecs);
    let (raw_diff, byte_truncated) = match run_git_bounded(workspace, &diff_args, MAX_DIFF_BYTES, deadline).await {
        BoundedGitResult::Ok { bytes, truncated } => (decode_utf8_prefix_lossy(&bytes, truncated), truncated),
        BoundedGitResult::TimedOut => return ("git diff timed out (5s limit)".into(), String::new()),
        BoundedGitResult::Failed(code) => {
            return (format!("git diff failed (exit {:?})", code), String::new());
        }
    };

    let mut status_args = vec!["status", "--short", "--untracked-files=normal"];
    status_args.extend_from_slice(&pathspecs);
    let (untracked, status_truncated, status_error) =
        match run_git_bounded(workspace, &status_args, MAX_STATUS_BYTES, deadline).await {
            BoundedGitResult::Ok { bytes, truncated } => {
                let text = decode_utf8_prefix_lossy(&bytes, truncated);
                let list = text
                    .lines()
                    .filter_map(|l| l.strip_prefix("?? ").map(str::trim).filter(|s| !s.is_empty()))
                    .map(str::to_string)
                    .collect();
                (list, truncated, None)
            }
            BoundedGitResult::TimedOut => (Vec::new(), false, Some("git status timed out (5s limit)".to_string())),
            BoundedGitResult::Failed(code) => (Vec::new(), false, Some(format!("git status failed (exit {:?})", code))),
        };

    if raw_diff.trim().is_empty() {
        if let Some(err) = status_error {
            return (err, String::new());
        }
        if untracked.is_empty() {
            return ("clean worktree (excluding .alex-scratch/)".into(), String::new());
        }
        let preview: Vec<&str> = untracked.iter().take(6).map(String::as_str).collect();
        let extra = untracked.len().saturating_sub(preview.len());
        let suffix = if extra > 0 || status_truncated {
            format!(" (+{} more)", extra.max(1))
        } else {
            String::new()
        };
        return (
            format!("no tracked diff; {} untracked: {}{}", untracked.len(), preview.join(", "), suffix),
            String::new(),
        );
    }

    let all_lines: Vec<&str> = raw_diff.lines().collect();
    let total_lines = all_lines.len();
    let mut display: String = all_lines.iter().take(MAX_DIFF_LINES).copied().collect::<Vec<_>>().join("\n");
    if total_lines > MAX_DIFF_LINES && byte_truncated {
        display.push_str(&format!(
            "\n… (truncated after {MAX_DIFF_LINES} lines / 64 KiB cap)"
        ));
    } else if total_lines > MAX_DIFF_LINES {
        display.push_str(&format!("\n… (truncated after {MAX_DIFF_LINES} of {total_lines} lines)"));
    } else if byte_truncated {
        display.push_str("\n… (truncated at 64 KiB cap)");
    }
    let trunc_note = if byte_truncated { ", truncated at 64 KiB" } else { "" };
    let summary = if let Some(err) = status_error {
        format!("{total_lines} diff lines{trunc_note} ({err})")
    } else if untracked.is_empty() {
        format!("{total_lines} diff lines{trunc_note} (excluding .alex-scratch/)")
    } else {
        format!(
            "{total_lines} diff lines{trunc_note} · {} untracked (excluding .alex-scratch/)",
            untracked.len()
        )
    };
    (summary, display)
}

fn format_interrupted_assistant_content(partial_content: &str) -> String {
    let trimmed = partial_content.trim_end();
    if trimmed.trim().is_empty() {
        INTERRUPTED_BY_USER_MARKER.to_string()
    } else if trimmed.ends_with(INTERRUPTED_BY_USER_MARKER) {
        trimmed.to_string()
    } else {
        format!("{trimmed}\n\n{INTERRUPTED_BY_USER_MARKER}")
    }
}

/// Reconcile an interrupted TUI turn into a strictly valid OpenAI message sequence.
///
/// Retains the interrupted user turn, any completed tool call/result pairs (including tools
/// completed mid-batch), and any partial streamed assistant output while ensuring every
/// `assistant(tool_calls)` is paired with matching `tool` responses and closing with a plain
/// `assistant` turn bearing `[interrupted by user]`.
pub(crate) fn reconcile_cancelled_messages(
    mut messages: Vec<ChatMessage>,
    partial_content: &str,
    pending_tool_results: Vec<ChatMessage>,
) -> Vec<ChatMessage> {
    if !messages.iter().any(|m| !matches!(m, ChatMessage::System(_))) {
        return messages;
    }

    // Walk back past any contiguous trailing `tool` messages to inspect their owning assistant turn.
    let mut tail_tools_start = messages.len();
    while tail_tools_start > 0 && matches!(messages[tail_tools_start - 1], ChatMessage::Tool { .. }) {
        tail_tools_start -= 1;
    }

    let owner_tool_calls: Option<Vec<(String, String)>> = if tail_tools_start > 0 {
        match &messages[tail_tools_start - 1] {
            ChatMessage::Assistant { tool_calls, .. } if !tool_calls.is_empty() => {
                Some(tool_calls.iter().map(|tc| (tc.id.clone(), tc.name.clone())).collect())
            }
            _ => None,
        }
    } else {
        None
    };

    if let Some(expected_calls) = owner_tool_calls {
        let expected_ids: HashSet<&str> = expected_calls.iter().map(|(id, _)| id.as_str()).collect();
        let mut seen_ids: HashSet<String> = HashSet::new();
        let existing_tail = messages.split_off(tail_tools_start);
        for msg in existing_tail {
            if let ChatMessage::Tool { ref tool_call_id, .. } = msg
                && expected_ids.contains(tool_call_id.as_str())
                && seen_ids.insert(tool_call_id.clone())
            {
                messages.push(msg);
            }
        }

        let mut pending_by_id: HashMap<String, ChatMessage> = HashMap::new();
        for msg in pending_tool_results {
            if let ChatMessage::Tool { ref tool_call_id, .. } = msg
                && expected_ids.contains(tool_call_id.as_str())
                && !seen_ids.contains(tool_call_id)
            {
                pending_by_id.entry(tool_call_id.clone()).or_insert(msg);
            }
        }

        for (call_id, call_name) in expected_calls {
            if !seen_ids.insert(call_id.clone()) {
                continue;
            }
            if let Some(completed) = pending_by_id.remove(&call_id) {
                messages.push(completed);
            } else {
                messages.push(ChatMessage::Tool {
                    tool_call_id: call_id,
                    name: call_name,
                    content: INTERRUPTED_BY_USER_MARKER.to_string(),
                });
            }
        }
    } else if tail_tools_start < messages.len() {
        // Defensive cleanup: never leave orphaned trailing `tool` messages without an owning call.
        messages.truncate(tail_tools_start);
    }

    match messages.last_mut() {
        Some(ChatMessage::User { .. } | ChatMessage::Tool { .. }) => {
            messages.push(ChatMessage::Assistant {
                content: Some(format_interrupted_assistant_content(partial_content)),
                reasoning_content: None,
                tool_calls: vec![],
            });
        }
        Some(ChatMessage::Assistant { content, tool_calls, .. }) if tool_calls.is_empty() => {
            let existing = content.as_deref().unwrap_or("");
            *content = Some(format_interrupted_assistant_content(existing));
        }
        _ => {}
    }

    messages
}

fn recover_cancelled_turn(
    progress: &Mutex<TurnProgress>,
    fallback_messages: Vec<ChatMessage>,
    fallback_tokens: u64,
) -> (Vec<ChatMessage>, u64) {
    let mut guard = progress.lock().unwrap_or_else(|e| e.into_inner());
    let has_progress = !guard.messages.is_empty();
    let raw_msgs = if has_progress {
        std::mem::take(&mut guard.messages)
    } else {
        fallback_messages
    };
    let base_len = raw_msgs.len();
    let base_tokens = if has_progress { guard.known_input_tokens } else { fallback_tokens };
    let partial = std::mem::take(&mut guard.partial_content);
    let pending_tools = std::mem::take(&mut guard.pending_tool_results);
    drop(guard);

    let reconciled = reconcile_cancelled_messages(raw_msgs, &partial, pending_tools);
    let added_tokens = if reconciled.len() > base_len {
        estimate_messages_tokens(&reconciled[base_len..], &[])
    } else {
        0
    };
    let updated_tokens = base_tokens
        .saturating_add(added_tokens)
        .max(estimate_messages_tokens(&reconciled, &[]));
    (reconciled, updated_tokens)
}

/// Safely inline workspace-confined `@file` mentions ahead of the user prompt.
pub fn assemble_prompt_with_mentions(workspace: &Path, text: &str, mentions: &[String]) -> String {
    if mentions.is_empty() {
        return text.to_string();
    }
    let Ok(root) = workspace.canonicalize() else {
        return text.to_string();
    };
    let mut blocks = Vec::new();
    for rel in mentions {
        let candidate = workspace.join(rel);
        let Ok(canon) = candidate.canonicalize() else { continue };
        if !canon.starts_with(&root) || !canon.is_file() {
            continue;
        }
        let Ok(meta) = std::fs::metadata(&canon) else { continue };
        if meta.len() > MAX_ATTACHED_FILE_BYTES {
            blocks.push(format!(
                "<attached_file path=\"{rel}\" note=\"skipped: {} bytes exceeds 64 KB inline limit\"/>",
                meta.len()
            ));
            continue;
        }
        if let Ok(contents) = std::fs::read_to_string(&canon) {
            blocks.push(format!("<attached_file path=\"{rel}\">\n{contents}\n</attached_file>"));
        }
    }
    if blocks.is_empty() {
        text.to_string()
    } else {
        format!("{}\n\n{text}", blocks.join("\n\n"))
    }
}

/// Options for launching `alex tui --attach <URL>` wired directly onto a live `alex-serve` canonical session.
#[derive(Clone)]
pub struct AttachedTuiOptions {
    pub base_url: String,
    /// Optional Owner bearer token (never logged or echoed).
    pub token: Option<String>,
    pub workspace: PathBuf,
    pub model: String,
    pub thinking: ThinkingLevel,
    pub fast: bool,
}

impl std::fmt::Debug for AttachedTuiOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttachedTuiOptions")
            .field("base_url", &self.base_url)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("workspace", &self.workspace)
            .field("model", &self.model)
            .field("thinking", &self.thinking)
            .field("fast", &self.fast)
            .finish()
    }
}

/// Normalize a user-provided attach URL into a clean `http(s)://host[:port][base]` root.
pub fn normalize_attach_base_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("--attach URL cannot be empty");
    }
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
        bail!("--attach URL must start with http:// or https:// (got `{trimmed}`)");
    }
    let mut base = trimmed.trim_end_matches('/').to_string();
    for suffix in ["/_alex/session/stream", "/_alex/session"] {
        if let Some(stripped) = base.strip_suffix(suffix) {
            base = stripped.trim_end_matches('/').to_string();
        }
    }
    let after_scheme = base
        .strip_prefix("http://")
        .or_else(|| base.strip_prefix("https://"))
        .unwrap_or("");
    if after_scheme.is_empty() || after_scheme.starts_with('/') {
        bail!("--attach URL is missing a host (got `{trimmed}`)");
    }
    if base.starts_with("http://") {
        let authority = after_scheme.split('/').next().unwrap_or("");
        let host = if let Some(rest) = authority.strip_prefix('[') {
            rest.split(']').next().unwrap_or("")
        } else {
            authority.split(':').next().unwrap_or("")
        };
        let host_lower = host.to_ascii_lowercase();
        let is_loopback = host_lower == "localhost"
            || host_lower.ends_with(".localhost")
            || host_lower == "::1"
            || host_lower
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        if !is_loopback {
            bail!(
                "plaintext http:// --attach is only permitted for loopback hosts (localhost, *.localhost, 127.0.0.0/8, ::1); use https:// for `{host}`"
            );
        }
    }
    Ok(base)
}

/// One parsed Server-Sent Events (SSE) frame from `GET /_alex/session/stream`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalSseFrame {
    pub event: String,
    pub data: String,
    pub id: Option<String>,
}

/// Incremental UTF-8-safe SSE frame parser supporting arbitrary network chunk splits and multi-line `data:` blocks.
#[derive(Debug, Default)]
pub struct CanonicalSseParser {
    pending_bytes: Vec<u8>,
    event_name: Option<String>,
    event_id: Option<String>,
    data_lines: Vec<String>,
}

impl CanonicalSseParser {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_chunk(&mut self, bytes: &[u8]) -> Vec<CanonicalSseFrame> {
        self.pending_bytes.extend_from_slice(bytes);
        let mut out = Vec::new();
        while let Some(nl_pos) = self.pending_bytes.iter().position(|&b| b == b'\n') {
            let mut raw_line: Vec<u8> = self.pending_bytes.drain(..=nl_pos).collect();
            if raw_line.last() == Some(&b'\n') {
                raw_line.pop();
            }
            if raw_line.last() == Some(&b'\r') {
                raw_line.pop();
            }
            let line = String::from_utf8_lossy(&raw_line);
            self.process_line(&line, &mut out);
        }
        out
    }

    pub fn finish(&mut self) -> Vec<CanonicalSseFrame> {
        let mut out = Vec::new();
        if !self.pending_bytes.is_empty() {
            let mut raw_line = std::mem::take(&mut self.pending_bytes);
            if raw_line.last() == Some(&b'\r') {
                raw_line.pop();
            }
            let line = String::from_utf8_lossy(&raw_line);
            self.process_line(&line, &mut out);
        }
        if let Some(frame) = self.flush_frame() {
            out.push(frame);
        }
        out
    }

    fn process_line(&mut self, line: &str, out: &mut Vec<CanonicalSseFrame>) {
        if line.is_empty() {
            if let Some(frame) = self.flush_frame() {
                out.push(frame);
            }
            return;
        }
        if line.starts_with(':') {
            return;
        }
        let (field, val) = match line.split_once(':') {
            Some((k, v)) => (k, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "event" => self.event_name = Some(val.trim().to_string()),
            "data" => self.data_lines.push(val.to_string()),
            "id" => self.event_id = Some(val.trim().to_string()),
            _ => {}
        }
    }

    fn flush_frame(&mut self) -> Option<CanonicalSseFrame> {
        if self.data_lines.is_empty() && self.event_name.is_none() {
            self.event_id = None;
            return None;
        }
        let event = self
            .event_name
            .take()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "message".to_string());
        let data = std::mem::take(&mut self.data_lines).join("\n");
        let id = self.event_id.take();
        Some(CanonicalSseFrame { event, data, id })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalMessageAck {
    pub session_id: String,
    pub turn_id: String,
    pub response_id: String,
}

pub enum StreamOpenOutcome {
    Connected(reqwest::Response),
    Unauthorized(u16),
}

/// HTTP/SSE client for `alex-serve`'s canonical session endpoints (`/_alex/session/*`).
#[derive(Clone)]
pub struct AttachedClient {
    base_url: String,
    token: Option<String>,
    stream_http: reqwest::Client,
    rpc_http: reqwest::Client,
}

impl std::fmt::Debug for AttachedClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttachedClient")
            .field("base_url", &self.base_url)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl AttachedClient {
    pub fn new(raw_base_url: &str, token: Option<String>) -> Result<Self> {
        let base_url = normalize_attach_base_url(raw_base_url)?;
        let token = token
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());
        let stream_http = build_alex_http_client(Duration::from_secs(10), Duration::from_secs(3600))
            .context("building canonical SSE HTTP client")?;
        let rpc_http = build_alex_http_client(Duration::from_secs(10), Duration::from_secs(30))
            .context("building canonical RPC HTTP client")?;
        Ok(Self {
            base_url,
            token,
            stream_http,
            rpc_http,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn stream_url(&self) -> String {
        format!("{}/_alex/session/stream", self.base_url)
    }

    fn apply_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if let Some(ref tok) = self.token {
            req.header(reqwest::header::AUTHORIZATION, format!("Bearer {tok}"))
        } else {
            req
        }
    }

    pub async fn open_stream(&self) -> Result<StreamOpenOutcome> {
        let req = self
            .stream_http
            .get(self.stream_url())
            .header(reqwest::header::ACCEPT, "text/event-stream")
            .header(reqwest::header::CACHE_CONTROL, "no-cache");
        let resp = self
            .apply_auth(req)
            .send()
            .await
            .with_context(|| format!("connecting to {}", self.stream_url()))?;
        let status = resp.status();
        if status.as_u16() == 401 || status.as_u16() == 403 {
            return Ok(StreamOpenOutcome::Unauthorized(status.as_u16()));
        }
        if !status.is_success() {
            bail!("canonical session stream failed with HTTP {}", status.as_u16());
        }
        Ok(StreamOpenOutcome::Connected(resp))
    }

    pub async fn send_message(
        &self,
        message: &str,
        model: Option<&str>,
        thinking: Option<&str>,
    ) -> Result<CanonicalMessageAck> {
        let mut body = json!({
            "message": message,
            "source": "tui",
        });
        if let Some(m) = model.map(str::trim).filter(|m| !m.is_empty()) {
            body["model"] = Value::String(m.to_string());
        }
        if let Some(th) = thinking.map(str::trim).filter(|t| !t.is_empty()) {
            body["thinking"] = Value::String(th.to_string());
        }
        let url = format!("{}/_alex/session/message", self.base_url);
        let req = self
            .rpc_http
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body.to_string());
        let resp = self
            .apply_auth(req)
            .send()
            .await
            .with_context(|| format!("posting message to {url}"))?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if status.as_u16() == 401 || status.as_u16() == 403 {
            bail!("unauthorized (HTTP {}) posting canonical session message", status.as_u16());
        }
        if !status.is_success() {
            bail!("POST /_alex/session/message failed (HTTP {}): {}", status.as_u16(), text.trim());
        }
        let parsed: Value = serde_json::from_str(&text)
            .with_context(|| "parsing POST /_alex/session/message JSON response")?;
        Ok(CanonicalMessageAck {
            session_id: parsed["session_id"].as_str().unwrap_or_default().to_string(),
            turn_id: parsed["turn_id"].as_str().unwrap_or_default().to_string(),
            response_id: parsed["response_id"].as_str().unwrap_or_default().to_string(),
        })
    }

    pub async fn stop_turn(&self) -> Result<bool> {
        let url = format!("{}/_alex/session/stop", self.base_url);
        let req = self
            .rpc_http
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body("{}");
        let resp = self
            .apply_auth(req)
            .send()
            .await
            .with_context(|| format!("posting stop to {url}"))?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            bail!("POST /_alex/session/stop failed (HTTP {})", status.as_u16());
        }
        let parsed: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        Ok(parsed["stopped"].as_bool().unwrap_or(false))
    }

    pub async fn reset_session(&self) -> Result<Option<String>> {
        let url = format!("{}/_alex/session/reset", self.base_url);
        let req = self
            .rpc_http
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body("{}");
        let resp = self
            .apply_auth(req)
            .send()
            .await
            .with_context(|| format!("posting reset to {url}"))?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            bail!("POST /_alex/session/reset failed (HTTP {})", status.as_u16());
        }
        let parsed: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        Ok(parsed["session"]["session_id"].as_str().map(str::to_string))
    }
}

/// Deterministic translator converting canonical session SSE frames into `alex-tui` `TuiEvent`s.
#[derive(Debug, Default)]
pub struct CanonicalTuiBridge {
    base_url: String,
    session_id: Option<String>,
    last_seq: u64,
    last_snapshot_rev: u64,
    last_snapshot_turns_len: usize,
    last_snapshot_busy: bool,
    replayed_snapshot: bool,
    turn_counter: u64,
    active_turn_id: Option<String>,
    local_turn_ids: HashSet<String>,
    pending_local_user_text: Option<String>,
    pending_local_reset: bool,
}

impl CanonicalTuiBridge {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            ..Self::default()
        }
    }

    pub fn note_local_submit_start(&mut self, text: &str) {
        self.pending_local_user_text = Some(text.trim().to_string());
    }

    pub fn note_local_submit_ack(&mut self, turn_id: &str) {
        if !turn_id.is_empty() {
            self.local_turn_ids.insert(turn_id.to_string());
        }
    }

    pub fn clear_pending_local_submit(&mut self) {
        self.pending_local_user_text = None;
    }

    pub fn note_local_reset(&mut self) {
        self.pending_local_reset = true;
    }

    /// Translate one canonical SSE frame into `(tui_events, should_exit_revoked)`.
    pub fn apply_frame(&mut self, frame: &CanonicalSseFrame) -> (Vec<TuiEvent>, bool) {
        let ev_name = frame.event.as_str();
        if matches!(ev_name, "session.revoked" | "revoked") {
            return (
                vec![TuiEvent::SessionRevoked(
                    "Canonical session revoked — disconnecting.".to_string(),
                )],
                true,
            );
        }

        let Ok(parsed) = serde_json::from_str::<Value>(&frame.data) else {
            return (Vec::new(), false);
        };

        if matches!(ev_name, "session.snapshot" | "snapshot") {
            return (self.handle_snapshot(&parsed), false);
        }

        if let Some(seq) = parsed["seq"].as_u64() {
            if seq > 0 && seq <= self.last_seq {
                return (Vec::new(), false);
            }
            if seq > self.last_seq {
                self.last_seq = seq;
            }
        }
        let payload = parsed.get("payload").unwrap_or(&parsed);
        let events = match ev_name {
            "turn.user" | "user_message" => self.handle_turn_user(payload),
            "turn.reasoning" | "reasoning_delta" => self.handle_reasoning_delta(payload),
            "turn.delta" | "delta" => self.handle_content_delta(payload),
            "turn.tool_started" | "tool_started" => self.handle_tool_started(payload),
            "turn.tool_finished" | "tool_finished" => self.handle_tool_finished(payload),
            "turn.child_started" | "child_started" => self.handle_child_started(payload),
            "turn.child_tool_started" | "child_tool_started" => self.handle_child_tool_started(payload),
            "turn.child_tool_finished" | "child_tool_finished" => self.handle_child_tool_finished(payload),
            "turn.child_finished" | "child_finished" => self.handle_child_finished(payload),
            "turn.done" | "turn_finished" => self.handle_turn_done(payload),
            "turn.stopped" => self.handle_turn_stopped(payload),
            "session.reset" | "reset" => self.handle_reset(payload),
            _ => Vec::new(),
        };
        (events, false)
    }

    fn handle_snapshot(&mut self, snap: &Value) -> Vec<TuiEvent> {
        let mut out = Vec::new();
        let sid = snap["session_id"].as_str().unwrap_or("canonical").to_string();
        let prev_seq = self.last_seq;
        let seq = snap["seq"].as_u64().unwrap_or(0);
        let rev = snap["rev"].as_u64().unwrap_or(0);
        let busy = snap["busy"].as_bool().unwrap_or(false);
        let turns_len = snap["turns"].as_array().map_or(0, Vec::len);
        let session_changed = self.session_id.as_deref() != Some(sid.as_str());
        let state_unchanged = self.replayed_snapshot
            && !session_changed
            && seq == prev_seq
            && rev == self.last_snapshot_rev
            && turns_len == self.last_snapshot_turns_len
            && busy == self.last_snapshot_busy
            && self.active_turn_id.is_some() == busy;

        self.session_id = Some(sid.clone());
        self.last_seq = seq;
        self.last_snapshot_rev = rev;
        self.last_snapshot_turns_len = turns_len;
        self.last_snapshot_busy = busy;

        if state_unchanged {
            return out;
        }
        let is_reconnect = self.replayed_snapshot;
        self.replayed_snapshot = true;
        let had_active_or_history = self.active_turn_id.is_some() || self.turn_counter > 0 || is_reconnect;
        self.active_turn_id = None;

        if is_reconnect && had_active_or_history {
            let notice = if session_changed {
                None
            } else {
                Some("Reconnected — synced latest canonical session".to_string())
            };
            out.push(TuiEvent::SessionReset { notice });
        }

        if !is_reconnect || session_changed {
            out.push(TuiEvent::SystemNotice(format!(
                "Attached to canonical session `{sid}` ({})",
                self.base_url
            )));
        }

        if let Some(turns) = snap["turns"].as_array() {
            for turn in turns {
                let role = turn["role"].as_str().unwrap_or("");
                let status = turn["status"].as_str().unwrap_or("done");
                let text = turn["text"].as_str().unwrap_or("");
                let turn_id = turn["turn_id"].as_str().unwrap_or("");
                if role == "user" {
                    let source = turn["source"].as_str().map(str::to_string);
                    out.push(TuiEvent::RemoteUserMessage {
                        source,
                        text: text.to_string(),
                    });
                } else if role == "alex" {
                    if status == "streaming" {
                        self.turn_counter += 1;
                        self.active_turn_id = Some(turn_id.to_string());
                        out.push(TuiEvent::TurnStart {
                            agent: "orchestrator".into(),
                            turn: self.turn_counter,
                        });
                        if let Some(rc) = turn["reasoning"].as_str().filter(|s| !s.is_empty()) {
                            out.push(TuiEvent::ReasoningDelta {
                                agent: "orchestrator".into(),
                                turn: self.turn_counter,
                                delta: rc.to_string(),
                            });
                        }
                        if let Some(tcs) = turn["tool_calls"].as_array() {
                            for tc in tcs {
                                if tc["status"].as_str() == Some("running") {
                                    let name = tc["name"].as_str().unwrap_or("tool").to_string();
                                    let summary = format_tool_summary(&name, tc["args_summary"].as_str().unwrap_or(""));
                                    out.push(TuiEvent::ToolStart {
                                        agent: "orchestrator".into(),
                                        run_id: None,
                                        turn: self.turn_counter,
                                        call_id: tc["call_id"].as_str().map(str::to_string),
                                        name,
                                        summary,
                                    });
                                }
                            }
                        }
                        if let Some(children) = turn["children"].as_array() {
                            for ch in children {
                                if ch["status"].as_str() == Some("working") {
                                    let cid = ch["child_id"].as_str().unwrap_or("child").to_string();
                                    let label = ch["label"].as_str().unwrap_or(&cid).to_string();
                                    out.push(TuiEvent::SubagentStart {
                                        id: cid,
                                        role: label,
                                        instance_id: None,
                                        run_id: None,
                                    });
                                }
                            }
                        }
                        if !text.is_empty() {
                            out.push(TuiEvent::ContentDelta {
                                agent: "orchestrator".into(),
                                turn: self.turn_counter,
                                delta: text.to_string(),
                            });
                        }
                    } else {
                        out.push(TuiEvent::HistoryAssistant {
                            text: text.to_string(),
                            status: (status != "done").then(|| status.to_string()),
                        });
                    }
                }
            }
        }
        out
    }

    fn handle_turn_user(&mut self, payload: &Value) -> Vec<TuiEvent> {
        let mut out = Vec::new();
        let turn_id = payload["turn_id"].as_str().unwrap_or("").to_string();
        let user_turn = payload.get("user_turn").unwrap_or(payload);
        let text = user_turn["text"]
            .as_str()
            .or_else(|| payload["text"].as_str())
            .unwrap_or("");
        let source = user_turn["source"]
            .as_str()
            .or_else(|| payload["source"].as_str())
            .map(str::to_string);

        let is_local_echo = (!turn_id.is_empty() && self.local_turn_ids.remove(&turn_id))
            || self
                .pending_local_user_text
                .as_deref()
                .is_some_and(|pending| pending == text.trim() && source.as_deref() == Some("tui"));
        if is_local_echo {
            self.pending_local_user_text = None;
        } else if !text.trim().is_empty() {
            out.push(TuiEvent::RemoteUserMessage {
                source,
                text: text.to_string(),
            });
        }

        self.turn_counter += 1;
        self.active_turn_id = (!turn_id.is_empty()).then_some(turn_id);
        if let Some(rev) = payload["rev"].as_u64() {
            self.last_snapshot_rev = rev;
        }
        self.last_snapshot_turns_len = self.last_snapshot_turns_len.saturating_add(2);
        self.last_snapshot_busy = true;
        out.push(TuiEvent::TurnStart {
            agent: "orchestrator".into(),
            turn: self.turn_counter,
        });
        out
    }

    fn handle_reasoning_delta(&mut self, payload: &Value) -> Vec<TuiEvent> {
        let delta = payload["delta"].as_str().unwrap_or("");
        if delta.is_empty() {
            return Vec::new();
        }
        vec![TuiEvent::ReasoningDelta {
            agent: "orchestrator".into(),
            turn: self.turn_counter.max(1),
            delta: delta.to_string(),
        }]
    }

    fn handle_content_delta(&mut self, payload: &Value) -> Vec<TuiEvent> {
        let delta = payload["delta"].as_str().unwrap_or("");
        if delta.is_empty() {
            return Vec::new();
        }
        vec![TuiEvent::ContentDelta {
            agent: "orchestrator".into(),
            turn: self.turn_counter.max(1),
            delta: delta.to_string(),
        }]
    }

    fn handle_tool_started(&mut self, payload: &Value) -> Vec<TuiEvent> {
        let tool = payload.get("tool").unwrap_or(payload);
        let name = tool["name"].as_str().unwrap_or("tool").to_string();
        let args = tool["args_summary"]
            .as_str()
            .or_else(|| tool["args_preview"].as_str())
            .unwrap_or("");
        vec![TuiEvent::ToolStart {
            agent: "orchestrator".into(),
            run_id: None,
            turn: self.turn_counter.max(1),
            call_id: tool["call_id"].as_str().map(str::to_string),
            summary: format_tool_summary(&name, args),
            name,
        }]
    }

    fn handle_tool_finished(&mut self, payload: &Value) -> Vec<TuiEvent> {
        let tool = payload.get("tool").unwrap_or(payload);
        let name = tool["name"].as_str().unwrap_or("tool").to_string();
        let ok = tool["ok"]
            .as_bool()
            .unwrap_or_else(|| tool["status"].as_str() != Some("error"));
        let elapsed_ms = tool["duration_ms"].as_u64().unwrap_or(0);
        let output_preview = tool["output_preview"].as_str().unwrap_or("");
        vec![TuiEvent::ToolEnd {
            agent: "orchestrator".into(),
            run_id: None,
            turn: self.turn_counter.max(1),
            call_id: tool["call_id"].as_str().map(str::to_string),
            name,
            elapsed_ms,
            ok,
            output_bytes: output_preview.len(),
            diff: None,
            png_summary: None,
            error: (!ok && !output_preview.is_empty()).then(|| output_preview.to_string()),
        }]
    }

    fn handle_child_started(&mut self, payload: &Value) -> Vec<TuiEvent> {
        let child = payload.get("child").unwrap_or(payload);
        let id = payload["child_id"]
            .as_str()
            .or_else(|| child["child_id"].as_str())
            .unwrap_or("subagent")
            .to_string();
        let role = payload["label"]
            .as_str()
            .or_else(|| child["label"].as_str())
            .unwrap_or(&id)
            .to_string();
        vec![TuiEvent::SubagentStart {
            id,
            role,
            instance_id: None,
            run_id: None,
        }]
    }

    fn handle_child_tool_started(&mut self, payload: &Value) -> Vec<TuiEvent> {
        let agent = payload["child_id"].as_str().unwrap_or("subagent").to_string();
        let name = payload["tool"]
            .as_str()
            .or_else(|| payload["call"]["name"].as_str())
            .unwrap_or("tool")
            .to_string();
        let args = payload["args_preview"]
            .as_str()
            .or_else(|| payload["call"]["args_summary"].as_str())
            .unwrap_or("");
        let call_id = payload["call_id"]
            .as_str()
            .or_else(|| payload["call"]["call_id"].as_str())
            .map(str::to_string);
        vec![TuiEvent::ToolStart {
            agent,
            run_id: None,
            turn: self.turn_counter.max(1),
            call_id,
            summary: format_tool_summary(&name, args),
            name,
        }]
    }

    fn handle_child_tool_finished(&mut self, payload: &Value) -> Vec<TuiEvent> {
        let agent = payload["child_id"].as_str().unwrap_or("subagent").to_string();
        let name = payload["tool"]
            .as_str()
            .or_else(|| payload["call"]["name"].as_str())
            .unwrap_or("tool")
            .to_string();
        let ok = payload["ok"].as_bool().unwrap_or(true);
        let elapsed_ms = payload["duration_ms"].as_u64().unwrap_or(0);
        let preview = payload["output_preview"].as_str().unwrap_or("");
        let call_id = payload["call_id"]
            .as_str()
            .or_else(|| payload["call"]["call_id"].as_str())
            .map(str::to_string);
        vec![TuiEvent::ToolEnd {
            agent,
            run_id: None,
            turn: self.turn_counter.max(1),
            call_id,
            name,
            elapsed_ms,
            ok,
            output_bytes: preview.len(),
            diff: None,
            png_summary: None,
            error: (!ok && !preview.is_empty()).then(|| preview.to_string()),
        }]
    }

    fn handle_child_finished(&mut self, payload: &Value) -> Vec<TuiEvent> {
        let child = payload.get("child").unwrap_or(payload);
        let id = payload["child_id"]
            .as_str()
            .or_else(|| child["child_id"].as_str())
            .unwrap_or("subagent")
            .to_string();
        let ok = payload["ok"]
            .as_bool()
            .unwrap_or_else(|| child["status"].as_str() != Some("error"));
        let elapsed_ms = payload["duration_ms"]
            .as_u64()
            .or_else(|| child["duration_ms"].as_u64())
            .unwrap_or(0);
        vec![TuiEvent::SubagentEnd {
            id,
            instance_id: None,
            run_id: None,
            ok,
            turns: 1,
            elapsed_ms,
            usage: TokenUsage::default(),
        }]
    }

    fn handle_turn_done(&mut self, payload: &Value) -> Vec<TuiEvent> {
        self.active_turn_id = None;
        if let Some(rev) = payload["rev"].as_u64() {
            self.last_snapshot_rev = rev;
        }
        self.last_snapshot_busy = payload["busy"].as_bool().unwrap_or(false);
        let turn_obj = payload.get("turn").unwrap_or(payload);
        let status = turn_obj["status"].as_str().unwrap_or("done");
        let err = turn_obj["error"].as_str().map(str::to_string);
        let mut out = vec![TuiEvent::TurnEnd {
            agent: "orchestrator".into(),
            turn: self.turn_counter.max(1),
            elapsed_ms: 0,
            usage: TokenUsage::default(),
            timing: TurnTiming::default(),
            tool_count: turn_obj["tool_calls"]
                .as_array()
                .map(|a| a.len())
                .unwrap_or(0),
            finish_reason: Some(status.to_string()),
        }];
        if status == "error"
            && let Some(msg) = err
        {
            out.push(TuiEvent::RunError(msg));
        } else {
            out.push(TuiEvent::RunComplete {
                turns: self.turn_counter.max(1),
                wall_ms: 0,
            });
        }
        out
    }

    fn handle_turn_stopped(&mut self, payload: &Value) -> Vec<TuiEvent> {
        self.active_turn_id = None;
        if let Some(rev) = payload["rev"].as_u64() {
            self.last_snapshot_rev = rev;
        }
        self.last_snapshot_busy = payload["busy"].as_bool().unwrap_or(false);
        vec![TuiEvent::RunCancelled]
    }

    fn handle_reset(&mut self, payload: &Value) -> Vec<TuiEvent> {
        self.active_turn_id = None;
        self.local_turn_ids.clear();
        self.pending_local_user_text = None;
        self.turn_counter = 0;
        self.last_snapshot_rev = payload["rev"].as_u64().unwrap_or(1);
        self.last_snapshot_turns_len = 0;
        self.last_snapshot_busy = false;
        if let Some(new_sid) = payload["session_id"].as_str() {
            self.session_id = Some(new_sid.to_string());
        }
        let notice = if self.pending_local_reset {
            self.pending_local_reset = false;
            None
        } else {
            Some("Canonical session reset from another surface (/new).".to_string())
        };
        vec![TuiEvent::SessionReset { notice }]
    }
}

fn format_tool_summary(name: &str, args: &str) -> String {
    let clean = args.trim();
    if clean.is_empty() {
        name.to_string()
    } else {
        let short: String = clean.chars().take(72).collect();
        if clean.chars().count() > 72 {
            format!("{name}({short}…)")
        } else {
            format!("{name}({short})")
        }
    }
}

/// Launch `alex tui --attach <URL>` wired directly onto a live `alex-serve` canonical session.
pub async fn launch_attached_tui(opts: AttachedTuiOptions) -> Result<()> {
    let client = AttachedClient::new(&opts.base_url, opts.token.clone())?;
    let mut tui_cfg = TuiConfig::with_defaults(
        opts.workspace.clone(),
        opts.model.clone(),
        opts.thinking,
        client.base_url().to_string(),
    );
    tui_cfg.fast = opts.fast;
    tui_cfg.tools_enabled = true;
    tui_cfg.subagents_enabled = true;
    tui_cfg.session_log_path = None;

    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel::<TuiCommand>();
    let (ev_tx, ev_rx) = mpsc::unbounded_channel::<TuiEvent>();

    let backend_handle = tokio::spawn(run_attached_tui_backend(client, opts, cmd_rx, ev_tx));
    let ui_res = run_tui(tui_cfg, cmd_tx, ev_rx).await;
    backend_handle.abort();
    let _ = backend_handle.await;
    ui_res
}

/// Pure async command + SSE loop for attached canonical session TUI (testable without a TTY).
pub async fn run_attached_tui_backend(
    client: AttachedClient,
    mut opts: AttachedTuiOptions,
    mut cmd_rx: mpsc::UnboundedReceiver<TuiCommand>,
    ev_tx: mpsc::UnboundedSender<TuiEvent>,
) {
    let bridge = Arc::new(Mutex::new(CanonicalTuiBridge::new(client.base_url())));
    let diff_inflight = Arc::new(AtomicBool::new(false));
    let sse_client = client.clone();
    let sse_bridge = Arc::clone(&bridge);
    let sse_tx = ev_tx.clone();

    let sse_task = tokio::spawn(async move {
        let mut backoff_ms: u64 = 250;
        let mut notified_reconnect = false;
        loop {
            match sse_client.open_stream().await {
                Ok(StreamOpenOutcome::Unauthorized(code)) => {
                    let _ = sse_tx.send(TuiEvent::SessionRevoked(format!(
                        "Canonical session rejected (HTTP {code}) — check --attach-token."
                    )));
                    break;
                }
                Ok(StreamOpenOutcome::Connected(mut resp)) => {
                    backoff_ms = 250;
                    if notified_reconnect {
                        let _ = sse_tx.send(TuiEvent::SystemNotice(
                            "Reconnected to canonical session.".to_string(),
                        ));
                        notified_reconnect = false;
                    }
                    let mut parser = CanonicalSseParser::new();
                    let mut revoked = false;
                    loop {
                        match resp.chunk().await {
                            Ok(Some(chunk)) => {
                                for frame in parser.push_chunk(&chunk) {
                                    let (events, exit_now) = sse_bridge
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .apply_frame(&frame);
                                    for ev in events {
                                        if sse_tx.send(ev).is_err() {
                                            return;
                                        }
                                    }
                                    if exit_now {
                                        revoked = true;
                                        break;
                                    }
                                }
                                if revoked {
                                    break;
                                }
                            }
                            Ok(None) => {
                                for frame in parser.finish() {
                                    let (events, exit_now) = sse_bridge
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .apply_frame(&frame);
                                    for ev in events {
                                        if sse_tx.send(ev).is_err() {
                                            return;
                                        }
                                    }
                                    if exit_now {
                                        revoked = true;
                                        break;
                                    }
                                }
                                break;
                            }
                            Err(_) => break,
                        }
                    }
                    if revoked {
                        break;
                    }
                }
                Err(err) => {
                    if !notified_reconnect {
                        let _ = sse_tx.send(TuiEvent::SystemNotice(format!(
                            "Canonical stream disconnected ({err}); reconnecting…"
                        )));
                        notified_reconnect = true;
                    }
                }
            }
            if !notified_reconnect {
                let _ = sse_tx.send(TuiEvent::SystemNotice(
                    "Canonical stream interrupted; reconnecting…".to_string(),
                ));
                notified_reconnect = true;
            }
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
            backoff_ms = (backoff_ms * 2).min(3000);
        }
    });

    while let Some(cmd) = cmd_rx.recv().await {
        match cmd {
            TuiCommand::Submit { text, file_mentions } => {
                let prompt = assemble_prompt_with_mentions(&opts.workspace, &text, &file_mentions);
                bridge
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .note_local_submit_start(&prompt);
                let model = opts.model.clone();
                let thinking = opts.thinking.as_str().to_string();
                let res = client
                    .send_message(&prompt, Some(&model), Some(&thinking))
                    .await;
                match res {
                    Ok(ack) => {
                        bridge
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .note_local_submit_ack(&ack.turn_id);
                    }
                    Err(err) => {
                        bridge
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .clear_pending_local_submit();
                        let _ = ev_tx.send(TuiEvent::RunError(format!("{err:#}")));
                    }
                }
            }
            TuiCommand::Cancel => {
                if let Err(err) = client.stop_turn().await {
                    let _ = ev_tx.send(TuiEvent::SystemNotice(format!(
                        "Failed to stop canonical turn: {err:#}"
                    )));
                }
            }
            TuiCommand::Clear => {
                bridge
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .note_local_reset();
                if let Err(err) = client.reset_session().await {
                    let _ = ev_tx.send(TuiEvent::RunError(format!(
                        "Failed to reset canonical session: {err:#}"
                    )));
                }
            }
            TuiCommand::SetModel(m) => {
                opts.model = m;
            }
            TuiCommand::SetThinking(t) => {
                opts.thinking = t;
            }
            TuiCommand::SetFast(f) => {
                opts.fast = f;
            }
            TuiCommand::Compact { compaction_id } => {
                let _ = ev_tx.send(TuiEvent::SystemNotice(
                    "Context compaction is managed automatically by the attached canonical server."
                        .to_string(),
                ));
                // Release the TUI's scoped `/compact` state so queued input is not held forever.
                let _ = ev_tx.send(TuiEvent::CompactionFinished {
                    compaction_id: Some(compaction_id),
                });
            }
            TuiCommand::Steer { text, .. } => {
                // Mid-compaction steering targets the local Core loop; restore the text instead of dropping it.
                let _ = ev_tx.send(TuiEvent::SteeringRejected {
                    text,
                    reason: "steering is not supported while attached to a canonical session".into(),
                });
            }
            TuiCommand::Diff => {
                spawn_workspace_diff(opts.workspace.clone(), ev_tx.clone(), Arc::clone(&diff_inflight));
            }
            TuiCommand::SetTools(_) => {
                let _ = ev_tx.send(TuiEvent::SystemNotice(
                    "Tool policy is managed by the attached canonical server.".to_string(),
                ));
            }
            // Only the personal bridge TUI emits this; the SSE stream keeps attach mode current.
            TuiCommand::RefreshPersonal => {}
        }
    }

    sse_task.abort();
    let _ = sse_task.await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use alex_agentd::alex_llm::{ThinkingLevel, ToolCall};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Strict OpenAI Chat Completions wire-message validator:
    /// - system only at index 0
    /// - every `assistant(tool_calls)` immediately paired with matching `tool` results for every id
    /// - zero orphaned `tool` messages
    /// - no consecutive `user`/`user` or `assistant`/`assistant` messages and no bare `tool -> user`
    fn assert_valid_openai_wire_messages(msgs: &[serde_json::Value]) {
        assert!(!msgs.is_empty(), "messages must not be empty");
        let mut i = 0;
        while i < msgs.len() {
            let role = msgs[i]["role"].as_str().expect("message missing role");
            if i == 0 {
                assert!(
                    matches!(role, "system" | "user"),
                    "first message must be system or user, got {role}"
                );
            } else {
                assert_ne!(role, "system", "unexpected system message at index {i}: {msgs:?}");
            }
            if role == "tool" {
                panic!("orphaned tool message at index {i} without preceding assistant(tool_calls): {msgs:?}");
            }
            if role == "user" && i > 0 {
                let prev_role = msgs[i - 1]["role"].as_str().unwrap();
                assert_ne!(prev_role, "user", "consecutive user messages at {}/{i}: {msgs:?}", i - 1);
                assert_ne!(
                    prev_role, "tool",
                    "tool message directly followed by user at {}/{i}: {msgs:?}",
                    i - 1
                );
            }
            if role == "assistant" {
                if i > 0 {
                    let prev_role = msgs[i - 1]["role"].as_str().unwrap();
                    assert_ne!(
                        prev_role, "assistant",
                        "consecutive assistant messages at {}/{i}: {msgs:?}",
                        i - 1
                    );
                }
                if let Some(calls) = msgs[i].get("tool_calls").and_then(|v| v.as_array()) {
                    assert!(!calls.is_empty(), "empty tool_calls array serialized at {i}");
                    let expected_ids: Vec<&str> = calls
                        .iter()
                        .map(|tc| tc["id"].as_str().expect("tool_call missing id"))
                        .collect();
                    let mut seen_ids: HashSet<&str> = HashSet::new();
                    let mut j = i + 1;
                    while j < msgs.len() && msgs[j]["role"].as_str() == Some("tool") {
                        let tid = msgs[j]["tool_call_id"]
                            .as_str()
                            .expect("tool message missing tool_call_id");
                        assert!(
                            expected_ids.contains(&tid),
                            "unexpected tool_call_id {tid} at {j} not in {expected_ids:?}"
                        );
                        assert!(seen_ids.insert(tid), "duplicate tool response for {tid} at {j}");
                        j += 1;
                    }
                    for eid in &expected_ids {
                        assert!(
                            seen_ids.contains(eid),
                            "unpaired assistant tool_call id={eid} at index {i} (responses={seen_ids:?}): {msgs:?}"
                        );
                    }
                    i = j;
                    continue;
                }
            }
            i += 1;
        }
    }

    async fn read_req_json(stream: &mut tokio::net::TcpStream) -> serde_json::Value {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut content_len = None;
        let mut header_end = None;
        loop {
            let n = stream.read(&mut chunk).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if header_end.is_none()
                && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            {
                header_end = Some(pos + 4);
                let headers = String::from_utf8_lossy(&buf[..pos]);
                for line in headers.lines() {
                    if let Some((k, v)) = line.split_once(':')
                        && k.eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse::<usize>().ok();
                    }
                }
            }
            if let (Some(he), Some(cl)) = (header_end, content_len)
                && buf.len() >= he + cl
            {
                return serde_json::from_slice(&buf[he..he + cl]).unwrap();
            }
        }
        panic!("incomplete HTTP request");
    }

    async fn send_sse(stream: &mut tokio::net::TcpStream, body: &str) {
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(resp.as_bytes()).await.unwrap();
        let _ = stream.shutdown().await;
    }

    #[tokio::test]
    async fn tui_backend_streams_edit_diff_switches_model_and_cancels_cleanly() {
        let dir = std::env::temp_dir().join(format!("alex-tui-backend-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("hello.txt"), "hello old\n").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // Turn 1: sees @hello.txt attachment, invokes edit tool.
            let (mut s, _) = listener.accept().await.unwrap();
            let req1 = read_req_json(&mut s).await;
            let user1 = req1["messages"][1]["content"].as_str().unwrap();
            assert!(user1.contains("<attached_file path=\"hello.txt\">") && user1.contains("hello old"));
            send_sse(
                &mut s,
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"Updating hello.txt\"}}]}\n\n",
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"e1\",\"type\":\"function\",\"function\":{\"name\":\"edit\",\"arguments\":\"{\\\"path\\\":\\\"hello.txt\\\",\\\"old_string\\\":\\\"old\\\",\\\"new_string\\\":\\\"alex\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                    "data: [DONE]\n\n"
                ),
            )
            .await;

            // Turn 2: replays reasoning_content and finishes!
            let (mut s, _) = listener.accept().await.unwrap();
            let req2 = read_req_json(&mut s).await;
            assert_eq!(req2["messages"][2]["reasoning_content"], "Updating hello.txt");
            send_sse(
                &mut s,
                "data: {\"choices\":[{\"delta\":{\"content\":\"Updated hello.txt to alex.\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
            )
            .await;

            // Turn 3 (stalled stream that client will cancel): emit one partial delta so client proves
            // mid-stream cancellation, then hold the connection open briefly until aborted.
            let (mut s, _) = listener.accept().await.unwrap();
            let req3 = read_req_json(&mut s).await;
            assert_eq!(req3["model"], "alex-fast");
            assert_eq!(req3["reasoning_effort"], "low");
            let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
            let chunk = "data: {\"choices\":[{\"delta\":{\"content\":\"partial\"}}]}\n\n";
            let frame = format!("{:x}\r\n{chunk}\r\n", chunk.len());
            let _ = s.write_all(head.as_bytes()).await;
            let _ = s.write_all(frame.as_bytes()).await;
            let _ = s.flush().await;
            // Wait until client disconnects (cancels) or timeout.
            let mut drain = [0u8; 64];
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), s.read(&mut drain)).await;
            drop(s);

            // Turn 4 (after Cancel): must retain the interrupted user prompt + partial streamed context
            // in a strictly valid OpenAI message sequence!
            let (mut s, _) = listener.accept().await.unwrap();
            let req4 = read_req_json(&mut s).await;
            assert_eq!(req4["model"], "alex-fast");
            let msgs4 = req4["messages"].as_array().unwrap();
            assert_valid_openai_wire_messages(msgs4);
            assert_eq!(msgs4.len(), 8, "expected retained interrupted turn + follow-up: {msgs4:?}");
            assert_eq!(msgs4[5]["role"], "user");
            assert_eq!(msgs4[5]["content"], "hang me");
            assert_eq!(msgs4[6]["role"], "assistant");
            let interrupted_reply = msgs4[6]["content"].as_str().unwrap();
            assert!(
                interrupted_reply.contains("partial") && interrupted_reply.contains(INTERRUPTED_BY_USER_MARKER),
                "expected partial text + interruption marker, got: {interrupted_reply:?}"
            );
            let last_msg = msgs4.last().unwrap();
            assert_eq!(last_msg["role"], "user");
            assert_eq!(last_msg["content"], "after cancel");
            send_sse(
                &mut s,
                "data: {\"choices\":[{\"delta\":{\"content\":\"Recovered!\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
            )
            .await;
        });

        let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
        llm.api_key = Some("test".into());
        let opts = TuiSessionOptions {
            llm,
            api_key_source: None,
            workspace: ws.clone(),
            sessions_root: dir.join("sessions"),
            system_prompt: Some("Be brief.".into()),
            enable_tools: true,
            enable_subagents: false,
            visual_qc: false,
            no_visual_verifier: false,
            max_turns: 8,
            max_parallel: 2,
            fast: false,
            role_policy: RolePolicy::default(),
            compact_at_tokens: None,
            max_media_request_bytes: None,
        };
        let log = SessionLog::open_parent(&opts.sessions_root, &opts.workspace, "tui-test").unwrap();
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
        let backend = tokio::spawn(run_tui_backend(opts, "tui-test".into(), log, cmd_rx, ev_tx));

        // 1. Submit prompt with @hello.txt mention; assert diff event & completion.
        cmd_tx
            .send(TuiCommand::Submit {
                text: "update @hello.txt".into(),
                file_mentions: vec!["hello.txt".into()],
            })
            .unwrap();

        let mut saw_diff = false;
        let mut saw_complete = false;
        while let Some(ev) = ev_rx.recv().await {
            match ev {
                TuiEvent::ToolEnd { name, diff: Some(d), .. } if name == "edit" => {
                    assert!(d.contains("-hello old") && d.contains("+hello alex"), "{d}");
                    saw_diff = true;
                }
                TuiEvent::RunComplete { .. } => {
                    saw_complete = true;
                    break;
                }
                _ => {}
            }
        }
        assert!(saw_diff && saw_complete);

        // 2. Switch model to alex-fast + thinking to low, submit stalled prompt, then Cancel!
        cmd_tx.send(TuiCommand::SetModel("alex-fast".into())).unwrap();
        cmd_tx.send(TuiCommand::SetThinking(ThinkingLevel::Low)).unwrap();
        cmd_tx
            .send(TuiCommand::Submit { text: "hang me".into(), file_mentions: vec![] })
            .unwrap();
        // Wait for mid-stream ContentDelta ("partial"), then cancel immediately!
        while let Some(ev) = ev_rx.recv().await {
            if matches!(ev, TuiEvent::ContentDelta { .. }) {
                cmd_tx.send(TuiCommand::Cancel).unwrap();
                break;
            }
        }
        let mut saw_cancelled = false;
        while let Some(ev) = ev_rx.recv().await {
            if matches!(ev, TuiEvent::RunCancelled) {
                saw_cancelled = true;
                break;
            }
        }
        assert!(saw_cancelled);

        // 3. Submit next prompt after cancellation and verify clean recovery!
        cmd_tx
            .send(TuiCommand::Submit { text: "after cancel".into(), file_mentions: vec![] })
            .unwrap();
        let mut recovered = String::new();
        while let Some(ev) = ev_rx.recv().await {
            match ev {
                TuiEvent::ContentDelta { delta, .. } => recovered.push_str(&delta),
                TuiEvent::RunComplete { .. } => break,
                _ => {}
            }
        }
        assert_eq!(recovered, "Recovered!");

        drop(cmd_tx);
        backend.await.unwrap();
        server.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn tui_backend_shows_the_cause_and_next_step_of_a_rejected_key() {
        let dir = std::env::temp_dir().join(format!("alex-tui-401-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("ws")).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            read_req_json(&mut s).await;
            let resp = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 7\r\nConnection: close\r\n\r\nbad key";
            s.write_all(resp.as_bytes()).await.unwrap();
        });

        let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex", ThinkingLevel::Low);
        llm.api_key = Some("test".into());
        let opts = TuiSessionOptions {
            llm,
            api_key_source: Some("env:OPENAI_API_KEY".into()),
            workspace: dir.join("ws"),
            sessions_root: dir.join("sessions"),
            system_prompt: Some("Be brief.".into()),
            enable_tools: false,
            enable_subagents: false,
            visual_qc: false,
            no_visual_verifier: false,
            max_turns: 4,
            max_parallel: 1,
            fast: false,
            role_policy: RolePolicy::default(),
            compact_at_tokens: None,
            max_media_request_bytes: None,
        };
        let log = SessionLog::open_parent(&opts.sessions_root, &opts.workspace, "tui-401").unwrap();
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
        let backend = tokio::spawn(run_tui_backend(opts, "tui-401".into(), log, cmd_rx, ev_tx));
        cmd_tx.send(TuiCommand::Submit { text: "hello".into(), file_mentions: vec![] }).unwrap();

        let shown = loop {
            match ev_rx.recv().await.unwrap() {
                TuiEvent::RunError(msg) => break msg,
                TuiEvent::RunComplete { .. } => panic!("a rejected key must not look like a finished turn"),
                _ => {}
            }
        };
        assert!(shown.contains("HTTP 401") && shown.contains("Unset or update `OPENAI_API_KEY`"), "{shown}");

        drop(cmd_tx);
        backend.await.unwrap();
        server.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn tui_backend_cancel_mid_stream_preserves_user_turn_and_partial_context() {
        let dir = std::env::temp_dir().join(format!("alex-tui-cancel-stream-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (pre_ttft_seen_tx, pre_ttft_seen_rx) = tokio::sync::oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            // Turn 1: stream two partial chunks, then stall until cancelled.
            let (mut s, _) = listener.accept().await.unwrap();
            let _req1 = read_req_json(&mut s).await;
            let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
            let c1 = "data: {\"choices\":[{\"delta\":{\"content\":\"Radix compaction \"}}]}\n\n";
            let c2 = "data: {\"choices\":[{\"delta\":{\"content\":\"preserves warm KV\"}}]}\n\n";
            let _ = s.write_all(head.as_bytes()).await;
            let _ = s.write_all(format!("{:x}\r\n{c1}\r\n", c1.len()).as_bytes()).await;
            let _ = s.write_all(format!("{:x}\r\n{c2}\r\n", c2.len()).as_bytes()).await;
            let _ = s.flush().await;
            let mut drain = [0u8; 64];
            let _ = tokio::time::timeout(Duration::from_secs(2), s.read(&mut drain)).await;
            drop(s);

            // Turn 2: follow-up sees Turn 1 user prompt + partial streamed answer + interruption marker,
            // then stalls BEFORE emitting any delta so we also test pre-TTFT cancellation.
            let (mut s, _) = listener.accept().await.unwrap();
            let req2 = read_req_json(&mut s).await;
            let msgs2 = req2["messages"].as_array().unwrap();
            assert_valid_openai_wire_messages(msgs2);
            assert_eq!(msgs2.len(), 4, "{msgs2:?}");
            assert_eq!(msgs2[1]["role"], "user");
            assert!(msgs2[1]["content"].as_str().unwrap().contains("explain radix compaction"));
            assert_eq!(msgs2[2]["role"], "assistant");
            assert_eq!(
                msgs2[2]["content"].as_str().unwrap(),
                "Radix compaction preserves warm KV\n\n[interrupted by user]"
            );
            assert_eq!(msgs2[3]["role"], "user");
            assert_eq!(msgs2[3]["content"], "never mind, wait");
            let _ = pre_ttft_seen_tx.send(());
            let mut drain = [0u8; 64];
            let _ = tokio::time::timeout(Duration::from_secs(2), s.read(&mut drain)).await;
            drop(s);

            // Turn 3: follow-up after pre-TTFT cancel sees valid alternation (no consecutive users!).
            let (mut s, _) = listener.accept().await.unwrap();
            let req3 = read_req_json(&mut s).await;
            let msgs3 = req3["messages"].as_array().unwrap();
            assert_valid_openai_wire_messages(msgs3);
            assert_eq!(msgs3.len(), 6, "{msgs3:?}");
            assert_eq!(msgs3[3]["role"], "user");
            assert_eq!(msgs3[3]["content"], "never mind, wait");
            assert_eq!(msgs3[4]["role"], "assistant");
            assert_eq!(msgs3[4]["content"], INTERRUPTED_BY_USER_MARKER);
            assert_eq!(msgs3[5]["role"], "user");
            assert_eq!(msgs3[5]["content"], "continue from KV");
            send_sse(
                &mut s,
                "data: {\"choices\":[{\"delta\":{\"content\":\"Continuing from warm KV.\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
            )
            .await;
        });

        let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::Low);
        llm.api_key = Some("test".into());
        let opts = TuiSessionOptions {
            llm,
            api_key_source: None,
            workspace: ws.clone(),
            sessions_root: dir.join("sessions"),
            system_prompt: Some("Be brief.".into()),
            enable_tools: false,
            enable_subagents: false,
            visual_qc: false,
            no_visual_verifier: false,
            max_turns: 4,
            max_parallel: 1,
            fast: false,
            role_policy: RolePolicy::default(),
            compact_at_tokens: None,
            max_media_request_bytes: None,
        };
        let log = SessionLog::open_parent(&opts.sessions_root, &opts.workspace, "tui-cancel-stream").unwrap();
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
        let backend = tokio::spawn(run_tui_backend(opts, "tui-cancel-stream".into(), log, cmd_rx, ev_tx));

        // 1. Mid-stream cancel after receiving both partial deltas.
        cmd_tx
            .send(TuiCommand::Submit { text: "explain radix compaction".into(), file_mentions: vec![] })
            .unwrap();
        let mut partial_seen = String::new();
        while let Some(ev) = ev_rx.recv().await {
            if let TuiEvent::ContentDelta { delta, .. } = ev {
                partial_seen.push_str(&delta);
                if partial_seen.contains("warm KV") {
                    cmd_tx.send(TuiCommand::Cancel).unwrap();
                    break;
                }
            }
        }
        while let Some(ev) = ev_rx.recv().await {
            if matches!(ev, TuiEvent::RunCancelled) {
                break;
            }
        }

        // 2. Pre-TTFT cancel (0 streamed deltas).
        cmd_tx
            .send(TuiCommand::Submit { text: "never mind, wait".into(), file_mentions: vec![] })
            .unwrap();
        pre_ttft_seen_rx.await.unwrap();
        cmd_tx.send(TuiCommand::Cancel).unwrap();
        while let Some(ev) = ev_rx.recv().await {
            if matches!(ev, TuiEvent::RunCancelled) {
                break;
            }
        }

        // 3. Follow-up succeeds with full memory of both cancelled turns.
        cmd_tx
            .send(TuiCommand::Submit { text: "continue from KV".into(), file_mentions: vec![] })
            .unwrap();
        let mut answer = String::new();
        while let Some(ev) = ev_rx.recv().await {
            match ev {
                TuiEvent::ContentDelta { delta, .. } => answer.push_str(&delta),
                TuiEvent::RunComplete { .. } => break,
                _ => {}
            }
        }
        assert_eq!(answer, "Continuing from warm KV.");

        drop(cmd_tx);
        backend.await.unwrap();
        server.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn tui_backend_cancel_mid_tool_execution_pairs_tool_calls_and_preserves_completed_tools() {
        let dir = std::env::temp_dir().join(format!("alex-tui-cancel-tool-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("note.txt"), "v1\n").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // Turn 1: emit a 2-tool sequential batch: `edit` (completes fast) + `bash` ("sleep 30", cancelled).
            let (mut s, _) = listener.accept().await.unwrap();
            let _req1 = read_req_json(&mut s).await;
            send_sse(
                &mut s,
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"Editing note.txt then running slow check\"}}]}\n\n",
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[",
                    "{\"index\":0,\"id\":\"e1\",\"type\":\"function\",\"function\":{\"name\":\"edit\",\"arguments\":\"{\\\"path\\\":\\\"note.txt\\\",\\\"old_string\\\":\\\"v1\\\",\\\"new_string\\\":\\\"v2\\\"}\"}},",
                    "{\"index\":1,\"id\":\"b1\",\"type\":\"function\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"command\\\":\\\"sleep 30\\\"}\"}}",
                    "]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                    "data: [DONE]\n\n"
                ),
            )
            .await;

            // Turn 2 (after mid-tool Cancel): MUST NOT have an unpaired trailing `assistant(tool_calls)`!
            // Completed `e1` tool output is retained, cancelled `b1` is paired with `[interrupted by user]`,
            // and the sequence is 100% valid OpenAI Chat Completions format.
            let (mut s, _) = listener.accept().await.unwrap();
            let req2 = read_req_json(&mut s).await;
            let msgs2 = req2["messages"].as_array().unwrap();
            assert_valid_openai_wire_messages(msgs2);
            assert_eq!(msgs2.len(), 7, "expected system+user+asst(2 tools)+tool(e1)+tool(b1)+asst(interrupted)+user: {msgs2:?}");
            assert_eq!(msgs2[1]["role"], "user");
            assert!(msgs2[1]["content"].as_str().unwrap().contains("update note.txt then run slow check"));
            assert_eq!(msgs2[2]["role"], "assistant");
            assert_eq!(msgs2[2]["reasoning_content"], "Editing note.txt then running slow check");
            assert_eq!(msgs2[2]["tool_calls"].as_array().unwrap().len(), 2);
            assert_eq!(msgs2[3]["role"], "tool");
            assert_eq!(msgs2[3]["tool_call_id"], "e1");
            assert_eq!(msgs2[3]["name"], "edit");
            assert!(
                !msgs2[3]["content"].as_str().unwrap().contains(INTERRUPTED_BY_USER_MARKER),
                "completed edit tool should keep its real result, got: {:?}",
                msgs2[3]["content"]
            );
            assert_eq!(msgs2[4]["role"], "tool");
            assert_eq!(msgs2[4]["tool_call_id"], "b1");
            assert_eq!(msgs2[4]["name"], "bash");
            assert_eq!(msgs2[4]["content"], INTERRUPTED_BY_USER_MARKER);
            assert_eq!(msgs2[5]["role"], "assistant");
            assert_eq!(msgs2[5]["content"], INTERRUPTED_BY_USER_MARKER);
            assert_eq!(msgs2[6]["role"], "user");
            assert_eq!(msgs2[6]["content"], "skip the slow check and summarize");
            send_sse(
                &mut s,
                "data: {\"choices\":[{\"delta\":{\"content\":\"Updated note.txt to v2; skipped slow check.\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
            )
            .await;
        });

        let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
        llm.api_key = Some("test".into());
        let opts = TuiSessionOptions {
            llm,
            api_key_source: None,
            workspace: ws.clone(),
            sessions_root: dir.join("sessions"),
            system_prompt: Some("Be brief.".into()),
            enable_tools: true,
            enable_subagents: false,
            visual_qc: false,
            no_visual_verifier: false,
            max_turns: 8,
            max_parallel: 2,
            fast: false,
            role_policy: RolePolicy::default(),
            compact_at_tokens: None,
            max_media_request_bytes: None,
        };
        let log = SessionLog::open_parent(&opts.sessions_root, &opts.workspace, "tui-cancel-tool").unwrap();
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
        let backend = tokio::spawn(run_tui_backend(opts, "tui-cancel-tool".into(), log, cmd_rx, ev_tx));

        cmd_tx
            .send(TuiCommand::Submit {
                text: "update note.txt then run slow check".into(),
                file_mentions: vec![],
            })
            .unwrap();

        let mut saw_edit_end = false;
        while let Some(ev) = ev_rx.recv().await {
            match ev {
                TuiEvent::ToolEnd { name, ok, .. } if name == "edit" => {
                    assert!(ok);
                    saw_edit_end = true;
                }
                TuiEvent::ToolStart { name, .. } if name == "bash" => {
                    assert!(saw_edit_end, "sequential edit should finish before bash starts");
                    cmd_tx.send(TuiCommand::Cancel).unwrap();
                    break;
                }
                _ => {}
            }
        }

        let cancel_started = Instant::now();
        let mut saw_cancelled = false;
        while let Some(ev) = ev_rx.recv().await {
            if matches!(ev, TuiEvent::RunCancelled) {
                saw_cancelled = true;
                break;
            }
        }
        assert!(saw_cancelled);
        assert!(
            cancel_started.elapsed() < Duration::from_secs(2),
            "mid-tool cancel should abort sleep immediately"
        );
        assert_eq!(std::fs::read_to_string(ws.join("note.txt")).unwrap(), "v2\n");

        // Follow-up turn succeeds with full memory and valid OpenAI sequence!
        cmd_tx
            .send(TuiCommand::Submit {
                text: "skip the slow check and summarize".into(),
                file_mentions: vec![],
            })
            .unwrap();
        let mut reply = String::new();
        while let Some(ev) = ev_rx.recv().await {
            match ev {
                TuiEvent::ContentDelta { delta, .. } => reply.push_str(&delta),
                TuiEvent::RunComplete { .. } => break,
                _ => {}
            }
        }
        assert_eq!(reply, "Updated note.txt to v2; skipped slow check.");

        drop(cmd_tx);
        backend.await.unwrap();
        server.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reconcile_cancelled_messages_handles_all_boundaries_with_valid_openai_sequences() {
        let to_wire = |msgs: &[ChatMessage]| -> Vec<serde_json::Value> {
            msgs.iter().map(ChatMessage::to_wire_json).collect()
        };

        // 1. System-only history is untouched.
        let sys_only = reconcile_cancelled_messages(vec![ChatMessage::System("sys".into())], "ignored", vec![]);
        assert_eq!(sys_only.len(), 1);

        // 2. Unpaired single assistant(tool_calls) with zero tool outputs -> pairs tool + closes turn.
        let mut unpaired = reconcile_cancelled_messages(
            vec![
                ChatMessage::System("sys".into()),
                ChatMessage::user_text("run build"),
                ChatMessage::Assistant {
                    content: Some(String::new()),
                    reasoning_content: Some("thinking".into()),
                    tool_calls: vec![ToolCall {
                        id: "c1".into(),
                        name: "bash".into(),
                        arguments: "{\"command\":\"cargo test\"}".into(),
                    }],
                },
            ],
            "",
            vec![],
        );
        unpaired.push(ChatMessage::user_text("next"));
        assert_valid_openai_wire_messages(&to_wire(&unpaired));
        assert!(matches!(
            &unpaired[3],
            ChatMessage::Tool { tool_call_id, content, .. } if tool_call_id == "c1" && content == INTERRUPTED_BY_USER_MARKER
        ));

        // 3. Partially committed multi-tool batch (c1 already in messages, c2 missing).
        let mut partial_batch = reconcile_cancelled_messages(
            vec![
                ChatMessage::System("sys".into()),
                ChatMessage::user_text("two tools"),
                ChatMessage::Assistant {
                    content: None,
                    reasoning_content: None,
                    tool_calls: vec![
                        ToolCall { id: "c1".into(), name: "read".into(), arguments: "{}".into() },
                        ToolCall { id: "c2".into(), name: "bash".into(), arguments: "{}".into() },
                    ],
                },
                ChatMessage::Tool {
                    tool_call_id: "c1".into(),
                    name: "read".into(),
                    content: "file contents".into(),
                },
            ],
            "",
            vec![],
        );
        partial_batch.push(ChatMessage::user_text("follow up"));
        assert_valid_openai_wire_messages(&to_wire(&partial_batch));
        assert!(matches!(&partial_batch[3], ChatMessage::Tool { content, .. } if content == "file contents"));
        assert!(matches!(
            &partial_batch[4],
            ChatMessage::Tool { tool_call_id, content, .. } if tool_call_id == "c2" && content == INTERRUPTED_BY_USER_MARKER
        ));

        // 4. Completed tool batch followed by mid-stream partial text on next sub-turn.
        let mut post_tool_stream = reconcile_cancelled_messages(
            vec![
                ChatMessage::System("sys".into()),
                ChatMessage::user_text("inspect"),
                ChatMessage::Assistant {
                    content: None,
                    reasoning_content: None,
                    tool_calls: vec![ToolCall { id: "r1".into(), name: "read".into(), arguments: "{}".into() }],
                },
                ChatMessage::Tool {
                    tool_call_id: "r1".into(),
                    name: "read".into(),
                    content: "ok".into(),
                },
            ],
            "I read the file and found ",
            vec![],
        );
        post_tool_stream.push(ChatMessage::user_text("tell me the short version"));
        assert_valid_openai_wire_messages(&to_wire(&post_tool_stream));
        assert!(matches!(
            &post_tool_stream[4],
            ChatMessage::Assistant { content: Some(c), tool_calls, .. }
                if tool_calls.is_empty() && c == "I read the file and found\n\n[interrupted by user]"
        ));

        // 5. Completed plain Assistant turn interrupted during post-check -> marks in place, no double assistant.
        let mut post_answer = reconcile_cancelled_messages(
            vec![
                ChatMessage::System("sys".into()),
                ChatMessage::user_text("finish"),
                ChatMessage::Assistant {
                    content: Some("All done.".into()),
                    reasoning_content: None,
                    tool_calls: vec![],
                },
            ],
            "",
            vec![],
        );
        post_answer.push(ChatMessage::user_text("actually change X"));
        assert_valid_openai_wire_messages(&to_wire(&post_answer));
        assert_eq!(post_answer.len(), 4);
        assert!(matches!(
            &post_answer[2],
            ChatMessage::Assistant { content: Some(c), .. } if c == "All done.\n\n[interrupted by user]"
        ));

        // 6. Defensive cleanup of orphaned trailing Tool message without owning assistant(tool_calls).
        let mut orphan_tool = reconcile_cancelled_messages(
            vec![
                ChatMessage::System("sys".into()),
                ChatMessage::user_text("q"),
                ChatMessage::Tool {
                    tool_call_id: "ghost".into(),
                    name: "bash".into(),
                    content: "oops".into(),
                },
            ],
            "",
            vec![],
        );
        orphan_tool.push(ChatMessage::user_text("next"));
        assert_valid_openai_wire_messages(&to_wire(&orphan_tool));
        assert_eq!(orphan_tool.len(), 4);
    }

    #[tokio::test]
    async fn collect_workspace_diff_excludes_alex_scratch_and_reports_tracked_changes() {
        let dir = std::env::temp_dir().join(format!("alex-diff-test-{}-{}", std::process::id(), utc_ms()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::create_dir_all(dir.join(".alex-scratch")).unwrap();

        let git = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .arg("-C")
                .arg(&dir)
                .args(args)
                .status()
                .expect("run git");
            assert!(status.success(), "git {args:?} failed");
        };
        git(&["init", "-q"]);
        git(&["config", "user.email", "test@example.com"]);
        git(&["config", "user.name", "Test"]);
        std::fs::write(dir.join("src/main.rs"), "fn main() {}\n").unwrap();
        git(&["add", "src/main.rs"]);

        // Before first commit (unborn HEAD): staged src/main.rs MUST show in diff (not clean)!
        let (summary_unborn, diff_unborn) = collect_workspace_diff(&dir).await;
        assert!(diff_unborn.contains("src/main.rs") && diff_unborn.contains("fn main()"), "unborn HEAD staged file missed: {summary_unborn}\n{diff_unborn}");

        git(&["commit", "-q", "-m", "init"]);

        // Write ONLY into .alex-scratch/ first -> worktree must report clean!
        std::fs::write(dir.join(".alex-scratch/tmp.log"), "scratch noise\n").unwrap();
        let (summary_clean, diff_clean) = collect_workspace_diff(&dir).await;
        assert!(summary_clean.contains("clean worktree"), "scratch should be excluded: {summary_clean}");
        assert!(diff_clean.is_empty());

        // Now modify tracked src/main.rs -> diff must show src/main.rs and still exclude .alex-scratch!
        std::fs::write(dir.join("src/main.rs"), "fn main() { println!(\"hi\"); }\n").unwrap();
        let (summary, diff) = collect_workspace_diff(&dir).await;
        assert!(summary.contains("diff lines"), "unexpected summary: {summary}");
        assert!(diff.contains("src/main.rs") && diff.contains("println!"), "missing tracked diff:\n{diff}");
        assert!(!diff.contains(".alex-scratch") && !summary.contains("tmp.log"));

        // Large >64 KiB single-line diff triggers streaming byte cap + explicit truncation notice.
        let big = format!("const BIG: &str = \"{}\";\n", "x".repeat(70 * 1024));
        std::fs::write(dir.join("src/main.rs"), big).unwrap();
        let (summary_big, diff_big) = collect_workspace_diff(&dir).await;
        assert!(summary_big.contains("truncated at 64 KiB"), "expected 64 KiB notice: {summary_big}");
        assert!(diff_big.contains("truncated at 64 KiB"));

        // Complete UTF-8 `é` ending right at cap stays intact; split half-sequence trims cleanly without U+FFFD.
        assert_eq!(decode_utf8_prefix_lossy("café".as_bytes(), true), "café");
        assert_eq!(decode_utf8_prefix_lossy(&"café".as_bytes()[..4], true), "caf");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn normalize_attach_base_url_handles_variants_and_rejects_invalid() {
        assert_eq!(
            normalize_attach_base_url("http://127.0.0.1:8080/").unwrap(),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            normalize_attach_base_url("https://alex-hands.localhost:18088/_alex/session/stream").unwrap(),
            "https://alex-hands.localhost:18088"
        );
        assert_eq!(
            normalize_attach_base_url("  http://localhost:8080/_alex/session/  ").unwrap(),
            "http://localhost:8080"
        );
        assert_eq!(
            normalize_attach_base_url("http://alex-hands.localhost:18088").unwrap(),
            "http://alex-hands.localhost:18088"
        );
        assert!(normalize_attach_base_url("http://example.com:8080").is_err());
        assert!(normalize_attach_base_url("https://example.com:8080").is_ok());
        assert!(normalize_attach_base_url("").is_err());
        assert!(normalize_attach_base_url("ws://localhost:8080").is_err());
        assert!(normalize_attach_base_url("http://").is_err());
    }

    #[test]
    fn canonical_sse_parser_handles_chunked_multiline_frames_and_keepalives() {
        let mut parser = CanonicalSseParser::new();
        let raw = concat!(
            ": keepalive\r\n\r\n",
            "event: session.snapshot\r\n",
            "id: 0\r\n",
            "data: {\"session_id\":\"canon-1\",\r\n",
            "data: \"turns\":[]}\r\n\r\n",
            "event: turn.delta\n",
            "data: {\"seq\":1,\"payload\":{\"delta\":\"olá 🚀\"}}\n\n",
            "event: turn.tool_started\n",
            "data: {\"seq\":2,\"payload\":{\"tool\":{\"name\":\"read\",\"args_summary\":\"README.md\"}}}\n\n",
            "event: turn.child_started\n",
            "data: {\"seq\":3,\"payload\":{\"child_id\":\"m1\",\"label\":\"Audit\"}}\n\n",
            "event: session.reset\n",
            "data: {\"seq\":4,\"payload\":{\"session_id\":\"canon-2\"}}\n\n",
        );
        // Feed 3 bytes at a time to slice right through multi-byte UTF-8 and CRLF pairs!
        let mut frames = Vec::new();
        for chunk in raw.as_bytes().chunks(3) {
            frames.extend(parser.push_chunk(chunk));
        }
        frames.extend(parser.finish());
        assert_eq!(frames.len(), 5);
        assert_eq!(frames[0].event, "session.snapshot");
        assert_eq!(frames[0].id.as_deref(), Some("0"));
        assert_eq!(frames[0].data, "{\"session_id\":\"canon-1\",\n\"turns\":[]}");
        assert_eq!(frames[1].event, "turn.delta");
        assert!(frames[1].data.contains("olá 🚀"));
        assert_eq!(frames[2].event, "turn.tool_started");
        assert_eq!(frames[3].event, "turn.child_started");
        assert_eq!(frames[4].event, "session.reset");
    }

    #[test]
    fn canonical_tui_bridge_replays_snapshot_dedups_local_submit_and_translates_live_events() {
        let mut bridge = CanonicalTuiBridge::new("http://127.0.0.1:8080");

        let snap_frame = CanonicalSseFrame {
            event: "session.snapshot".into(),
            id: None,
            data: json!({
                "session_id": "canon-abc",
                "seq": 10,
                "busy": false,
                "turns": [
                    { "role": "user", "text": "hi from web", "source": "web", "status": "done", "turn_id": "t0" },
                    { "role": "alex", "text": "hello back", "status": "done", "turn_id": "t0" }
                ]
            })
            .to_string(),
        };
        let (evs, exit) = bridge.apply_frame(&snap_frame);
        assert!(!exit);
        assert!(evs.iter().any(|e| matches!(e, TuiEvent::SystemNotice(m) if m.contains("canon-abc"))));
        assert!(evs.iter().any(|e| matches!(e, TuiEvent::RemoteUserMessage { source: Some(s), text } if s == "web" && text == "hi from web")));
        assert!(evs.iter().any(|e| matches!(e, TuiEvent::HistoryAssistant { text, .. } if text == "hello back")));

        // Local TUI submission deduplicates user echo, while still firing TurnStart.
        bridge.note_local_submit_start("run tests");
        bridge.note_local_submit_ack("t1");
        let (evs, _) = bridge.apply_frame(&CanonicalSseFrame {
            event: "turn.user".into(),
            id: None,
            data: json!({
                "seq": 11,
                "payload": {
                    "turn_id": "t1",
                    "user_turn": { "text": "run tests", "source": "tui" }
                }
            })
            .to_string(),
        });
        assert!(!evs.iter().any(|e| matches!(e, TuiEvent::RemoteUserMessage { .. })));
        assert!(evs.iter().any(|e| matches!(e, TuiEvent::TurnStart { .. })));

        // Tool + Child + Reasoning + Delta + Done events.
        let (evs, _) = bridge.apply_frame(&CanonicalSseFrame {
            event: "turn.tool_started".into(),
            id: None,
            data: json!({"seq": 12, "payload": {"tool": {"name": "read", "args_summary": "Cargo.toml"}}}).to_string(),
        });
        assert!(evs.iter().any(|e| matches!(e, TuiEvent::ToolStart { name, .. } if name == "read")));

        let (evs, _) = bridge.apply_frame(&CanonicalSseFrame {
            event: "turn.tool_finished".into(),
            id: None,
            data: json!({"seq": 13, "payload": {"tool": {"name": "read", "ok": true, "duration_ms": 14, "output_preview": "ok"}}}).to_string(),
        });
        assert!(evs.iter().any(|e| matches!(e, TuiEvent::ToolEnd { name, ok: true, elapsed_ms: 14, .. } if name == "read")));

        let (evs, _) = bridge.apply_frame(&CanonicalSseFrame {
            event: "turn.child_started".into(),
            id: None,
            data: json!({"seq": 14, "payload": {"child_id": "m1", "label": "Audit Meeseeks"}}).to_string(),
        });
        assert!(evs.iter().any(|e| matches!(e, TuiEvent::SubagentStart { id, role, .. } if id == "m1" && role == "Audit Meeseeks")));

        let (evs, _) = bridge.apply_frame(&CanonicalSseFrame {
            event: "turn.child_finished".into(),
            id: None,
            data: json!({"seq": 15, "payload": {"child_id": "m1", "ok": true, "duration_ms": 42}}).to_string(),
        });
        assert!(evs.iter().any(|e| matches!(e, TuiEvent::SubagentEnd { id, ok: true, elapsed_ms: 42, .. } if id == "m1")));

        let (evs, _) = bridge.apply_frame(&CanonicalSseFrame {
            event: "turn.reasoning".into(),
            id: None,
            data: json!({"seq": 16, "payload": {"delta": "thinking..."}}).to_string(),
        });
        assert!(evs.iter().any(|e| matches!(e, TuiEvent::ReasoningDelta { delta, .. } if delta == "thinking...")));

        let (evs, _) = bridge.apply_frame(&CanonicalSseFrame {
            event: "turn.delta".into(),
            id: None,
            data: json!({"seq": 17, "payload": {"delta": "All green!"}}).to_string(),
        });
        assert!(evs.iter().any(|e| matches!(e, TuiEvent::ContentDelta { delta, .. } if delta == "All green!")));

        let (evs, _) = bridge.apply_frame(&CanonicalSseFrame {
            event: "turn.done".into(),
            id: None,
            data: json!({"seq": 18, "payload": {"turn": {"status": "done", "tool_calls": []}}}).to_string(),
        });
        assert!(evs.iter().any(|e| matches!(e, TuiEvent::TurnEnd { .. })));
        assert!(evs.iter().any(|e| matches!(e, TuiEvent::RunComplete { .. })));

        // Reset + Revocation
        let (evs, exit) = bridge.apply_frame(&CanonicalSseFrame {
            event: "session.reset".into(),
            id: None,
            data: json!({"seq": 19, "payload": {"session_id": "canon-new"}}).to_string(),
        });
        assert!(!exit);
        assert!(evs.iter().any(|e| matches!(e, TuiEvent::SessionReset { notice: Some(_) })));

        let (evs, exit) = bridge.apply_frame(&CanonicalSseFrame {
            event: "session.revoked".into(),
            id: None,
            data: "{\"reason\":\"session_revoked\"}".into(),
        });
        assert!(exit);
        assert!(evs.iter().any(|e| matches!(e, TuiEvent::SessionRevoked(_))));
    }

    #[test]
    fn canonical_tui_bridge_reconciles_same_session_reconnect_after_missed_completion() {
        let mut bridge = CanonicalTuiBridge::new("http://127.0.0.1:4190");

        // Initial attach with one streaming turn in flight.
        let initial = CanonicalSseFrame {
            event: "session.snapshot".into(),
            id: None,
            data: json!({
                "session_id": "canon-same",
                "rev": 2,
                "seq": 5,
                "busy": true,
                "turns": [
                    { "role": "user", "turn_id": "t-1", "text": "hello", "source": "web", "status": "done" },
                    { "role": "alex", "turn_id": "t-1", "text": "partial", "status": "streaming" }
                ]
            })
            .to_string(),
        };
        let (evs, exit) = bridge.apply_frame(&initial);
        assert!(!exit);
        assert!(evs.iter().any(|e| matches!(e, TuiEvent::TurnStart { .. })));

        // Reconnect with identical state (no missed events) -> no spurious SessionReset.
        let (evs_noop, _) = bridge.apply_frame(&initial);
        assert!(evs_noop.is_empty(), "unchanged reconnect snapshot must be a no-op");

        // Reconnect to SAME session_id after turn completed + another turn ran while disconnected.
        let reconciled = CanonicalSseFrame {
            event: "session.snapshot".into(),
            id: None,
            data: json!({
                "session_id": "canon-same",
                "rev": 4,
                "seq": 12,
                "busy": false,
                "turns": [
                    { "role": "user", "turn_id": "t-1", "text": "hello", "source": "web", "status": "done" },
                    { "role": "alex", "turn_id": "t-1", "text": "partial complete!", "status": "done" },
                    { "role": "user", "turn_id": "t-2", "text": "second question", "source": "web", "status": "done" },
                    { "role": "alex", "turn_id": "t-2", "text": "second answer", "status": "done" }
                ]
            })
            .to_string(),
        };
        let (evs_sync, exit) = bridge.apply_frame(&reconciled);
        assert!(!exit);
        assert!(
            evs_sync.iter().any(|e| matches!(e, TuiEvent::SessionReset { .. })),
            "same-session reconnect with newer state must reset & replay authoritative snapshot"
        );
        assert!(
            evs_sync.iter().any(|e| matches!(e, TuiEvent::HistoryAssistant { text, .. } if text == "partial complete!")),
            "must replay completed text of previously streaming turn"
        );
        assert!(
            evs_sync.iter().any(|e| matches!(e, TuiEvent::RemoteUserMessage { text, .. } if text == "second question")),
            "must replay missed remote user message"
        );
        assert!(
            evs_sync.iter().any(|e| matches!(e, TuiEvent::HistoryAssistant { text, .. } if text == "second answer")),
            "must replay missed assistant reply"
        );
        assert!(
            !evs_sync.iter().any(|e| matches!(e, TuiEvent::TurnStart { .. })),
            "completed reconnect snapshot must not leave TUI stuck streaming"
        );
    }

    #[tokio::test]
    async fn attached_client_roundtrip_auth_stream_message_stop_reset_and_401() {
        alex_agentd::alex_llm::install_pq_provider();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_token = "owner-secret-xyz".to_string();
        let token_srv = expected_token.clone();

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let tok = token_srv.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let first_line = req.lines().next().unwrap_or("");
                    let authorized = req
                        .lines()
                        .any(|l| l.eq_ignore_ascii_case(&format!("authorization: bearer {tok}")));
                    if !authorized {
                        let resp = "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: 24\r\nConnection: close\r\n\r\n{\"error\":\"unauthorized\"}";
                        let _ = s.write_all(resp.as_bytes()).await;
                        return;
                    }
                    if first_line.starts_with("GET /_alex/session/stream ") {
                        let sse = concat!(
                            "event: session.snapshot\n",
                            "data: {\"session_id\":\"canon-mock\",\"seq\":0,\"busy\":false,\"turns\":[]}\n\n",
                            "event: turn.user\n",
                            "data: {\"seq\":1,\"payload\":{\"turn_id\":\"t-remote\",\"user_turn\":{\"text\":\"hello from web\",\"source\":\"web\"}}}\n\n",
                            "event: turn.delta\n",
                            "data: {\"seq\":2,\"payload\":{\"delta\":\"hi!\"}}\n\n",
                            "event: turn.done\n",
                            "data: {\"seq\":3,\"payload\":{\"turn\":{\"status\":\"done\",\"tool_calls\":[]}}}\n\n",
                            "event: session.revoked\n",
                            "data: {\"reason\":\"test_done\"}\n\n"
                        );
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                            sse.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else if first_line.starts_with("POST /_alex/session/message ") {
                        let body = "{\"ok\":true,\"session_id\":\"canon-mock\",\"turn_id\":\"t-1\",\"response_id\":\"r-1\"}";
                        let resp = format!(
                            "HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else if first_line.starts_with("POST /_alex/session/stop ") {
                        let body = "{\"ok\":true,\"stopped\":true}";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else if first_line.starts_with("POST /_alex/session/reset ") {
                        let body = "{\"ok\":true,\"session\":{\"session_id\":\"canon-fresh\"}}";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let url = format!("http://{addr}/");
        // Verify Debug NEVER leaks the bearer token!
        let client = AttachedClient::new(&url, Some(expected_token.clone())).unwrap();
        let dbg_str = format!("{client:?}");
        assert!(!dbg_str.contains(&expected_token), "Debug output must redact token: {dbg_str}");

        // Bad token -> Unauthorized(401).
        let bad_client = AttachedClient::new(&url, Some("wrong".into())).unwrap();
        assert!(matches!(
            bad_client.open_stream().await.unwrap(),
            StreamOpenOutcome::Unauthorized(401)
        ));

        // Good token -> message / stop / reset round-trips.
        let ack = client
            .send_message("hello from tui", Some("alex"), Some("high"))
            .await
            .unwrap();
        assert_eq!(ack.session_id, "canon-mock");
        assert_eq!(ack.turn_id, "t-1");
        assert_eq!(ack.response_id, "r-1");
        assert!(client.stop_turn().await.unwrap());
        assert_eq!(
            client.reset_session().await.unwrap().as_deref(),
            Some("canon-fresh")
        );

        // Full backend SSE stream -> TuiEvent translation + graceful exit on session.revoked.
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
        let opts = AttachedTuiOptions {
            base_url: url,
            token: Some(expected_token),
            workspace: std::env::temp_dir(),
            model: "alex".into(),
            thinking: ThinkingLevel::High,
            fast: false,
        };
        let backend = tokio::spawn(run_attached_tui_backend(client, opts, cmd_rx, ev_tx));

        let mut saw_remote_user = false;
        let mut saw_delta = false;
        let mut saw_revoked = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !saw_revoked {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            let ev = tokio::time::timeout(rem, ev_rx.recv()).await.unwrap().unwrap();
            match ev {
                TuiEvent::RemoteUserMessage { source, text } if source.as_deref() == Some("web") && text == "hello from web" => {
                    saw_remote_user = true;
                }
                TuiEvent::ContentDelta { delta, .. } if delta == "hi!" => saw_delta = true,
                TuiEvent::SessionRevoked(_) => saw_revoked = true,
                _ => {}
            }
        }
        assert!(saw_remote_user);
        assert!(saw_delta);
        assert!(saw_revoked);

        drop(cmd_tx);
        let _ = backend.await;
        server.abort();
    }
}
