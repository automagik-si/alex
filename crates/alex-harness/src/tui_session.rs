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
    AlexLlmClient, AlexLlmConfig, ChatMessage, SamplingProfile, estimate_messages_tokens,
    validate_fast_mode_for_model,
};
use alex_agentd::media::Store as MediaStore;
use alex_protocol::utc_ms;
use alex_tui::{TuiCommand, TuiConfig, TuiEvent, canonical_alex_models, run_tui};
use anyhow::Result;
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
        handle: JoinHandle<(Vec<ChatMessage>, u64, Result<(u64, u64, String)>)>,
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
                        Ok((new_msgs, new_tokens, Ok((turns, wall_ms, status)))) => {
                            messages = new_msgs;
                            known_input_tokens = new_tokens;
                            if status != "completed" && status != "ok" {
                                let _ = ev_tx.send(TuiEvent::SystemNotice(format!(
                                    "Turn ended with status `{status}`."
                                )));
                            }
                            let _ = ev_tx.send(TuiEvent::RunComplete { turns, wall_ms });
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
            TuiCommand::Cancel => {}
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
                    .map(|out| (out.turns, started.elapsed().as_millis() as u64, out.status));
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
}
