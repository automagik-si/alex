//! Interactive multi-turn Alex Harness backend driving `alex-tui`.
//!
//! Connects `TuiCommand` / `TuiEvent` channels directly to our lean Alex harness
//! (`AlexLlmClient`, `run_loop_on_messages`, `ToolContext`, `SessionLog`) with:
//! - Persistent append-only multi-turn conversation history + Full-Think replay
//! - Workspace-confined `@file` mention attachment (max 64 KB per file)
//! - Live `/model`, `/thinking`, `/compact`, `/clear`, `/tools` hot-swapping
//! - Instant `Ctrl+C` cancellation that aborts in-flight LLM/tool tasks and rolls back
//!   to the last clean message boundary (never leaving orphan `tool_calls`)

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use alex_agentd::alex_llm::{
    AlexLlmClient, AlexLlmConfig, ChatMessage, SamplingProfile, estimate_messages_tokens,
};
use alex_agentd::media::Store as MediaStore;
use alex_protocol::utc_ms;
use alex_tui::{TuiCommand, TuiConfig, TuiEvent, canonical_alex_models, run_tui};
use anyhow::Result;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;

use crate::agent_loop::{FLEXIBLE_MAX_TURNS_CEILING, LoopOpts, run_loop_on_messages};
use crate::plugins::{
    format_available_capabilities_index_with_servers, has_paired_mcp_servers, mcp_catalog_cache_path,
    mcp_servers_file_path, plugins_dir,
};
use crate::prompt::{PromptProfile, resolve_system_prompt};
use crate::compaction::compact_messages_tiered_async;
use crate::gate::GateConfig;
use crate::live_view::LiveView;
use crate::session_log::SessionLog;
use crate::skills::SkillRegistry;
use crate::task_types::TaskTypeRegistry;
use crate::tools::{ToolContext, tool_definitions};
use crate::workflows::WorkflowRegistry;
use crate::verifier::VerifierConfig;

const MAX_ATTACHED_FILE_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone)]
pub struct TuiSessionOptions {
    pub llm: AlexLlmConfig,
    pub workspace: PathBuf,
    pub sessions_root: PathBuf,
    pub system_prompt: Option<String>,
    pub enable_tools: bool,
    pub enable_subagents: bool,
    pub visual_qc: bool,
    pub max_turns: u64,
    pub max_parallel: usize,
    pub fast: bool,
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

    struct InFlight {
        handle: JoinHandle<(Vec<ChatMessage>, u64, Result<(u64, u64)>)>,
        rollback_messages: Vec<ChatMessage>,
        rollback_tokens: u64,
    }
    let mut active: Option<InFlight> = None;

    loop {
        if let Some(mut flight) = active.take() {
            tokio::select! {
                biased;
                maybe_cmd = cmd_rx.recv() => {
                    match maybe_cmd {
                        Some(TuiCommand::Cancel) => {
                            flight.handle.abort();
                            // Bound join wait so Cancel is ALWAYS instant even if a blocking syscall is unwinding.
                            let _ = tokio::time::timeout(Duration::from_millis(150), flight.handle).await;
                            // Restore clean pre-turn history so the next prompt never sees an orphan tool_call.
                            messages = flight.rollback_messages;
                            known_input_tokens = flight.rollback_tokens;
                            let _ = ev_tx.send(TuiEvent::RunCancelled);
                        }
                        Some(TuiCommand::Clear) => {
                            flight.handle.abort();
                            let _ = tokio::time::timeout(Duration::from_millis(150), flight.handle).await;
                            messages = vec![ChatMessage::System(build_sys(&opts))];
                            known_input_tokens = 0;
                        }
                        Some(TuiCommand::SetModel(m)) => {
                            apply_model(&mut opts.llm, &m);
                            active = Some(flight);
                        }
                        Some(TuiCommand::SetFast(f)) => {
                            opts.fast = f;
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
                    match joined {
                        Ok((new_msgs, new_tokens, Ok((turns, wall_ms)))) => {
                            messages = new_msgs;
                            known_input_tokens = new_tokens;
                            let _ = ev_tx.send(TuiEvent::RunComplete { turns, wall_ms });
                        }
                        Ok((_new_msgs, _new_tokens, Err(err))) => {
                            messages = flight.rollback_messages;
                            known_input_tokens = flight.rollback_tokens;
                            let _ = ev_tx.send(TuiEvent::RunError(format!("{err:#}")));
                        }
                        Err(join_err) if join_err.is_cancelled() => {
                            messages = flight.rollback_messages;
                            known_input_tokens = flight.rollback_tokens;
                            let _ = ev_tx.send(TuiEvent::RunCancelled);
                        }
                        Err(join_err) => {
                            messages = flight.rollback_messages;
                            known_input_tokens = flight.rollback_tokens;
                            let _ = ev_tx.send(TuiEvent::RunError(format!("agent task failed: {join_err}")));
                        }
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
            TuiCommand::SetModel(m) => {
                apply_model(&mut opts.llm, &m);
            }
            TuiCommand::SetFast(f) => {
                opts.fast = f;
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
            TuiCommand::Compact => {
                let tools = if opts.enable_tools {
                    tool_definitions(opts.enable_subagents)
                } else {
                    vec![]
                };
                let before = estimate_messages_tokens(&messages, &tools).max(known_input_tokens);
                let stage = match AlexLlmClient::new(opts.llm.clone()) {
                    Ok(client) => {
                        compact_messages_tiered_async(
                            &client,
                            &mut messages,
                            &tools,
                            opts.llm.context_window,
                            true,
                            session_log.path(),
                        )
                        .await
                    }
                    Err(_) => "stage1_prune_p_t4",
                };
                let after = estimate_messages_tokens(&messages, &tools);
                known_input_tokens = after;
                let _ = ev_tx.send(TuiEvent::Compaction {
                    stage: stage.to_string(),
                    before_tokens: before,
                    after_tokens: after,
                    reason: "manual /compact".to_string(),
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

                let flexible_turns = opts.max_turns == 0;
                let effective_max_turns = if flexible_turns { FLEXIBLE_MAX_TURNS_CEILING } else { opts.max_turns };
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
                    verifier: VerifierConfig::disabled(),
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
                    workspace: opts.workspace.clone(),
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
                    .map(|out| (out.turns, started.elapsed().as_millis() as u64));
                    (turn_messages, turn_tokens, res)
                });
                active = Some(InFlight { handle, rollback_messages, rollback_tokens });
            }
        }
    }
}

fn apply_model(llm: &mut AlexLlmConfig, model: &str) {
    llm.model = model.to_string();
    if let Some(choice) = canonical_alex_models().into_iter().find(|m| m.id == model) {
        llm.context_window = choice.context_window;
    }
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
    use alex_agentd::alex_llm::ThinkingLevel;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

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

            // Turn 4 (after Cancel rollback): must succeed cleanly with zero orphan messages!
            let (mut s, _) = listener.accept().await.unwrap();
            let req4 = read_req_json(&mut s).await;
            assert_eq!(req4["model"], "alex-fast");
            let last_msg = req4["messages"].as_array().unwrap().last().unwrap();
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
            max_turns: 8,
            max_parallel: 2,
            fast: false,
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
}
