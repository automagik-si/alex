//! Live terminal observability & structured NDJSON event streaming for `alex-harness`.
//!
//! Three clean modes:
//! - `Terminal`: human-readable live trace on `stderr` (thinking progress, tool calls + timings,
//!   parallel subagents, lossless PNG inspections, Visual QC nudges) while streaming final answer
//!   tokens cleanly to `stdout`. ANSI colors auto-enable on TTY unless `NO_COLOR` is set.
//! - `EventsJsonl`: machine-readable NDJSON events on `stdout` for Automagik / Unfold Desktop.
//! - `Quiet`: suppresses live token/trace streaming (keeps scripts and eval harnesses clean).

use std::io::{IsTerminal, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use alex_agentd::alex_llm::{AlexLlmConfig, TokenUsage, TurnTiming};
use alex_protocol::utc_ms;
use alex_tui::TuiEvent;
use serde_json::{Value, json};
use tokio::sync::mpsc::UnboundedSender;

use crate::agent_loop::RunReport;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewMode {
    Terminal { show_thinking: bool },
    EventsJsonl,
    Quiet,
}

#[derive(Clone)]
pub struct LiveView {
    mode: ViewMode,
    color: bool,
    tty: bool,
    state: Arc<Mutex<TermState>>,
    tui_tx: Option<UnboundedSender<TuiEvent>>,
}

#[derive(Default)]
struct TermState {
    inline_open: bool,
    thinking_header_shown: bool,
}

impl LiveView {
    pub fn new(mode: ViewMode) -> Self {
        let tty = std::io::stderr().is_terminal();
        let color = tty && std::env::var_os("NO_COLOR").is_none();
        Self { mode, color, tty, state: Arc::new(Mutex::new(TermState::default())), tui_tx: None }
    }

    /// Create a silent `LiveView` that forwards all structured live events into `alex-tui`.
    pub fn for_tui(tx: UnboundedSender<TuiEvent>) -> Self {
        Self {
            mode: ViewMode::Quiet,
            color: false,
            tty: false,
            state: Arc::new(Mutex::new(TermState::default())),
            tui_tx: Some(tx),
        }
    }

    pub fn has_tui_sink(&self) -> bool {
        self.tui_tx.is_some()
    }

    fn emit_tui(&self, ev: TuiEvent) {
        if let Some(tx) = &self.tui_tx {
            let _ = tx.send(ev);
        }
    }

    fn style<'a>(&self, code: &'a str) -> &'a str {
        if self.color { code } else { "" }
    }

    fn emit_json(&self, event: Value) {
        let _guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Ok(line) = serde_json::to_string(&event) {
            let mut out = std::io::stdout().lock();
            let _ = writeln!(out, "{line}");
            let _ = out.flush();
        }
    }

    fn finish_inline_locked(&self, st: &mut TermState, err: &mut impl Write) {
        if st.inline_open {
            if self.tty {
                let _ = write!(err, "\r\x1b[2K");
            } else {
                let _ = writeln!(err);
            }
            st.inline_open = false;
        }
        if st.thinking_header_shown {
            let _ = writeln!(err, "{}", self.style("\x1b[0m"));
            st.thinking_header_shown = false;
        }
    }

    pub fn on_run_start(
        &self,
        run_id: &str,
        llm: &AlexLlmConfig,
        cwd: &Path,
        session_path: &Path,
        visual_qc: bool,
        max_parallel: usize,
    ) {
        match self.mode {
            ViewMode::Quiet => {}
            ViewMode::EventsJsonl => self.emit_json(json!({
                "type": "run_start",
                "ts_utc_ms": utc_ms(),
                "run_id": run_id,
                "model": llm.model,
                "base_url": llm.base_url,
                "thinking": llm.thinking.as_str(),
                "max_tokens": llm.max_tokens,
                "visual_qc": visual_qc,
                "max_parallel": max_parallel,
                "cwd": cwd.display().to_string(),
                "session_log": session_path.display().to_string(),
            })),
            ViewMode::Terminal { .. } => {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let mut err = std::io::stderr().lock();
                self.finish_inline_locked(&mut st, &mut err);
                let bold_cyan = self.style("\x1b[1;36m");
                let dim = self.style("\x1b[2m");
                let reset = self.style("\x1b[0m");
                let _ = writeln!(
                    err,
                    "{bold_cyan}▶ alex{reset}  model={model}  thinking={thinking}  visual_qc={qc}  max_parallel={max_parallel}",
                    model = llm.model,
                    thinking = llm.thinking.as_str(),
                    qc = if visual_qc { "on" } else { "off" },
                );
                let _ = writeln!(
                    err,
                    "{dim}  endpoint={url}  cwd={cwd}{reset}",
                    url = llm.base_url,
                    cwd = cwd.display(),
                );
                let _ = writeln!(err, "{dim}  session={sess}{reset}", sess = session_path.display());
                let _ = err.flush();
            }
        }
    }

    pub fn on_turn_start(&self, agent: &str, turn: u64) {
        self.emit_tui(TuiEvent::TurnStart { agent: agent.to_string(), turn });
        match self.mode {
            ViewMode::Quiet => {}
            ViewMode::EventsJsonl => self.emit_json(json!({
                "type": "turn_start",
                "ts_utc_ms": utc_ms(),
                "agent": agent,
                "turn": turn,
            })),
            ViewMode::Terminal { .. } => {
                if agent != "orchestrator" {
                    return;
                }
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let mut err = std::io::stderr().lock();
                self.finish_inline_locked(&mut st, &mut err);
                let dim = self.style("\x1b[2m");
                let reset = self.style("\x1b[0m");
                if self.tty {
                    let _ = write!(err, "{dim}[t{turn}] waiting for model...{reset}");
                    st.inline_open = true;
                } else {
                    let _ = writeln!(err, "[t{turn}] waiting for model...");
                }
                let _ = err.flush();
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn on_reasoning_delta(
        &self,
        agent: &str,
        turn: u64,
        chunk: &str,
        total_chars: usize,
        elapsed: Duration,
        last_tick: &mut Instant,
        first_chunk: bool,
    ) {
        self.emit_tui(TuiEvent::ReasoningDelta {
            agent: agent.to_string(),
            turn,
            delta: chunk.to_string(),
        });
        match self.mode {
            ViewMode::Quiet => {}
            ViewMode::EventsJsonl => self.emit_json(json!({
                "type": "reasoning_delta",
                "ts_utc_ms": utc_ms(),
                "agent": agent,
                "turn": turn,
                "delta": chunk,
            })),
            ViewMode::Terminal { show_thinking } => {
                if agent != "orchestrator" {
                    return;
                }
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let mut err = std::io::stderr().lock();
                let dim = self.style("\x1b[2m");
                let reset = self.style("\x1b[0m");
                if show_thinking {
                    if !st.thinking_header_shown {
                        self.finish_inline_locked(&mut st, &mut err);
                        let _ = write!(err, "{dim}[t{turn}] 💭 ");
                        st.thinking_header_shown = true;
                    }
                    let _ = write!(err, "{chunk}");
                    let _ = err.flush();
                } else if first_chunk || last_tick.elapsed() >= Duration::from_secs(2) {
                    *last_tick = Instant::now();
                    let secs = elapsed.as_secs_f64();
                    if self.tty {
                        let _ = write!(
                            err,
                            "\r\x1b[2K{dim}[t{turn}] 💭 thinking... ({} chars, {secs:.1}s){reset}",
                            fmt_count(total_chars as u64)
                        );
                        st.inline_open = true;
                    } else if first_chunk {
                        let _ = writeln!(err, "[t{turn}] thinking...");
                    }
                    let _ = err.flush();
                }
            }
        }
    }

    pub fn on_content_delta(&self, agent: &str, turn: u64, chunk: &str) {
        self.emit_tui(TuiEvent::ContentDelta {
            agent: agent.to_string(),
            turn,
            delta: chunk.to_string(),
        });
        match self.mode {
            ViewMode::Quiet => {}
            ViewMode::EventsJsonl => self.emit_json(json!({
                "type": "content_delta",
                "ts_utc_ms": utc_ms(),
                "agent": agent,
                "turn": turn,
                "delta": chunk,
            })),
            ViewMode::Terminal { .. } => {
                if agent != "orchestrator" {
                    return;
                }
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.inline_open || st.thinking_header_shown {
                    let mut err = std::io::stderr().lock();
                    self.finish_inline_locked(&mut st, &mut err);
                    let _ = err.flush();
                }
                let mut out = std::io::stdout().lock();
                let _ = out.write_all(chunk.as_bytes());
                let _ = out.flush();
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn on_turn_end(
        &self,
        agent: &str,
        turn: u64,
        elapsed: Duration,
        usage: &TokenUsage,
        timing: &TurnTiming,
        tool_count: usize,
        has_content: bool,
        finish_reason: Option<&str>,
    ) {
        self.emit_tui(TuiEvent::TurnEnd {
            agent: agent.to_string(),
            turn,
            elapsed_ms: timing.wall_ms.max(elapsed.as_millis() as u64),
            usage: usage.clone(),
            timing: timing.clone(),
            tool_count,
            finish_reason: finish_reason.map(str::to_string),
        });
        match self.mode {
            ViewMode::Quiet => {}
            ViewMode::EventsJsonl => {
                let mut ev = json!({
                    "type": "turn_end",
                    "ts_utc_ms": utc_ms(),
                    "agent": agent,
                    "turn": turn,
                    "wall_ms": timing.wall_ms.max(elapsed.as_millis() as u64),
                    "http_headers_ms": timing.http_headers_ms,
                    "ttft_ms": timing.ttft_ms,
                    "first_answer_ms": timing.first_answer_ms,
                    "decode_tok_s": timing.decode_tok_s,
                    "e2e_tok_s": timing.e2e_tok_s,
                    "tool_calls": tool_count,
                    "finish_reason": finish_reason,
                    "usage": usage,
                });
                if !timing.gateway_headers.is_empty() {
                    ev["gateway_headers"] = json!(&timing.gateway_headers);
                }
                self.emit_json(ev);
            }
            ViewMode::Terminal { .. } => {
                if agent != "orchestrator" {
                    return;
                }
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let mut err = std::io::stderr().lock();
                self.finish_inline_locked(&mut st, &mut err);
                if has_content {
                    let mut out = std::io::stdout().lock();
                    let _ = writeln!(out);
                    let _ = out.flush();
                }
                let cyan = self.style("\x1b[36m");
                let dim = self.style("\x1b[2m");
                let green = self.style("\x1b[32m");
                let reset = self.style("\x1b[0m");
                let cache_note = if usage.cached_tokens_reported && usage.prompt_tokens > 0 {
                    let cache_pct = (usage.cached_tokens as f64 / usage.prompt_tokens as f64) * 100.0;
                    format!("{green}cache {cache_pct:.0}%{reset}{dim}")
                } else {
                    "cache n/a".to_string()
                };
                let mut lat_parts = Vec::new();
                if let Some(t) = timing.ttft_ms {
                    lat_parts.push(format!("ttft={t}ms"));
                }
                if let Some(a) = timing.first_answer_ms {
                    lat_parts.push(format!("ans={a}ms"));
                }
                if timing.decode_tok_s > 0.0 || timing.e2e_tok_s > 0.0 {
                    lat_parts.push(format!("{:.1} dec/{:.1} e2e tok/s", timing.decode_tok_s, timing.e2e_tok_s));
                }
                if let Some(oh) = timing.gateway_headers.x_litellm_overhead_duration_ms {
                    lat_parts.push(format!("gw_oh={oh:.1}ms"));
                }
                let lat_note = if lat_parts.is_empty() { String::new() } else { format!(" ({})", lat_parts.join(" ")) };
                let tools_note = if tool_count > 0 {
                    format!(" · {tool_count} tool{}", if tool_count == 1 { "" } else { "s" })
                } else {
                    String::new()
                };
                let _ = writeln!(
                    err,
                    "{cyan}[t{turn}]{reset} {dim}{secs:.2}s{lat_note} · in={in_tok} ({cache_note}) · out={out_tok} (reason={reason}){tools_note}{reset}",
                    secs = elapsed.as_secs_f64(),
                    in_tok = fmt_count(usage.prompt_tokens),
                    out_tok = fmt_count(usage.completion_tokens),
                    reason = fmt_count(usage.reasoning_tokens),
                );
                let _ = err.flush();
            }
        }
    }

    pub fn on_tool_start(&self, agent: &str, turn: u64, name: &str, raw_args: &str) {
        self.on_tool_start_with_id(agent, turn, None, name, raw_args);
    }

    pub fn on_tool_start_with_id(
        &self,
        agent: &str,
        turn: u64,
        call_id: Option<&str>,
        name: &str,
        raw_args: &str,
    ) {
        self.on_tool_start_scoped(agent, None, turn, call_id, name, raw_args);
    }

    pub fn on_tool_start_scoped(
        &self,
        agent: &str,
        run_id: Option<&str>,
        turn: u64,
        call_id: Option<&str>,
        name: &str,
        raw_args: &str,
    ) {
        let summary = summarize_tool_args(name, raw_args);
        self.emit_tui(TuiEvent::ToolStart {
            agent: agent.to_string(),
            run_id: run_id.map(str::to_string),
            turn,
            call_id: call_id.map(str::to_string),
            name: name.to_string(),
            summary: summary.clone(),
        });
        match self.mode {
            ViewMode::Quiet => {}
            ViewMode::EventsJsonl => self.emit_json(json!({
                "type": "tool_start",
                "ts_utc_ms": utc_ms(),
                "agent": agent,
                "turn": turn,
                "name": name,
                "summary": summary,
            })),
            ViewMode::Terminal { .. } => {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let mut err = std::io::stderr().lock();
                self.finish_inline_locked(&mut st, &mut err);
                let yellow = self.style("\x1b[33m");
                let dim = self.style("\x1b[2m");
                let reset = self.style("\x1b[0m");
                let prefix = if agent == "orchestrator" {
                    format!("  {yellow}⚙{reset} ")
                } else {
                    format!("    {dim}↳ [{agent} t{turn}]{reset} ")
                };
                let _ = writeln!(err, "{prefix}{summary}");
                let _ = err.flush();
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn on_tool_end(
        &self,
        agent: &str,
        turn: u64,
        name: &str,
        elapsed: Duration,
        ok: bool,
        output_bytes: usize,
        png: Option<(&str, u32, u32, &str)>,
        error_line: Option<&str>,
    ) {
        self.on_tool_end_with_diff(agent, turn, name, elapsed, ok, output_bytes, png, error_line, None);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn on_tool_end_with_diff(
        &self,
        agent: &str,
        turn: u64,
        name: &str,
        elapsed: Duration,
        ok: bool,
        output_bytes: usize,
        png: Option<(&str, u32, u32, &str)>,
        error_line: Option<&str>,
        diff: Option<String>,
    ) {
        self.on_tool_end_with_id(agent, turn, None, name, elapsed, ok, output_bytes, png, error_line, diff);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn on_tool_end_with_id(
        &self,
        agent: &str,
        turn: u64,
        call_id: Option<&str>,
        name: &str,
        elapsed: Duration,
        ok: bool,
        output_bytes: usize,
        png: Option<(&str, u32, u32, &str)>,
        error_line: Option<&str>,
        diff: Option<String>,
    ) {
        self.on_tool_end_scoped(agent, None, turn, call_id, name, elapsed, ok, output_bytes, png, error_line, diff);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn on_tool_end_scoped(
        &self,
        agent: &str,
        run_id: Option<&str>,
        turn: u64,
        call_id: Option<&str>,
        name: &str,
        elapsed: Duration,
        ok: bool,
        output_bytes: usize,
        png: Option<(&str, u32, u32, &str)>,
        error_line: Option<&str>,
        diff: Option<String>,
    ) {
        let png_summary = png.map(|(label, w, h, sha)| {
            let short = &sha[..sha.len().min(12)];
            format!("{label} ({w}×{h}, sha={short})")
        });
        self.emit_tui(TuiEvent::ToolEnd {
            agent: agent.to_string(),
            run_id: run_id.map(str::to_string),
            turn,
            call_id: call_id.map(str::to_string),
            name: name.to_string(),
            elapsed_ms: elapsed.as_millis() as u64,
            ok,
            output_bytes,
            diff,
            png_summary,
            error: error_line.map(str::to_string),
        });
        match self.mode {
            ViewMode::Quiet => {}
            ViewMode::EventsJsonl => self.emit_json(json!({
                "type": "tool_end",
                "ts_utc_ms": utc_ms(),
                "agent": agent,
                "turn": turn,
                "name": name,
                "wall_ms": elapsed.as_millis() as u64,
                "ok": ok,
                "output_bytes": output_bytes,
                "png": png.map(|(label, w, h, sha)| json!({ "label": label, "width": w, "height": h, "sha256": sha })),
                "error": error_line,
            })),
            ViewMode::Terminal { .. } => {
                if agent != "orchestrator" && ok && png.is_none() {
                    return;
                }
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let mut err = std::io::stderr().lock();
                self.finish_inline_locked(&mut st, &mut err);
                let green = self.style("\x1b[32m");
                let red = self.style("\x1b[31m");
                let magenta = self.style("\x1b[35m");
                let dim = self.style("\x1b[2m");
                let reset = self.style("\x1b[0m");
                let indent = if agent == "orchestrator" { "    " } else { "      " };
                let dur = fmt_duration(elapsed);
                if let Some((label, w, h, sha)) = png {
                    let short_sha = &sha[..sha.len().min(12)];
                    let _ = writeln!(
                        err,
                        "{indent}{magenta}🖼 PNG attached{reset} {label} ({w}×{h}, sha={short_sha}, {dur})"
                    );
                } else if ok {
                    let _ = writeln!(err, "{indent}{green}✓{reset} {dim}{name} ok ({}, {dur}){reset}", fmt_bytes(output_bytes));
                } else {
                    let msg = error_line.unwrap_or("failed");
                    let _ = writeln!(err, "{indent}{red}✗ {name} err ({dur}): {msg}{reset}");
                }
                let _ = err.flush();
            }
        }
    }

    pub fn on_subagent_start(&self, id: &str, role: &str) {
        self.on_subagent_start_scoped(id, None, None, role);
    }

    pub fn on_subagent_start_scoped(
        &self,
        id: &str,
        instance_id: Option<&str>,
        run_id: Option<&str>,
        role: &str,
    ) {
        self.emit_tui(TuiEvent::SubagentStart {
            id: id.to_string(),
            role: role.to_string(),
            instance_id: instance_id.map(str::to_string),
            run_id: run_id.map(str::to_string),
        });
        match self.mode {
            ViewMode::Quiet => {}
            ViewMode::EventsJsonl => self.emit_json(json!({
                "type": "subagent_start",
                "ts_utc_ms": utc_ms(),
                "id": id,
                "instance_id": instance_id,
                "role": role,
            })),
            ViewMode::Terminal { .. } => {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let mut err = std::io::stderr().lock();
                self.finish_inline_locked(&mut st, &mut err);
                let blue = self.style("\x1b[34m");
                let dim = self.style("\x1b[2m");
                let reset = self.style("\x1b[0m");
                let _ = writeln!(err, "    {blue}▸ subagent [{id}]{reset} {dim}({role}) started{reset}");
                let _ = err.flush();
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn on_subagent_progress(
        &self,
        id: &str,
        turn: u64,
        max_turns: u64,
        model: Option<&str>,
        effort: Option<&str>,
        ctx_pct: u8,
        active_tool: Option<&str>,
        handoff_pending: bool,
    ) {
        self.on_subagent_progress_scoped(
            id,
            None,
            None,
            turn,
            max_turns,
            model,
            effort,
            ctx_pct,
            active_tool,
            handoff_pending,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn on_subagent_progress_scoped(
        &self,
        id: &str,
        instance_id: Option<&str>,
        run_id: Option<&str>,
        turn: u64,
        max_turns: u64,
        model: Option<&str>,
        effort: Option<&str>,
        ctx_pct: u8,
        active_tool: Option<&str>,
        handoff_pending: bool,
    ) {
        self.emit_tui(TuiEvent::SubagentProgress {
            id: id.to_string(),
            instance_id: instance_id.map(str::to_string),
            run_id: run_id.map(str::to_string),
            turn,
            max_turns,
            model: model.map(str::to_string),
            effort: effort.map(str::to_string),
            ctx_pct: ctx_pct.min(100),
            active_tool: active_tool.map(str::to_string),
            handoff_pending,
        });
        if self.mode == ViewMode::EventsJsonl {
            self.emit_json(json!({
                "type": "subagent_progress",
                "ts_utc_ms": utc_ms(),
                "id": id,
                "instance_id": instance_id,
                "turn": turn,
                "max_turns": max_turns,
                "model": model,
                "effort": effort,
                "ctx_pct": ctx_pct.min(100),
                "active_tool": active_tool,
                "handoff_pending": handoff_pending,
            }));
        }
    }

    pub fn on_router_meta(
        &self,
        model: Option<&str>,
        effort: Option<&str>,
        escalated: bool,
        spin_loop_cut: bool,
    ) {
        self.emit_tui(TuiEvent::RouterMeta {
            model: model.map(str::to_string),
            effort: effort.map(str::to_string),
            escalated,
            spin_loop_cut,
        });
        if self.mode == ViewMode::EventsJsonl {
            self.emit_json(json!({
                "type": "router_meta",
                "ts_utc_ms": utc_ms(),
                "model": model,
                "effort": effort,
                "escalated": escalated,
                "spin_loop_cut": spin_loop_cut,
            }));
        }
    }

    pub fn on_subagent_end(&self, id: &str, ok: bool, turns: u64, elapsed: Duration, usage: &TokenUsage) {
        self.on_subagent_end_scoped(id, None, None, ok, turns, elapsed, usage);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn on_subagent_end_scoped(
        &self,
        id: &str,
        instance_id: Option<&str>,
        run_id: Option<&str>,
        ok: bool,
        turns: u64,
        elapsed: Duration,
        usage: &TokenUsage,
    ) {
        self.emit_tui(TuiEvent::SubagentEnd {
            id: id.to_string(),
            instance_id: instance_id.map(str::to_string),
            run_id: run_id.map(str::to_string),
            ok,
            turns,
            elapsed_ms: elapsed.as_millis() as u64,
            usage: usage.clone(),
        });
        match self.mode {
            ViewMode::Quiet => {}
            ViewMode::EventsJsonl => self.emit_json(json!({
                "type": "subagent_end",
                "ts_utc_ms": utc_ms(),
                "id": id,
                "instance_id": instance_id,
                "ok": ok,
                "turns": turns,
                "wall_ms": elapsed.as_millis() as u64,
                "usage": usage,
            })),
            ViewMode::Terminal { .. } => {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let mut err = std::io::stderr().lock();
                self.finish_inline_locked(&mut st, &mut err);
                let green = self.style("\x1b[32m");
                let red = self.style("\x1b[31m");
                let dim = self.style("\x1b[2m");
                let reset = self.style("\x1b[0m");
                let icon = if ok { format!("{green}✓{reset}") } else { format!("{red}✗{reset}") };
                let _ = writeln!(
                    err,
                    "    {icon} subagent [{id}] {dim}{turns} turn(s), {}, in={}, out={}{reset}",
                    fmt_duration(elapsed),
                    fmt_count(usage.prompt_tokens),
                    fmt_count(usage.completion_tokens),
                );
                let _ = err.flush();
            }
        }
    }

    pub fn on_visual_verifier(
        &self,
        turn: u64,
        decision: &str,
        rejects: u64,
        max_rejects: u32,
        reason: &str,
        truncated_attempts: &[crate::verifier::VerifierTruncatedAttempt],
    ) {
        self.emit_tui(TuiEvent::VisualVerifier {
            turn,
            decision: decision.to_string(),
            rejects,
            max_rejects,
            detail: truncate_single_line(reason, 180),
        });
        match self.mode {
            ViewMode::Quiet => {}
            ViewMode::EventsJsonl => self.emit_json(json!({
                "type": "visual_verifier",
                "ts_utc_ms": utc_ms(),
                "turn": turn,
                "decision": decision,
                "rejects": rejects,
                "max_rejects": max_rejects,
                "reason": reason,
                "truncated_attempts": truncated_attempts,
            })),
            ViewMode::Terminal { .. } => {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let mut err = std::io::stderr().lock();
                self.finish_inline_locked(&mut st, &mut err);
                let green = self.style("\x1b[1;32m");
                let yellow = self.style("\x1b[1;33m");
                let red = self.style("\x1b[1;31m");
                let dim = self.style("\x1b[2m");
                let reset = self.style("\x1b[0m");
                let snip = truncate_single_line(reason, 160);
                match decision {
                    "approve" => {
                        let _ = writeln!(err, "  {green}✓ visual verifier approved{reset} {dim}(turn {turn}): {snip}{reset}");
                    }
                    "reject" => {
                        let _ = writeln!(
                            err,
                            "  {red}✗ visual verifier rejected{reset} {dim}(turn {turn}, reject {rejects}/{max_rejects}): {snip}{reset}"
                        );
                    }
                    _ => {
                        let _ = writeln!(
                            err,
                            "  {yellow}⚠ visual verifier {decision}{reset} {dim}(turn {turn}): {snip}{reset}"
                        );
                    }
                }
                let _ = err.flush();
            }
        }
    }

    pub fn on_visual_qc(&self, turn: u64, passed: bool, attempt: u32, max_attempts: u32, detail: &str) {
        self.emit_tui(TuiEvent::VisualQc {
            turn,
            passed,
            attempt,
            max_attempts,
            detail: detail.to_string(),
        });
        match self.mode {
            ViewMode::Quiet => {}
            ViewMode::EventsJsonl => self.emit_json(json!({
                "type": "visual_qc",
                "ts_utc_ms": utc_ms(),
                "turn": turn,
                "passed": passed,
                "attempt": attempt,
                "max_attempts": max_attempts,
                "detail": detail,
            })),
            ViewMode::Terminal { .. } => {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let mut err = std::io::stderr().lock();
                self.finish_inline_locked(&mut st, &mut err);
                let green = self.style("\x1b[1;32m");
                let yellow = self.style("\x1b[1;33m");
                let reset = self.style("\x1b[0m");
                if passed {
                    let _ = writeln!(err, "  {green}👁 visual-qc PASSED{reset}: {detail}");
                } else {
                    let _ = writeln!(err, "  {yellow}👁 visual-qc nudge [{attempt}/{max_attempts}]{reset}: {detail}");
                }
                let _ = err.flush();
            }
        }
    }

    pub fn on_compaction_started(&self, agent: &str, reason: &str) {
        if agent == "orchestrator" {
            self.emit_tui(TuiEvent::CompactionStarted {
                compaction_id: None,
                reason: reason.to_string(),
            });
        }
    }

    pub fn on_compaction_finished(&self, agent: &str) {
        if agent == "orchestrator" {
            self.emit_tui(TuiEvent::CompactionFinished { compaction_id: None });
        }
    }

    pub fn on_steering_accepted(&self, preview: &str) {
        self.emit_tui(TuiEvent::SteeringAccepted {
            preview: preview.to_string(),
        });
    }

    pub fn on_compaction(&self, agent: &str, turn: u64, stage: &str, before_tokens: u64, after_tokens: u64, reason: &str) {
        if agent == "orchestrator" {
            self.emit_tui(TuiEvent::Compaction {
                compaction_id: None,
                stage: stage.to_string(),
                before_tokens,
                after_tokens,
                reason: reason.to_string(),
            });
        }
        match self.mode {
            ViewMode::Quiet => {}
            ViewMode::EventsJsonl => self.emit_json(json!({
                "type": "compaction",
                "ts_utc_ms": utc_ms(),
                "agent": agent,
                "turn": turn,
                "stage": stage,
                "before_tokens": before_tokens,
                "after_tokens": after_tokens,
                "reason": reason,
            })),
            ViewMode::Terminal { .. } => {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let mut err = std::io::stderr().lock();
                self.finish_inline_locked(&mut st, &mut err);
                let yellow = self.style("\x1b[1;33m");
                let dim = self.style("\x1b[2m");
                let reset = self.style("\x1b[0m");
                let _ = writeln!(
                    err,
                    "  {yellow}⚡ context compacted ({stage}){reset}: {} → {} est tokens {dim}({reason}){reset}",
                    fmt_count(before_tokens),
                    fmt_count(after_tokens)
                );
                let _ = err.flush();
            }
        }
    }

    pub fn on_run_end(&self, report: &RunReport) {
        match self.mode {
            ViewMode::EventsJsonl => self.emit_json(json!({
                "type": "run_end",
                "ts_utc_ms": utc_ms(),
                "report": report,
            })),
            ViewMode::Quiet | ViewMode::Terminal { .. } => {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let mut err = std::io::stderr().lock();
                self.finish_inline_locked(&mut st, &mut err);
                let bold = self.style("\x1b[1m");
                let green = self.style("\x1b[32m");
                let reset = self.style("\x1b[0m");
                let ttft_s = report.ttft_ms.map(|v| format!("{v}ms")).unwrap_or_else(|| "-".into());
                let ans_s = report.first_answer_ms.map(|v| format!("{v}ms")).unwrap_or_else(|| "-".into());
                let mut gw_s = String::new();
                if let Some(oh) = report.gateway_headers.x_litellm_overhead_duration_ms {
                    gw_s.push_str(&format!(" litellm_oh={oh:.1}ms"));
                }
                if let Some(dur) = report.gateway_headers.x_litellm_response_duration_ms {
                    gw_s.push_str(&format!(" litellm_dur={dur:.1}ms"));
                }
                if let Some(gw) = &report.gateway_headers.x_litellm_gateway {
                    if gw.contains(char::is_whitespace) {
                        gw_s.push_str(&format!(" gw=\"{gw}\""));
                    } else {
                        gw_s.push_str(&format!(" gw={gw}"));
                    }
                }
                let cached_s = if report.usage.cached_tokens_reported {
                    report.usage.cached_tokens.to_string()
                } else {
                    "n/a".to_string()
                };
                let verifier_s = if report.verifier_calls > 0
                    || report.status == "verifier_rejected"
                    || (report.verifier_status != "not_run" && report.verifier_status != "disabled")
                {
                    format!(
                        " verifier={}({}/{})",
                        report.verifier_status, report.verifier_rejects, report.verifier_calls
                    )
                } else {
                    String::new()
                };
                let _ = writeln!(
                    err,
                    "{bold}{green}■ alex{reset}: status={} turns={} wall_ms={} ttft={} ans={} dec={:.1}t/s e2e={:.1}t/s{gw_s} tokens(in={},cached={},out={},reason={}) tools={} subagents={} pngs={}{verifier_s} session={}",
                    report.status,
                    report.turns,
                    report.wall_ms,
                    ttft_s,
                    ans_s,
                    report.decode_tok_s,
                    report.e2e_tok_s,
                    report.usage.uncached_input(),
                    cached_s,
                    report.usage.completion_tokens,
                    report.usage.reasoning_tokens,
                    report.orchestration.tool_calls_total,
                    report.orchestration.subagents_spawned,
                    report.pngs_inspected,
                    report.session_log
                );
                if (report.status == "verifier_rejected"
                    || report.verifier_status == "rejected"
                    || report.verifier_status == "unverified"
                    || report.verifier_status == "skipped_low_headroom")
                    && let Some(reason) = report.verifier_last_reason.as_deref()
                    && !reason.trim().is_empty()
                {
                    let _ = writeln!(
                        err,
                        "  verifier_reason: {}",
                        truncate_single_line(reason, 240)
                    );
                }
                let _ = err.flush();
            }
        }
    }
}

/// Produce a crisp 1-line human summary for a tool call without dumping megabytes to the terminal.
pub fn summarize_tool_args(name: &str, raw_args: &str) -> String {
    let Ok(v) = serde_json::from_str::<Value>(raw_args) else {
        return format!("{name}({})", truncate_single_line(raw_args, 80));
    };
    let get_str = |keys: &[&str]| keys.iter().find_map(|k| v.get(*k).and_then(Value::as_str));
    match name {
        "read" => {
            let p = get_str(&["path", "file_path"]).unwrap_or("?");
            match (v.get("offset").and_then(Value::as_u64), v.get("limit").and_then(Value::as_u64)) {
                (Some(o), Some(l)) => format!("read({p}, L{o}+{})", l),
                (Some(o), None) => format!("read({p}, L{o}..)"),
                _ => format!("read({p})"),
            }
        }
        "write" => {
            let p = get_str(&["path", "file_path"]).unwrap_or("?");
            let n = v.get("content").and_then(Value::as_str).map(str::len).unwrap_or(0);
            format!("write({p}, {})", fmt_bytes(n))
        }
        "edit" => {
            let p = get_str(&["path", "file_path"]).unwrap_or("?");
            format!("edit({p})")
        }
        "bash" => {
            let cmd = get_str(&["command", "cmd"]).unwrap_or("?");
            format!("bash(\"{}\")", truncate_single_line(cmd, 90))
        }
        "grep" => {
            let pat = get_str(&["pattern"]).unwrap_or("?");
            let p = get_str(&["path"]).unwrap_or(".");
            format!("grep(\"{}\", {p})", truncate_single_line(pat, 50))
        }
        "glob" => {
            let pat = get_str(&["pattern"]).unwrap_or("*");
            let p = get_str(&["path"]).unwrap_or(".");
            format!("glob(\"{pat}\", {p})")
        }
        "view_image" => {
            let p = get_str(&["path", "file_path", "image_path"]).unwrap_or("?");
            format!("view_image({p})")
        }
        "task" | "spawn_agent" => {
            if let Some(wf) = v.get("workflow").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                return format!("{name}(workflow={wf})");
            }
            let ids: Vec<String> = v
                .get("tasks")
                .and_then(Value::as_array)
                .filter(|arr| !arr.is_empty())
                .map(|arr| {
                    arr.iter()
                        .enumerate()
                        .map(|(i, t)| t.get("id").and_then(Value::as_str).map(str::to_string).unwrap_or_else(|| format!("t{}", i + 1)))
                        .collect()
                })
                .unwrap_or_else(|| {
                    if v.get("objective").or_else(|| v.get("prompt")).and_then(Value::as_str).is_some() {
                        vec![
                            v.get("id")
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .unwrap_or("task-1")
                                .to_string(),
                        ]
                    } else {
                        Vec::new()
                    }
                });
            format!("{name} ×{} [{}]", ids.len(), ids.join(", "))
        }
        _ => format!("{name}({})", truncate_single_line(raw_args, 80)),
    }
}

pub fn first_error_line(output: &str) -> String {
    let first = output.lines().find(|l| !l.trim().is_empty()).unwrap_or("error").trim();
    truncate_single_line(first, 110)
}

fn truncate_single_line(s: &str, max_chars: usize) -> String {
    let flat: String = s.chars().map(|c| if c == '\n' || c == '\r' || c == '\t' { ' ' } else { c }).collect();
    let trimmed = flat.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        let head: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
        format!("{head}…")
    }
}

fn fmt_count(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{:.1}M", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{:.1}k", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

fn fmt_bytes(n: usize) -> String {
    if n >= 1024 * 1024 {
        format!("{:.1} MB", n as f64 / (1024.0 * 1024.0))
    } else if n >= 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else {
        format!("{n} B")
    }
}

fn fmt_duration(d: Duration) -> String {
    let ms = d.as_millis();
    if ms >= 1000 {
        format!("{:.1}s", d.as_secs_f64())
    } else {
        format!("{ms}ms")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarizes_coding_and_swarm_tools_compactly() {
        assert_eq!(summarize_tool_args("read", r#"{"path":"src/scene.js","offset":10,"limit":80}"#), "read(src/scene.js, L10+80)");
        assert_eq!(summarize_tool_args("view_image", r#"{"path":"shots/t05.png"}"#), "view_image(shots/t05.png)");
        assert_eq!(
            summarize_tool_args("task", r#"{"tasks":[{"id":"sky","objective":"a"},{"id":"rain","objective":"b"}]}"#),
            "task ×2 [sky, rain]"
        );
        assert_eq!(
            summarize_tool_args("spawn_agent", r#"{"tasks":[{"id":"sky","prompt":"a"},{"id":"rain","prompt":"b"}]}"#),
            "spawn_agent ×2 [sky, rain]"
        );
        assert_eq!(
            summarize_tool_args("bash", r#"{"command":"realism-bench shot --t 0.5\necho done"}"#),
            "bash(\"realism-bench shot --t 0.5 echo done\")"
        );
    }
}
