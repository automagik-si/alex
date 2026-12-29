//! Pure deterministic state machine for the Alex Codex-grade inline TUI.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use alex_agentd::alex_llm::{
    ThinkingLevel, TokenUsage, TurnTiming, WORKER_HARD_CONTEXT_WINDOW, validate_fast_mode_for_model,
};
use crossterm::event::{Event as TermEvent, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};

use crate::color::{accent_cyan, accent_violet, muted_gray, surface_bg};
use crate::composer::{Composer, ComposerPopupTrigger, extract_file_mentions};
use crate::diff_render::render_diff_lines;
use crate::file_search::{FileMatch, WorkspaceFileIndex};
use crate::markdown::render_markdown;
use crate::picker::{ModalPicker, ModelChoice, PickerKind, canonical_alex_models};
use crate::reflow::TranscriptReflowState;
use crate::slash::{SlashCommand, SlashKind, filter_slash_commands, parse_slash_line};
use crate::streaming::StreamController;

/// Configuration passed into `run_tui`.
#[derive(Debug, Clone)]
pub struct TuiConfig {
    pub workspace: PathBuf,
    pub personal: bool,
    pub model: String,
    pub fast: bool,
    pub thinking: ThinkingLevel,
    pub base_url: String,
    pub context_window: u32,
    pub tools_enabled: bool,
    pub subagents_enabled: bool,
    pub visual_qc: bool,
    pub session_log_path: Option<PathBuf>,
    pub models: Vec<ModelChoice>,
    pub version: String,
    /// Optional conversation column cap for ultrawide monitors (adopted from `codex-rs` #65216).
    pub max_conversation_width: Option<u16>,
}

impl TuiConfig {
    pub fn with_defaults(workspace: PathBuf, model: String, thinking: ThinkingLevel, base_url: String) -> Self {
        Self {
            workspace,
            personal: false,
            model,
            fast: false,
            thinking,
            base_url,
            context_window: 131_072,
            tools_enabled: true,
            subagents_enabled: true,
            visual_qc: false,
            session_log_path: None,
            models: canonical_alex_models(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            max_conversation_width: None,
        }
    }
}

/// Commands sent from the TUI to the Alex harness runner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TuiCommand {
    RefreshPersonal,
    Submit { text: String, file_mentions: Vec<String> },
    /// User steering message submitted during automatic mid-turn compaction (`codex-rs` #66531)
    /// to be injected right after compaction before the next model call.
    Steer { text: String, file_mentions: Vec<String> },
    Cancel,
    SetModel(String),
    SetFast(bool),
    SetThinking(ThinkingLevel),
    Compact { compaction_id: u64 },
    Clear,
    SetTools(bool),
    Diff,
}

/// Live events pushed from the Alex harness runner into the TUI.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum TuiEvent {
    PersonalHistory { user: bool, text: String },
    TurnStart {
        agent: String,
        turn: u64,
    },
    ReasoningDelta {
        agent: String,
        turn: u64,
        delta: String,
    },
    ContentDelta {
        agent: String,
        turn: u64,
        delta: String,
    },
    TurnEnd {
        agent: String,
        turn: u64,
        elapsed_ms: u64,
        usage: TokenUsage,
        timing: TurnTiming,
        tool_count: usize,
        finish_reason: Option<String>,
    },
    ToolStart {
        agent: String,
        run_id: Option<String>,
        turn: u64,
        call_id: Option<String>,
        name: String,
        summary: String,
    },
    ToolEnd {
        agent: String,
        run_id: Option<String>,
        turn: u64,
        call_id: Option<String>,
        name: String,
        elapsed_ms: u64,
        ok: bool,
        output_bytes: usize,
        diff: Option<String>,
        png_summary: Option<String>,
        error: Option<String>,
    },
    SubagentStart {
        id: String,
        role: String,
        instance_id: Option<String>,
        run_id: Option<String>,
    },
    /// Live per-worker composite telemetry update (model/effort, turn progress, context fill %,
    /// active tool, and >=85% auto-handoff indicator).
    SubagentProgress {
        id: String,
        instance_id: Option<String>,
        run_id: Option<String>,
        turn: u64,
        max_turns: u64,
        model: Option<String>,
        effort: Option<String>,
        ctx_pct: u8,
        active_tool: Option<String>,
        handoff_pending: bool,
    },
    SubagentEnd {
        id: String,
        instance_id: Option<String>,
        run_id: Option<String>,
        ok: bool,
        turns: u64,
        elapsed_ms: u64,
        usage: TokenUsage,
    },
    /// Scopes all worker/turn events of an interactive submission so late events from a
    /// cancelled run can never bleed into the next run.
    RunStart {
        run_id: String,
    },
    /// Router / Mixture-of-Models per-turn metadata (effort tier, escalation, spin-loop cut).
    RouterMeta {
        model: Option<String>,
        effort: Option<String>,
        escalated: bool,
        spin_loop_cut: bool,
    },
    CompactionStarted {
        compaction_id: Option<u64>,
        reason: String,
    },
    Compaction {
        compaction_id: Option<u64>,
        stage: String,
        before_tokens: u64,
        after_tokens: u64,
        reason: String,
    },
    /// Signals that compaction ended without reducing tokens (no-op) so `compacting` never wedges.
    CompactionFinished {
        compaction_id: Option<u64>,
    },
    /// Scoped cancellation of a specific manual compaction so a late cancel from compaction A
    /// never clears compaction B's state or steering queue.
    CompactionCancelled {
        compaction_id: u64,
    },
    /// Scoped error for a specific manual compaction.
    CompactionError {
        compaction_id: u64,
        error: String,
    },
    /// Emitted when automatic mid-turn steering was actually drained into `messages` before the next model call.
    SteeringAccepted {
        preview: String,
    },
    /// Emitted when automatic mid-turn steering could not be accepted (queue full or turn already ended),
    /// restoring the unsent text to the composer so user input is never silently dropped.
    SteeringRejected {
        text: String,
        reason: String,
    },
    DiffOutput {
        summary: String,
        diff: String,
    },
    VisualQc {
        turn: u64,
        passed: bool,
        attempt: u32,
        max_attempts: u32,
        detail: String,
    },
    VisualVerifier {
        turn: u64,
        decision: String,
        rejects: u64,
        max_rejects: u32,
        detail: String,
    },
    RunComplete {
        turns: u64,
        wall_ms: u64,
    },
    RunCancelled,
    RunError(String),
    SystemNotice(String),
    FastModeSync(bool),
    /// User message originating from another connected surface (Web UI, API, another TUI) or replayed from snapshot.
    RemoteUserMessage {
        source: Option<String>,
        text: String,
    },
    /// Completed assistant message replayed from a canonical session snapshot on connect.
    HistoryAssistant {
        text: String,
        status: Option<String>,
    },
    /// Canonical session reset (`/new`) broadcast from this or another surface.
    SessionReset {
        notice: Option<String>,
    },
    /// Attached canonical session was revoked (`401` / `session.revoked`); print notice and exit cleanly.
    SessionRevoked(String),
}

#[derive(Debug, Clone)]
pub struct ActiveTool {
    pub agent: String,
    pub call_id: Option<String>,
    pub name: String,
    pub summary: String,
    pub started_at: Instant,
}

pub const MAX_WORKER_LANE_RECORDS: usize = 16;
pub const MAX_WORKER_LANE_LINES: usize = 120;
pub const MAX_WORKER_LANE_LINE_CHARS: usize = 240;
pub const MAX_WORKER_LANE_LABEL_CHARS: usize = 64;
pub const MAX_QUEUED_STEERING: usize = 4;

fn bound_label(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.chars().count() <= MAX_WORKER_LANE_LABEL_CHARS {
        trimmed.to_string()
    } else {
        let mut s: String = trimmed.chars().take(MAX_WORKER_LANE_LABEL_CHARS - 1).collect();
        s.push('…');
        s
    }
}

/// Bounded per-worker live stream record for `Ctrl+]` / `/lanes` focus inspection.
#[derive(Debug, Clone)]
pub struct WorkerLaneRecord {
    pub key: String,
    pub id: String,
    pub role: String,
    pub model: Option<String>,
    pub effort: Option<String>,
    pub active: bool,
    pub ok: Option<bool>,
    pub turn: u64,
    pub max_turns: u64,
    pub ctx_pct: u8,
    pub lines: VecDeque<String>,
    pub partial_line: String,
}

impl WorkerLaneRecord {
    pub fn push_line(&mut self, raw: impl AsRef<str>) {
        let mut s: String = raw
            .as_ref()
            .replace('\r', "")
            .chars()
            .take(MAX_WORKER_LANE_LINE_CHARS)
            .collect();
        if raw.as_ref().chars().count() > MAX_WORKER_LANE_LINE_CHARS {
            s.push('…');
        }
        if self.lines.len() >= MAX_WORKER_LANE_LINES {
            self.lines.pop_front();
        }
        self.lines.push_back(s);
    }

    pub fn push_delta(&mut self, delta: &str) {
        for ch in delta.chars() {
            if ch == '\r' {
                continue;
            }
            if ch == '\n' {
                let line = std::mem::take(&mut self.partial_line);
                if !line.trim().is_empty() {
                    self.push_line(line);
                }
            } else if self.partial_line.chars().count() < MAX_WORKER_LANE_LINE_CHARS {
                self.partial_line.push(ch);
            }
        }
    }

    pub fn flush_partial(&mut self) {
        if !self.partial_line.trim().is_empty() {
            let line = std::mem::take(&mut self.partial_line);
            self.push_line(line);
        } else {
            self.partial_line.clear();
        }
    }

    pub fn visible_tail_lines(&self, limit: usize) -> Vec<&str> {
        let has_partial = !self.partial_line.trim().is_empty();
        let take_committed = if has_partial { limit.saturating_sub(1) } else { limit };
        let skip = self.lines.len().saturating_sub(take_committed);
        let mut out: Vec<&str> = self.lines.iter().skip(skip).map(String::as_str).collect();
        if has_partial && out.len() < limit {
            out.push(self.partial_line.as_str());
        }
        out
    }
}

#[derive(Debug, Clone)]
pub struct ActiveSubagent {
    pub id: String,
    pub instance_id: Option<String>,
    pub run_id: Option<String>,
    pub role: String,
    pub model: Option<String>,
    pub effort: Option<String>,
    pub turn: u64,
    pub max_turns: u64,
    pub ctx_pct: u8,
    pub active_tool: Option<String>,
    pub active_tools: Vec<(Option<String>, String, String)>,
    pub handoff_pending: bool,
    pub started_explicitly: bool,
    pub started_at: Instant,
}

#[derive(Debug, Clone, Default)]
pub struct TelemetryMetrics {
    pub turns: u64,
    pub last_ttft_ms: Option<u64>,
    pub last_decode_tok_s: f64,
    pub last_e2e_tok_s: f64,
    pub last_prompt_tokens: u64,
    pub last_cached_tokens: u64,
    pub last_cached_tokens_reported: bool,
    pub total_prompt_tokens: u64,
    pub total_completion_tokens: u64,
    pub total_reasoning_tokens: u64,
    pub context_window: u32,
    pub active_router_model: Option<String>,
    pub active_router_effort: Option<String>,
    pub router_escalated: bool,
    pub router_spin_cut: bool,
    pub workers_completed: u64,
    pub verifier_approves: u64,
    pub verifier_rejects: u64,
}

impl TelemetryMetrics {
    pub fn kv_cache_pct(&self) -> Option<f64> {
        if self.last_prompt_tokens == 0 || !self.last_cached_tokens_reported {
            return None;
        }
        Some((self.last_cached_tokens as f64 / self.last_prompt_tokens as f64) * 100.0)
    }

    pub fn context_pct(&self) -> f64 {
        if self.context_window == 0 {
            return 0.0;
        }
        ((self.last_prompt_tokens as f64 / self.context_window as f64) * 100.0).min(100.0)
    }
}

/// Active inline autocomplete popup list.
#[derive(Debug, Clone)]
pub enum ActivePopup {
    Slash {
        items: Vec<&'static SlashCommand>,
        start_byte: usize,
        end_byte: usize,
    },
    File {
        items: Vec<FileMatch>,
        start_byte: usize,
        end_byte: usize,
    },
}

/// Pure UI state machine for Alex TUI.
pub struct TuiApp {
    pub config: TuiConfig,
    pub composer: Composer,
    pub file_index: WorkspaceFileIndex,
    pub popup: Option<ActivePopup>,
    pub popup_selected: usize,
    pub modal: Option<ModalPicker>,

    pub busy: bool,
    /// How the last run ended (drives the Herdr `done` / `error` report).
    pub last_run_outcome: Option<crate::herdr_status::RunOutcome>,
    pub active_run_id: Option<String>,
    pub active_turn: u64,
    pub active_phase: String,
    pub turn_started_at: Option<Instant>,
    pub active_reasoning: String,
    pub reasoning_expanded: bool,
    pub lanes_expanded: bool,
    pub stream: StreamController,
    pub active_tools: Vec<ActiveTool>,
    pub active_subagents: Vec<ActiveSubagent>,
    pub worker_lanes: Vec<WorkerLaneRecord>,
    pub focused_lane: Option<String>,
    pub compacting: bool,
    pub compaction_seq: u64,
    pub active_compaction_id: Option<u64>,
    pub queued_steering: VecDeque<(String, Vec<String>)>,
    pub telemetry: TelemetryMetrics,

    /// Completed history lines queued for `terminal.insert_before(...)` native scrollback.
    pub pending_scrollback: Vec<Line<'static>>,
    /// Commands queued to send to the harness runner.
    pub outgoing_commands: Vec<TuiCommand>,
    pub status_flash: Option<(String, Instant)>,
    pub last_idle_ctrl_c: Option<Instant>,
    pub quit: bool,
    pub viewport_width: usize,
    pub reflow: TranscriptReflowState,
}

impl TuiApp {
    pub fn new(config: TuiConfig, file_index: WorkspaceFileIndex) -> Self {
        let mut telemetry = TelemetryMetrics {
            context_window: config.context_window,
            ..TelemetryMetrics::default()
        };
        if let Some(m) = config.models.iter().find(|m| m.id == config.model) {
            telemetry.context_window = m.context_window;
        }
        let reflow = TranscriptReflowState::new(100, config.max_conversation_width);
        let init_width = reflow.effective_width();
        let mut app = Self {
            config,
            composer: Composer::new(),
            file_index,
            popup: None,
            popup_selected: 0,
            modal: None,
            busy: false,
            last_run_outcome: None,
            active_run_id: None,
            active_turn: 0,
            active_phase: "Idle".into(),
            turn_started_at: None,
            active_reasoning: String::new(),
            reasoning_expanded: false,
            lanes_expanded: true,
            stream: StreamController::new(),
            active_tools: Vec::new(),
            active_subagents: Vec::new(),
            worker_lanes: Vec::new(),
            focused_lane: None,
            compacting: false,
            compaction_seq: 0,
            active_compaction_id: None,
            queued_steering: VecDeque::new(),
            telemetry,
            pending_scrollback: Vec::new(),
            outgoing_commands: Vec::new(),
            status_flash: None,
            last_idle_ctrl_c: None,
            quit: false,
            viewport_width: init_width,
            reflow,
        };
        app.push_welcome_banner();
        app
    }

    fn push_welcome_banner(&mut self) {
        if self.config.personal {
            self.pending_scrollback.push(Line::from(vec![
                Span::styled("  Alex  ", Style::default().fg(accent_cyan()).add_modifier(Modifier::BOLD)),
                Span::styled("Personal conversation", Style::default().fg(accent_violet())),
            ]));
            self.pending_scrollback.push(Line::default());
            return;
        }
        let cyan = accent_cyan();
        let violet = accent_violet();
        let muted = muted_gray();
        self.pending_scrollback.push(Line::from(vec![
            Span::styled("›_ ", Style::default().fg(cyan).add_modifier(Modifier::BOLD)),
            Span::styled("Alex ", Style::default().add_modifier(Modifier::BOLD)),
            Span::styled(format!("v{}  ", self.config.version), Style::default().fg(muted)),
            Span::styled(self.config.model.clone(), Style::default().fg(violet).add_modifier(Modifier::BOLD)),
            Span::styled(format!(" ({})", self.config.thinking.as_str()), Style::default().fg(muted)),
            Span::styled("  ·  ", Style::default().fg(muted)),
            Span::styled(shorten_home(&self.config.workspace), Style::default().fg(muted)),
        ]));
        self.pending_scrollback.push(Line::default());
    }

    /// Drain smoothly paced lines from Codex's `AdaptiveChunkingPolicy` into scrollback and
    /// commit any debounced resize reflow once its 75ms window elapses.
    pub fn on_commit_tick(&mut self) {
        let now = Instant::now();
        if let Some(w) = self.reflow.poll_ready(now) {
            self.viewport_width = w;
        }
        if self.stream.has_queued() {
            let drained = self.stream.on_commit_tick(now);
            self.pending_scrollback.extend(drained);
        }
    }

    /// Immediately apply a terminal width (used on startup and deterministic test renders).
    pub fn set_width(&mut self, width: u16) {
        let now = Instant::now();
        self.reflow.observe_width(width, now);
        let _ = self.reflow.flush_now();
        self.viewport_width = self.reflow.effective_width();
    }

    /// Record a live terminal resize through the 75ms debounced reflow state machine.
    pub fn observe_width(&mut self, width: u16) {
        let now = Instant::now();
        self.reflow.observe_width(width, now);
        if let Some(w) = self.reflow.poll_ready(now) {
            self.viewport_width = w;
        }
    }

    pub fn poll_reflow(&mut self) -> Option<usize> {
        let w = self.reflow.poll_ready(Instant::now())?;
        self.viewport_width = w;
        Some(w)
    }

    pub fn flash(&mut self, msg: impl Into<String>) {
        self.status_flash = Some((msg.into(), Instant::now()));
    }

    pub fn active_flash(&self) -> Option<&str> {
        self.status_flash.as_ref().and_then(|(msg, ts)| {
            (ts.elapsed() < Duration::from_secs(4)).then_some(msg.as_str())
        })
    }

    /// Handle a terminal event (key press, bracketed paste, resize).
    pub fn handle_term_event(&mut self, ev: TermEvent) {
        match ev {
            TermEvent::Resize(w, _) => self.observe_width(w),
            TermEvent::Paste(text) => {
                if self.modal.is_none() {
                    self.composer.insert_str(&text);
                    self.refresh_popup();
                }
            }
            TermEvent::Key(key) if key.kind == KeyEventKind::Press || key.kind == KeyEventKind::Repeat => {
                self.handle_key(key);
            }
            _ => {}
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);

        if self.config.personal && ctrl && matches!(key.code, KeyCode::Char('r' | 'R')) {
            if !self.busy {
                self.outgoing_commands.push(TuiCommand::RefreshPersonal);
                self.flash("Refreshing conversation…");
            }
            return;
        }

        // Global: Ctrl+T toggles live reasoning_content drawer anytime.
        if ctrl && matches!(key.code, KeyCode::Char('t') | KeyCode::Char('T')) {
            self.reasoning_expanded = !self.reasoning_expanded;
            self.flash(if self.reasoning_expanded {
                "Reasoning drawer expanded (Ctrl+T to collapse)"
            } else {
                "Reasoning drawer collapsed (Ctrl+T to expand)"
            });
            return;
        }

        // Global: Ctrl+O toggles compact vs expanded parallel worker-lane inspector.
        if ctrl && matches!(key.code, KeyCode::Char('o') | KeyCode::Char('O')) {
            self.lanes_expanded = !self.lanes_expanded;
            self.flash(if self.lanes_expanded {
                "Worker lanes expanded (Ctrl+O to compact)"
            } else {
                "Worker lanes compacted (Ctrl+O to expand)"
            });
            return;
        }

        // Global: Ctrl+] cycles focus between Orchestrator and recorded worker lanes without
        // disturbing the composer draft text or cursor position. Crossterm 0.29 decodes raw
        // Unix `0x1d` (Ctrl+]) as `Ctrl+5` on legacy terminals and `Ctrl+]` under Kitty protocol.
        if ctrl && matches!(key.code, KeyCode::Char(']') | KeyCode::Char('5')) {
            self.cycle_focused_lane();
            return;
        }

        // Global: Ctrl+C cancels active turn or compaction, closes modal, clears composer, or quits on double-press.
        if ctrl && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C')) {
            if self.modal.is_some() {
                self.modal = None;
                return;
            }
            if self.busy || self.compacting {
                let was_only_compacting = !self.busy && self.compacting;
                self.compacting = false;
                self.active_compaction_id = None;
                self.queued_steering.clear();
                self.outgoing_commands.push(TuiCommand::Cancel);
                self.active_phase = "Cancelling…".into();
                self.flash(if was_only_compacting {
                    "Cancelling compaction…"
                } else {
                    "Cancelling active turn…"
                });
                return;
            }
            if !self.composer.is_empty() {
                self.composer.clear();
                self.popup = None;
                self.flash("Cleared input (press Ctrl+C again to exit)");
                self.last_idle_ctrl_c = Some(Instant::now());
                return;
            }
            if let Some(prev) = self.last_idle_ctrl_c
                && prev.elapsed() < Duration::from_secs(2)
            {
                self.quit = true;
                return;
            }
            self.last_idle_ctrl_c = Some(Instant::now());
            self.flash("Press Ctrl+C again (or Ctrl+D / /quit) to exit");
            return;
        }

        // Ctrl+D on empty idle composer exits cleanly.
        if ctrl
            && matches!(key.code, KeyCode::Char('d') | KeyCode::Char('D'))
            && !self.busy
            && !self.compacting
            && self.composer.is_empty()
        {
            self.quit = true;
            return;
        }

        // Modal picker captures all remaining keys when open.
        if self.modal.is_some() {
            self.handle_modal_key(key);
            return;
        }

        // Escape: close popup, or cancel active turn / manual compaction.
        if key.code == KeyCode::Esc {
            if self.popup.is_some() {
                self.popup = None;
                self.popup_selected = 0;
            } else if self.busy || self.compacting {
                let was_only_compacting = !self.busy && self.compacting;
                self.compacting = false;
                self.active_compaction_id = None;
                self.queued_steering.clear();
                self.outgoing_commands.push(TuiCommand::Cancel);
                self.active_phase = "Cancelling…".into();
                self.flash(if was_only_compacting {
                    "Cancelling compaction…"
                } else {
                    "Cancelling active turn…"
                });
            }
            return;
        }

        // Inline autocomplete popup navigation (`@file` or `/slash`).
        if self.popup.is_some() {
            match key.code {
                KeyCode::Up => {
                    let len = self.popup_len();
                    if len > 0 {
                        self.popup_selected = if self.popup_selected == 0 { len - 1 } else { self.popup_selected - 1 };
                    }
                    return;
                }
                KeyCode::Down => {
                    let len = self.popup_len();
                    if len > 0 {
                        self.popup_selected = (self.popup_selected + 1) % len;
                    }
                    return;
                }
                KeyCode::Tab => {
                    self.accept_popup_selection(false);
                    return;
                }
                KeyCode::Enter if key.modifiers.is_empty() => {
                    self.accept_popup_selection(true);
                    return;
                }
                _ => {}
            }
        }

        // Plain Enter submits prompt or slash command.
        if key.code == KeyCode::Enter && key.modifiers.is_empty() {
            self.submit_composer();
            return;
        }

        if self.composer.handle_key(key) {
            self.last_idle_ctrl_c = None;
            self.refresh_popup();
        }
    }

    fn handle_modal_key(&mut self, key: KeyEvent) {
        let Some(modal) = self.modal.as_mut() else { return };
        match key.code {
            KeyCode::Esc => {
                self.modal = None;
            }
            KeyCode::Up => modal.move_up(),
            KeyCode::Down => modal.move_down(),
            KeyCode::Backspace => modal.pop_filter_char(),
            KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                modal.push_filter_char(c);
            }
            KeyCode::Enter => {
                let kind = modal.kind;
                let chosen = modal.chosen_value();
                self.modal = None;
                if let Some(val) = chosen {
                    match kind {
                        PickerKind::Model => self.apply_model_switch(&val),
                        PickerKind::Thinking => self.apply_thinking_switch(&val),
                    }
                }
            }
            _ => {}
        }
    }

    fn popup_len(&self) -> usize {
        match &self.popup {
            Some(ActivePopup::Slash { items, .. }) => items.len(),
            Some(ActivePopup::File { items, .. }) => items.len(),
            None => 0,
        }
    }

    pub fn refresh_popup(&mut self) {
        match self.composer.active_popup_trigger() {
            Some(ComposerPopupTrigger::Slash { query, start_byte, end_byte }) => {
                let mut items = filter_slash_commands(&query);
                if self.config.personal {
                    items.retain(|item| matches!(item.kind, SlashKind::Quit | SlashKind::Help | SlashKind::Status));
                }
                if items.is_empty() {
                    self.popup = None;
                } else {
                    self.popup_selected = self.popup_selected.min(items.len().saturating_sub(1));
                    self.popup = Some(ActivePopup::Slash { items, start_byte, end_byte });
                }
            }
            Some(ComposerPopupTrigger::FileMention { query, start_byte, end_byte }) => {
                let items = self.file_index.search(&query, 8);
                if items.is_empty() {
                    self.popup = None;
                } else {
                    self.popup_selected = self.popup_selected.min(items.len().saturating_sub(1));
                    self.popup = Some(ActivePopup::File { items, start_byte, end_byte });
                }
            }
            None => {
                self.popup = None;
                self.popup_selected = 0;
            }
        }
    }

    fn accept_popup_selection(&mut self, execute_if_zero_arg_slash: bool) {
        let Some(popup) = self.popup.take() else { return };
        match popup {
            ActivePopup::File { items, start_byte, end_byte } => {
                if let Some(hit) = items.get(self.popup_selected) {
                    self.composer.replace_range(start_byte, end_byte, &format!("@{} ", hit.path));
                }
                self.popup_selected = 0;
                self.refresh_popup();
            }
            ActivePopup::Slash { items, start_byte, end_byte } => {
                if let Some(cmd) = items.get(self.popup_selected) {
                    let replacement = if cmd.args_hint.is_empty() {
                        format!("/{}", cmd.name)
                    } else {
                        format!("/{} ", cmd.name)
                    };
                    self.composer.replace_range(start_byte, end_byte, &replacement);
                    self.popup_selected = 0;
                    if execute_if_zero_arg_slash {
                        self.submit_composer();
                    }
                }
            }
        }
    }

    pub fn focused_worker_lane(&self) -> Option<&WorkerLaneRecord> {
        let key = self.focused_lane.as_deref()?;
        self.worker_lanes.iter().find(|l| l.key == key)
    }

    pub fn cycle_focused_lane(&mut self) {
        if self.worker_lanes.is_empty() {
            self.focused_lane = None;
            self.flash("No worker lanes recorded yet (focused: orchestrator)");
            return;
        }
        let next = match self.focused_lane.as_deref() {
            None => Some(self.worker_lanes[0].key.clone()),
            Some(cur) => match self.worker_lanes.iter().position(|l| l.key == cur) {
                Some(idx) if idx + 1 < self.worker_lanes.len() => Some(self.worker_lanes[idx + 1].key.clone()),
                _ => None,
            },
        };
        self.focused_lane = next;
        if let Some(lane) = self.focused_worker_lane() {
            self.flash(format!(
                "Focused [{}] ({}) · Ctrl+] next · /lanes orchestrator",
                lane.id, lane.role
            ));
        } else {
            self.flash("Focused orchestrator (Ctrl+] to inspect worker lanes)");
        }
    }

    fn upsert_worker_lane(&mut self, key: &str, id: &str, role: &str) -> &mut WorkerLaneRecord {
        if let Some(pos) = self.worker_lanes.iter().position(|l| l.key == key) {
            return &mut self.worker_lanes[pos];
        }
        if self.worker_lanes.len() >= MAX_WORKER_LANE_RECORDS {
            let evict_idx = self
                .worker_lanes
                .iter()
                .position(|l| !l.active && self.focused_lane.as_deref() != Some(l.key.as_str()))
                .or_else(|| {
                    self.worker_lanes
                        .iter()
                        .position(|l| self.focused_lane.as_deref() != Some(l.key.as_str()))
                })
                .unwrap_or(0);
            let evicted = self.worker_lanes.remove(evict_idx);
            if self.focused_lane.as_deref() == Some(evicted.key.as_str()) {
                self.focused_lane = None;
            }
        }
        self.worker_lanes.push(WorkerLaneRecord {
            key: key.to_string(),
            id: bound_label(id),
            role: bound_label(role),
            model: None,
            effort: None,
            active: true,
            ok: None,
            turn: 0,
            max_turns: 0,
            ctx_pct: 0,
            lines: VecDeque::new(),
            partial_line: String::new(),
        });
        let last = self.worker_lanes.len() - 1;
        &mut self.worker_lanes[last]
    }

    fn find_worker_lane_by_agent_mut(&mut self, agent: &str) -> Option<&mut WorkerLaneRecord> {
        if agent == "orchestrator" {
            return None;
        }
        let stripped = agent
            .strip_prefix("task:")
            .or_else(|| agent.strip_prefix("worker:"))
            .unwrap_or(agent);
        if let Some(pos) = self.worker_lanes.iter().position(|l| l.key == stripped) {
            return self.worker_lanes.get_mut(pos);
        }
        if let Some(pos) = self
            .worker_lanes
            .iter()
            .position(|l| l.active && l.id == stripped)
        {
            return self.worker_lanes.get_mut(pos);
        }
        let pos = self.worker_lanes.iter().rposition(|l| l.id == stripped)?;
        self.worker_lanes.get_mut(pos)
    }

    fn dispatch_submission(&mut self, text: String, mentions: Vec<String>) {
        // Echo user prompt in Codex's clean shaded full-width row style.
        let bg = surface_bg();
        let row_style = Style::default().bg(bg);
        for (idx, line) in text.lines().enumerate() {
            let prefix = if idx == 0 { "› " } else { "  " };
            self.pending_scrollback.push(
                Line::from(vec![
                    Span::styled(prefix, Style::default().fg(accent_cyan()).bg(bg).add_modifier(Modifier::BOLD)),
                    Span::styled(line.to_string(), Style::default().bg(bg).add_modifier(Modifier::BOLD)),
                ])
                .style(row_style),
            );
        }
        if !mentions.is_empty() {
            self.pending_scrollback.push(Line::from(Span::styled(
                format!("  attached: {}", mentions.join(", ")),
                Style::default().fg(muted_gray()),
            )));
        }
        self.pending_scrollback.push(Line::default());

        self.busy = true;
        self.last_run_outcome = None;
        self.active_turn = 0;
        self.active_phase = "Working".into();
        self.turn_started_at = Some(Instant::now());
        self.active_reasoning.clear();
        self.stream.clear();
        self.active_tools.clear();
        self.active_subagents.clear();
        self.worker_lanes.clear();
        self.focused_lane = None;
        self.outgoing_commands.push(TuiCommand::Submit {
            text,
            file_mentions: mentions,
        });
    }

    fn drain_queued_steering_if_ready(&mut self) {
        if self.busy || self.compacting {
            return;
        }
        if let Some((text, mentions)) = self.queued_steering.pop_front() {
            self.dispatch_submission(text, mentions);
        }
    }

    fn submit_composer(&mut self) {
        let raw = self.composer.take_submission();
        self.popup = None;
        self.popup_selected = 0;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }

        if let Some((kind, arg)) = parse_slash_line(trimmed) {
            self.execute_slash(kind, &arg);
            return;
        }

        // Mid-compaction steering preservation (`codex-rs` #66531):
        // - During automatic mid-turn compaction (`busy == true`), forward steering directly to
        //   the active run via `TuiCommand::Steer` so `agent_loop` injects it right after
        //   compaction BEFORE the next model call.
        // - During manual `/compact` (`busy == false`), queue locally (single owner) and submit
        //   as soon as the scoped compaction completes.
        if self.compacting {
            let mentions = if self.config.personal { vec![] } else { extract_file_mentions(trimmed) };
            let preview: String = trimmed.lines().next().unwrap_or("").chars().take(72).collect();
            if self.busy {
                self.outgoing_commands.push(TuiCommand::Steer {
                    text: trimmed.to_string(),
                    file_mentions: mentions,
                });
                self.flash("Sending steering to active turn…");
                return;
            }
            if self.queued_steering.len() >= MAX_QUEUED_STEERING {
                self.flash("Steering queue full (4 max) — wait for compaction to finish.");
                self.composer.set_text(raw);
                return;
            }
            self.queued_steering.push_back((trimmed.to_string(), mentions));
            self.pending_scrollback.push(Line::from(vec![
                Span::styled("  ↳ queued (compacting): ", Style::default().fg(Color::Yellow)),
                Span::styled(preview, Style::default().fg(muted_gray())),
            ]));
            self.flash(format!(
                "Queued steering ({}/{}) — will send when compaction finishes.",
                self.queued_steering.len(),
                MAX_QUEUED_STEERING
            ));
            return;
        }

        if self.busy {
            self.flash("Agent is busy — press Ctrl+C or Esc to cancel the active turn first.");
            self.composer.set_text(raw);
            return;
        }

        let mentions = if self.config.personal { vec![] } else { extract_file_mentions(trimmed) };
        self.dispatch_submission(trimmed.to_string(), mentions);
    }

    fn execute_slash(&mut self, kind: SlashKind, arg: &str) {
        if self.config.personal && kind != SlashKind::Quit {
            self.push_notice(match kind {
                SlashKind::Help => "Ctrl+R refresh · ↑ previous message · Esc stop · /status connection · /quit exit",
                SlashKind::Status => "Arca · Personal conversation · Host files and local tools disabled",
                _ => "Unavailable in the personal conversation. Type /help for shortcuts.",
            });
            return;
        }
        match kind {
            SlashKind::Quit => {
                if self.busy {
                    self.outgoing_commands.push(TuiCommand::Cancel);
                }
                self.quit = true;
            }
            SlashKind::Model => {
                if arg.is_empty() {
                    self.modal = Some(ModalPicker::for_models(&self.config.models, &self.config.model));
                } else {
                    self.apply_model_switch(arg);
                }
            }
            SlashKind::Fast => {
                let next = match arg.to_ascii_lowercase().as_str() {
                    "on" | "true" | "1" => true,
                    "off" | "false" | "0" => false,
                    _ => !self.config.fast,
                };
                if let Err(err) = validate_fast_mode_for_model(&self.config.model, next) {
                    self.push_notice(format!("{err}"));
                } else {
                    self.config.fast = next;
                    self.outgoing_commands.push(TuiCommand::SetFast(next));
                    self.push_notice(format!(
                        "Fast speed mode: {} (`X-Alex-Speed: {}`).",
                        if next { "ON" } else { "off" },
                        if next { "fast" } else { "standard" }
                    ));
                }
            }
            SlashKind::Thinking => {
                if arg.is_empty() {
                    self.modal = Some(ModalPicker::for_thinking(self.config.thinking));
                } else {
                    self.apply_thinking_switch(arg);
                }
            }
            SlashKind::ToggleThought => {
                self.reasoning_expanded = !self.reasoning_expanded;
                self.push_notice(format!(
                    "Reasoning drawer is now {} (shortcut: Ctrl+T).",
                    if self.reasoning_expanded { "expanded" } else { "collapsed" }
                ));
            }
            SlashKind::Compact => {
                if self.busy || self.compacting {
                    self.flash("Wait for the active turn or compaction to finish before compacting.");
                } else {
                    self.compaction_seq = self.compaction_seq.saturating_add(1);
                    let cid = self.compaction_seq;
                    self.compacting = true;
                    self.active_compaction_id = Some(cid);
                    self.active_phase = "Compacting…".into();
                    self.turn_started_at = Some(Instant::now());
                    self.outgoing_commands.push(TuiCommand::Compact { compaction_id: cid });
                }
            }
            SlashKind::Clear => {
                if self.busy || self.compacting {
                    self.outgoing_commands.push(TuiCommand::Cancel);
                }
                self.busy = false;
                self.compacting = false;
                self.compaction_seq = self.compaction_seq.saturating_add(1);
                self.active_compaction_id = None;
                self.queued_steering.clear();
                self.active_run_id = None;
                self.active_reasoning.clear();
                self.stream.clear();
                self.active_tools.clear();
                self.active_subagents.clear();
                self.worker_lanes.clear();
                self.focused_lane = None;
                self.telemetry.last_prompt_tokens = 0;
                self.telemetry.last_cached_tokens = 0;
                self.telemetry.last_cached_tokens_reported = false;
                self.telemetry.turns = 0;
                self.telemetry.active_router_model = None;
                self.telemetry.active_router_effort = None;
                self.telemetry.router_escalated = false;
                self.telemetry.router_spin_cut = false;
                self.telemetry.workers_completed = 0;
                self.telemetry.verifier_approves = 0;
                self.telemetry.verifier_rejects = 0;
                self.outgoing_commands.push(TuiCommand::Clear);
                self.push_notice("Started a fresh conversation session.");
            }
            SlashKind::Tools => {
                let next = match arg.to_ascii_lowercase().as_str() {
                    "on" | "true" | "1" => true,
                    "off" | "false" | "0" => false,
                    _ => !self.config.tools_enabled,
                };
                self.config.tools_enabled = next;
                self.outgoing_commands.push(TuiCommand::SetTools(next));
                self.push_notice(format!("Local workspace tools: {}.", if next { "enabled" } else { "disabled" }));
            }
            SlashKind::Diff => {
                self.outgoing_commands.push(TuiCommand::Diff);
                self.flash("Computing workspace git diff (excluding .alex-scratch/)…");
            }
            SlashKind::Lanes => {
                let target = arg.trim();
                if target.is_empty() {
                    let orch_mark = if self.focused_lane.is_none() { "*" } else { " " };
                    let orch_model = self
                        .telemetry
                        .active_router_model
                        .as_deref()
                        .unwrap_or(&self.config.model)
                        .to_string();
                    let orch_effort = self
                        .telemetry
                        .active_router_effort
                        .as_deref()
                        .unwrap_or_else(|| self.config.thinking.as_str())
                        .to_string();
                    self.pending_scrollback.push(Line::from(Span::styled(
                        "  Composite Lanes (Ctrl+] to cycle · /lanes <id|orchestrator>):",
                        Style::default().fg(accent_cyan()).add_modifier(Modifier::BOLD),
                    )));
                    self.pending_scrollback.push(Line::from(vec![
                        Span::styled(format!("  {orch_mark} ● orchestrator"), Style::default().fg(accent_cyan())),
                        Span::styled(
                            format!(" · {orch_model}@{orch_effort}"),
                            Style::default().fg(muted_gray()),
                        ),
                    ]));
                    if self.worker_lanes.is_empty() {
                        self.pending_scrollback.push(Line::from(Span::styled(
                            "    (no worker lanes recorded in this turn)",
                            Style::default().fg(muted_gray()),
                        )));
                    } else {
                        for lane in &self.worker_lanes {
                            let duplicate_id = self.worker_lanes.iter().filter(|o| o.id == lane.id).count() > 1;
                            let selector_hint = if duplicate_id && lane.key != lane.id {
                                format!(" (key={})", lane.key)
                            } else {
                                String::new()
                            };
                            let mark = if self.focused_lane.as_deref() == Some(lane.key.as_str()) { "*" } else { " " };
                            let state_tag = if lane.active {
                                "active"
                            } else if lane.ok == Some(true) {
                                "done"
                            } else {
                                "failed"
                            };
                            self.pending_scrollback.push(Line::from(vec![
                                Span::styled(
                                    format!("  {mark} ▸ [{}]{selector_hint}", lane.id),
                                    Style::default().fg(accent_violet()).add_modifier(Modifier::BOLD),
                                ),
                                Span::styled(
                                    format!(
                                        " {} · {state_tag} · t{}/{} · ctx {}% ({} lines)",
                                        lane.role,
                                        lane.turn,
                                        lane.max_turns,
                                        lane.ctx_pct,
                                        lane.lines.len()
                                    ),
                                    Style::default().fg(muted_gray()),
                                ),
                            ]));
                        }
                    }
                    self.pending_scrollback.push(Line::default());
                } else if matches!(
                    target.to_ascii_lowercase().as_str(),
                    "orchestrator" | "main" | "0" | "reset"
                ) {
                    self.focused_lane = None;
                    self.flash("Focused orchestrator");
                } else if target.eq_ignore_ascii_case("next") {
                    self.cycle_focused_lane();
                } else if let Some(key) = self
                    .worker_lanes
                    .iter()
                    .find(|l| l.key == target)
                    .or_else(|| self.worker_lanes.iter().find(|l| l.active && l.id == target))
                    .or_else(|| self.worker_lanes.iter().rev().find(|l| l.id == target))
                    .map(|l| l.key.clone())
                {
                    self.focused_lane = Some(key);
                    if let Some(lane) = self.focused_worker_lane() {
                        self.flash(format!("Focused [{}] ({})", lane.id, lane.role));
                    }
                } else {
                    self.push_notice(format!("Unknown lane `{target}` — run `/lanes` to list available lanes."));
                }
            }
            SlashKind::Status => {
                let ttft = self.telemetry.last_ttft_ms.map(|v| format!("{v}ms")).unwrap_or_else(|| "—".into());
                let kv = self
                    .telemetry
                    .kv_cache_pct()
                    .map(|p| format!("{p:.0}%"))
                    .unwrap_or_else(|| "n/a".into());
                let sess = self
                    .config
                    .session_log_path
                    .as_ref()
                    .map(|p| shorten_home(p))
                    .unwrap_or_else(|| "(in-memory)".into());
                let router_model = self
                    .telemetry
                    .active_router_model
                    .as_deref()
                    .unwrap_or(&self.config.model)
                    .to_string();
                let router_effort = self
                    .telemetry
                    .active_router_effort
                    .as_deref()
                    .unwrap_or_else(|| self.config.thinking.as_str())
                    .to_string();
                let mut router_flags = Vec::new();
                if self.telemetry.router_spin_cut {
                    router_flags.push("spin-cut");
                }
                if self.telemetry.router_escalated {
                    router_flags.push("escalated");
                }
                let flags_str = if router_flags.is_empty() {
                    String::new()
                } else {
                    format!(" [{}]", router_flags.join("/"))
                };
                let max_worker_ctx = self.active_subagents.iter().map(|s| s.ctx_pct).max().unwrap_or(0);
                let focus_label = self
                    .focused_worker_lane()
                    .map(|l| l.id.clone())
                    .unwrap_or_else(|| "orchestrator".into());

                self.pending_scrollback.push(Line::from(vec![
                    Span::styled("  [Model / Router] ", Style::default().fg(accent_cyan()).add_modifier(Modifier::BOLD)),
                    Span::styled(router_model.to_string(), Style::default().add_modifier(Modifier::BOLD)),
                    Span::styled(
                        format!(
                            "{}@{router_effort}{flags_str} · tools={} · {}",
                            if self.config.fast { " ⚡fast" } else { "" },
                            if self.config.tools_enabled { "on" } else { "off" },
                            self.config.base_url
                        ),
                        Style::default().fg(muted_gray()),
                    ),
                ]));
                self.pending_scrollback.push(Line::from(vec![
                    Span::styled("  [Context / KV]   ", Style::default().fg(accent_cyan()).add_modifier(Modifier::BOLD)),
                    Span::styled(
                        format!(
                            "turns={} · ttft={} · decode={:.1} t/s · kv={} · ctx={}/{} ({:.0}%){}",
                            self.telemetry.turns,
                            ttft,
                            self.telemetry.last_decode_tok_s,
                            kv,
                            fmt_count(self.telemetry.last_prompt_tokens),
                            fmt_count(self.telemetry.context_window as u64),
                            self.telemetry.context_pct(),
                            if self.compacting { " · compacting" } else { "" },
                        ),
                        Style::default().fg(muted_gray()),
                    ),
                ]));
                self.pending_scrollback.push(Line::from(vec![
                    Span::styled("  [Workers]        ", Style::default().fg(accent_violet()).add_modifier(Modifier::BOLD)),
                    Span::styled(
                        format!(
                            "active={} · completed={} · max_ctx={}% · focus={focus_label}",
                            self.active_subagents.len(),
                            self.telemetry.workers_completed,
                            max_worker_ctx,
                        ),
                        Style::default().fg(muted_gray()),
                    ),
                ]));
                self.pending_scrollback.push(Line::from(vec![
                    Span::styled("  [Verifier]       ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                    Span::styled(
                        format!(
                            "visual_qc={} · approved={} · rejected={} · session={sess}",
                            if self.config.visual_qc { "on" } else { "off" },
                            self.telemetry.verifier_approves,
                            self.telemetry.verifier_rejects,
                        ),
                        Style::default().fg(muted_gray()),
                    ),
                ]));
                self.pending_scrollback.push(Line::default());
            }
            SlashKind::Help => {
                let mut lines = vec![
                    Line::from(Span::styled(
                        "Alex TUI shortcuts & slash commands:",
                        Style::default().fg(accent_cyan()).add_modifier(Modifier::BOLD),
                    )),
                    Line::from("  Enter            Submit prompt  (Shift+Enter / Alt+Enter / Ctrl+J: newline)"),
                    Line::from("  @<query>         Fuzzy-search workspace files (.gitignore-aware) and attach"),
                    Line::from("  Ctrl+T           Expand / collapse live Qwen4 reasoning_content drawer"),
                    Line::from("  Ctrl+O           Expand / compact parallel worker-lane activity table"),
                    Line::from("  Ctrl+]           Cycle focus between Orchestrator & worker lanes (keeps draft)"),
                    Line::from("  Ctrl+C / Esc     Cancel active turn cleanly (or double Ctrl+C when idle to exit)"),
                ];
                for cmd in crate::slash::SLASH_COMMANDS {
                    let hint = if cmd.args_hint.is_empty() {
                        format!("/{}", cmd.name)
                    } else {
                        format!("/{} {}", cmd.name, cmd.args_hint)
                    };
                    lines.push(Line::from(vec![
                        Span::styled(format!("  {hint:<22}"), Style::default().fg(accent_violet())),
                        Span::styled(cmd.description, Style::default().fg(muted_gray())),
                    ]));
                }
                lines.push(Line::default());
                self.pending_scrollback.extend(lines);
            }
        }
    }

    fn apply_model_switch(&mut self, model: &str) {
        self.config.model = model.to_string();
        self.telemetry.active_router_model = None;
        self.telemetry.router_escalated = false;
        self.telemetry.router_spin_cut = false;
        if let Some(m) = self.config.models.iter().find(|m| m.id == model) {
            self.config.context_window = m.context_window;
            self.telemetry.context_window = m.context_window;
        }
        self.outgoing_commands.push(TuiCommand::SetModel(model.to_string()));
        if self.config.fast && validate_fast_mode_for_model(model, true).is_err() {
            self.config.fast = false;
            self.outgoing_commands.push(TuiCommand::SetFast(false));
            self.push_notice(format!(
                "Switched model to `{model}` and turned `/fast` off to honor tier economics."
            ));
        } else {
            self.push_notice(format!("Switched model to `{model}`."));
        }
    }

    fn apply_thinking_switch(&mut self, raw: &str) {
        match ThinkingLevel::parse(raw) {
            Ok(lvl) => {
                self.config.thinking = lvl;
                self.telemetry.active_router_effort = None;
                self.telemetry.router_escalated = false;
                self.telemetry.router_spin_cut = false;
                self.outgoing_commands.push(TuiCommand::SetThinking(lvl));
                self.push_notice(format!("Set Qwen4 reasoning effort to `{}`.", lvl.as_str()));
            }
            Err(_) => {
                self.push_notice(format!("Unknown thinking level `{raw}` (use off | low | high | xhigh)."));
            }
        }
    }

    fn push_notice(&mut self, msg: impl Into<String>) {
        let text = msg.into();
        self.pending_scrollback.push(Line::from(vec![
            Span::styled("  ℹ ", Style::default().fg(accent_cyan())),
            Span::styled(text, Style::default().fg(muted_gray())),
        ]));
    }

    /// Process a live streaming event arriving from the Alex harness runner.
    pub fn handle_tui_event(&mut self, ev: TuiEvent) {
        let width = self.viewport_width.max(24);
        match ev {
            TuiEvent::PersonalHistory { user, text } => {
                let (prefix, color) = if user { ("› ", accent_cyan()) } else { ("• ", accent_violet()) };
                for (i, line) in text.lines().enumerate() {
                    self.pending_scrollback.push(Line::from(vec![
                        Span::styled(if i == 0 { prefix } else { "  " }, Style::default().fg(color)),
                        Span::raw(line.to_owned()),
                    ]));
                }
                self.pending_scrollback.push(Line::default());
            }
            TuiEvent::TurnStart { agent, turn } => {
                if agent == "orchestrator" {
                    self.busy = true;
                    self.last_run_outcome = None;
                    self.active_turn = turn;
                    self.active_phase = "Thinking".into();
                    self.turn_started_at = Some(Instant::now());
                    self.active_reasoning.clear();
                    self.stream.clear();
                    let active_model = self
                        .telemetry
                        .active_router_model
                        .as_deref()
                        .unwrap_or(&self.config.model);
                    let active_effort = self
                        .telemetry
                        .active_router_effort
                        .as_deref()
                        .unwrap_or_else(|| self.config.thinking.as_str());
                    self.pending_scrollback.push(Line::from(vec![
                        Span::styled("  ● ", Style::default().fg(accent_cyan()).add_modifier(Modifier::BOLD)),
                        Span::styled("orchestrator ", Style::default().fg(accent_cyan()).add_modifier(Modifier::BOLD)),
                        Span::styled(
                            format!("[t{turn} · {active_model}@{active_effort}]"),
                            Style::default().fg(muted_gray()),
                        ),
                    ]));
                } else if let Some(sub) = find_subagent_mut(&mut self.active_subagents, &agent) {
                    sub.turn = turn;
                    if let Some(lane) = self.find_worker_lane_by_agent_mut(&agent) {
                        lane.turn = turn;
                        lane.push_line(format!("── turn {turn} ──"));
                    }
                }
            }
            TuiEvent::ReasoningDelta { agent, delta, .. } => {
                if agent == "orchestrator" {
                    self.active_phase = "Thinking".into();
                    self.active_reasoning.push_str(&delta);
                }
            }
            TuiEvent::ContentDelta { agent, delta, .. } => {
                if agent == "orchestrator" {
                    self.active_phase = "Working".into();
                    self.stream.push_delta(&delta, width);
                } else if find_subagent_mut(&mut self.active_subagents, &agent).is_some()
                    && let Some(lane) = self.find_worker_lane_by_agent_mut(&agent)
                {
                    lane.push_delta(&delta);
                }
            }
            TuiEvent::TurnEnd {
                agent,
                turn,
                usage,
                timing,
                tool_count,
                ..
            } => {
                if agent != "orchestrator" {
                    if let Some(sub) = find_subagent_mut(&mut self.active_subagents, &agent) {
                        sub.turn = sub.turn.max(turn);
                        // Only estimate ctx_pct from default WORKER_HARD_CONTEXT_WINDOW when no
                        // explicit SubagentProgress update has populated a more accurate figure.
                        if sub.ctx_pct == 0 && usage.prompt_tokens > 0 && WORKER_HARD_CONTEXT_WINDOW > 0 {
                            let pct = ((usage.prompt_tokens as f64 / f64::from(WORKER_HARD_CONTEXT_WINDOW)) * 100.0)
                                .round()
                                .clamp(0.0, 100.0) as u8;
                            sub.ctx_pct = pct;
                            if pct >= 85 {
                                sub.handoff_pending = true;
                            }
                        }
                        let updated_ctx = sub.ctx_pct;
                        if let Some(lane) = self.find_worker_lane_by_agent_mut(&agent) {
                            lane.turn = lane.turn.max(turn);
                            lane.ctx_pct = updated_ctx;
                            lane.flush_partial();
                        }
                    }
                    return;
                }
                self.telemetry.turns += 1;
                if let Some(ttft) = timing.ttft_ms {
                    self.telemetry.last_ttft_ms = Some(ttft);
                }
                if timing.decode_tok_s > 0.0 {
                    self.telemetry.last_decode_tok_s = timing.decode_tok_s;
                }
                if timing.e2e_tok_s > 0.0 {
                    self.telemetry.last_e2e_tok_s = timing.e2e_tok_s;
                }
                if usage.prompt_tokens > 0 {
                    self.telemetry.last_prompt_tokens = usage.prompt_tokens;
                    self.telemetry.last_cached_tokens = usage.cached_tokens;
                    self.telemetry.last_cached_tokens_reported = usage.cached_tokens_reported;
                } else {
                    self.telemetry.last_cached_tokens = 0;
                    self.telemetry.last_cached_tokens_reported = false;
                }
                self.telemetry.total_prompt_tokens = self.telemetry.total_prompt_tokens.saturating_add(usage.prompt_tokens);
                self.telemetry.total_completion_tokens = self.telemetry.total_completion_tokens.saturating_add(usage.completion_tokens);
                self.telemetry.total_reasoning_tokens = self.telemetry.total_reasoning_tokens.saturating_add(usage.reasoning_tokens);

                // Archive expanded reasoning cleanly if the user opened the thought drawer.
                if !self.active_reasoning.trim().is_empty() && self.reasoning_expanded {
                    let chars = self.active_reasoning.chars().count();
                    self.pending_scrollback.push(Line::from(Span::styled(
                        format!("  └ thought ({} chars)", fmt_count(chars as u64)),
                        Style::default().fg(muted_gray()).add_modifier(Modifier::ITALIC),
                    )));
                    for line in self.active_reasoning.lines().take(24) {
                        self.pending_scrollback.push(Line::from(Span::styled(
                            format!("    {line}"),
                            Style::default().fg(muted_gray()),
                        )));
                    }
                }
                self.active_reasoning.clear();

                // Flush all remaining streamed lines cleanly into scrollback.
                let tail = self.stream.finalize(width);
                self.pending_scrollback.extend(tail);
                if tool_count > 0 {
                    self.active_phase = "Running tools".into();
                }
            }
            TuiEvent::ToolStart { agent, run_id, call_id, name, summary, .. } => {
                if !run_id_matches(self.active_run_id.as_deref(), run_id.as_deref()) {
                    return;
                }
                if let Some(sub) = find_subagent_mut(&mut self.active_subagents, &agent) {
                    sub.active_tools.push((call_id, name.clone(), summary.clone()));
                    sub.active_tool = Some(summary.clone());
                    if let Some(lane) = self.find_worker_lane_by_agent_mut(&agent) {
                        lane.push_line(format!("⚙ {summary}"));
                    }
                } else {
                    self.active_tools.push(ActiveTool {
                        agent: agent.clone(),
                        call_id,
                        name: name.clone(),
                        summary: summary.clone(),
                        started_at: Instant::now(),
                    });
                    self.active_phase = format!("Running {name}");
                }
            }
            TuiEvent::ToolEnd {
                agent,
                run_id,
                call_id,
                name,
                elapsed_ms,
                ok,
                output_bytes,
                diff,
                png_summary,
                error,
                ..
            } => {
                if !run_id_matches(self.active_run_id.as_deref(), run_id.as_deref()) {
                    return;
                }
                let matched_summary = if let Some(sub) = find_subagent_mut(&mut self.active_subagents, &agent) {
                    let pos = match call_id.as_deref() {
                        Some(cid) => sub
                            .active_tools
                            .iter()
                            .position(|(id, _, _)| id.as_deref() == Some(cid)),
                        None => sub.active_tools.iter().position(|(_, n, _)| n == &name),
                    };
                    let removed = if let Some(idx) = pos {
                        sub.active_tools.remove(idx).2
                    } else {
                        name.clone()
                    };
                    sub.active_tool = sub.active_tools.last().map(|(_, _, s)| s.clone());
                    if let Some(lane) = self.find_worker_lane_by_agent_mut(&agent) {
                        let status_sym = if ok { "✓" } else { "✗" };
                        lane.push_line(format!("{status_sym} {removed} ({})", fmt_ms(elapsed_ms)));
                    }
                    removed
                } else {
                    let pos = match call_id.as_deref() {
                        Some(cid) => self
                            .active_tools
                            .iter()
                            .position(|t| t.agent == agent && t.call_id.as_deref() == Some(cid)),
                        None => self
                            .active_tools
                            .iter()
                            .position(|t| t.name == name && t.agent == agent),
                    };
                    if let Some(idx) = pos {
                        self.active_tools.remove(idx).summary
                    } else {
                        name.clone()
                    }
                };
                let prefix = if agent == "orchestrator" { "• " } else { "  └ " };
                let dur = fmt_ms(elapsed_ms);
                if let Some(png) = png_summary {
                    self.pending_scrollback.push(Line::from(vec![
                        Span::styled(prefix, Style::default().fg(accent_violet())),
                        Span::styled(format!("Viewed {png}"), Style::default().fg(accent_violet())),
                        Span::styled(format!("  ({dur})"), Style::default().fg(muted_gray())),
                    ]));
                } else if ok {
                    self.pending_scrollback.push(Line::from(vec![
                        Span::styled(prefix, Style::default().fg(Color::Green)),
                        Span::styled(matched_summary, Style::default().fg(Color::Reset)),
                        Span::styled(
                            format!("  ({}, {dur})", fmt_bytes(output_bytes)),
                            Style::default().fg(muted_gray()),
                        ),
                    ]));
                } else {
                    let msg = error.unwrap_or_else(|| "failed".into());
                    self.pending_scrollback.push(Line::from(vec![
                        Span::styled(prefix, Style::default().fg(Color::Red)),
                        Span::styled(matched_summary, Style::default().fg(Color::Red)),
                        Span::styled(format!("  ({dur}): {msg}"), Style::default().fg(Color::Red)),
                    ]));
                }
                if let Some(diff_text) = diff {
                    self.pending_scrollback.extend(render_diff_lines(&diff_text, "  "));
                }
            }
            TuiEvent::RunStart { run_id } => {
                self.active_run_id = Some(run_id);
            }
            TuiEvent::SubagentStart { id, role, instance_id, run_id } => {
                if !run_id_matches(self.active_run_id.as_deref(), run_id.as_deref()) {
                    return;
                }
                // If an out-of-order SubagentProgress already created a placeholder lane for this
                // worker instance, upgrade its role in place cleanly.
                let placeholder_pos = self.active_subagents.iter().position(|s| {
                    !s.started_explicitly
                        && match instance_id.as_deref() {
                            Some(iid) => s.instance_id.as_deref() == Some(iid),
                            None => s.id == id && s.instance_id.is_none(),
                        }
                });
                let lane_key = instance_id.clone().unwrap_or_else(|| id.clone());
                if let Some(pos) = placeholder_pos {
                    self.active_subagents[pos].role = role.clone();
                    self.active_subagents[pos].started_explicitly = true;
                } else {
                    self.active_subagents.push(ActiveSubagent {
                        id: id.clone(),
                        instance_id,
                        run_id,
                        role: role.clone(),
                        model: None,
                        effort: None,
                        turn: 0,
                        max_turns: 0,
                        ctx_pct: 0,
                        active_tool: None,
                        active_tools: Vec::new(),
                        handoff_pending: false,
                        started_explicitly: true,
                        started_at: Instant::now(),
                    });
                }
                let lane = self.upsert_worker_lane(&lane_key, &id, &role);
                lane.role = bound_label(&role);
                lane.active = true;
                lane.push_line(format!("started ({})", bound_label(&role)));
                self.pending_scrollback.push(Line::from(vec![
                    Span::styled("    ▸ ", Style::default().fg(accent_violet()).add_modifier(Modifier::BOLD)),
                    Span::styled(format!("[{id}]"), Style::default().fg(accent_violet()).add_modifier(Modifier::BOLD)),
                    Span::styled(format!(" {role} started"), Style::default().fg(muted_gray())),
                ]));
            }
            TuiEvent::SubagentProgress {
                id,
                instance_id,
                run_id,
                turn,
                max_turns,
                model,
                effort,
                ctx_pct,
                active_tool,
                handoff_pending,
            } => {
                if !run_id_matches(self.active_run_id.as_deref(), run_id.as_deref()) {
                    return;
                }
                // Ignore stray progress emitted by a cancelled worker after the run has ended.
                if !self.busy && self.active_subagents.is_empty() {
                    return;
                }
                let matched_pos = match instance_id.as_deref() {
                    Some(iid) => self
                        .active_subagents
                        .iter()
                        .position(|s| s.instance_id.as_deref() == Some(iid)),
                    None => self.active_subagents.iter().position(|s| s.id == id),
                };
                let lane_key = instance_id.clone().unwrap_or_else(|| id.clone());
                if let Some(pos) = matched_pos {
                    let sub = &mut self.active_subagents[pos];
                    sub.turn = turn;
                    sub.max_turns = max_turns;
                    if model.is_some() {
                        sub.model = model.clone();
                    }
                    if effort.is_some() {
                        sub.effort = effort.clone();
                    }
                    sub.ctx_pct = ctx_pct.min(100);
                    if active_tool.is_some() || sub.active_tools.is_empty() {
                        sub.active_tool = active_tool;
                    }
                    sub.handoff_pending = handoff_pending || sub.ctx_pct >= 85;
                    let role_copy = sub.role.clone();
                    let lane = self.upsert_worker_lane(&lane_key, &id, &role_copy);
                    lane.turn = turn;
                    lane.max_turns = max_turns;
                    if let Some(m) = model {
                        lane.model = Some(bound_label(&m));
                    }
                    if let Some(e) = effort {
                        lane.effort = Some(bound_label(&e));
                    }
                    lane.ctx_pct = ctx_pct.min(100);
                } else if self.busy {
                    let lane_id = id.clone();
                    self.active_subagents.push(ActiveSubagent {
                        id,
                        instance_id,
                        run_id,
                        role: "worker".into(),
                        model: model.clone(),
                        effort: effort.clone(),
                        turn,
                        max_turns,
                        ctx_pct: ctx_pct.min(100),
                        active_tool,
                        active_tools: Vec::new(),
                        handoff_pending: handoff_pending || ctx_pct >= 85,
                        started_explicitly: false,
                        started_at: Instant::now(),
                    });
                    let lane = self.upsert_worker_lane(&lane_key, &lane_id, "worker");
                    lane.turn = turn;
                    lane.max_turns = max_turns;
                    lane.model = model.as_deref().map(bound_label);
                    lane.effort = effort.as_deref().map(bound_label);
                    lane.ctx_pct = ctx_pct.min(100);
                }
            }
            TuiEvent::SubagentEnd {
                id,
                instance_id,
                run_id,
                ok,
                turns,
                elapsed_ms,
                usage,
            } => {
                if !run_id_matches(self.active_run_id.as_deref(), run_id.as_deref()) {
                    return;
                }
                let remove_pos = match instance_id.as_deref() {
                    Some(iid) => self
                        .active_subagents
                        .iter()
                        .position(|s| s.instance_id.as_deref() == Some(iid)),
                    None => self.active_subagents.iter().position(|s| s.id == id),
                };
                let lane_key = instance_id.clone().unwrap_or_else(|| id.clone());
                let prev = remove_pos.map(|i| self.active_subagents.remove(i));
                if let Some(lane) = self.worker_lanes.iter_mut().find(|l| l.key == lane_key) {
                    lane.flush_partial();
                    lane.active = false;
                    lane.ok = Some(ok);
                    lane.turn = lane.turn.max(turns);
                    lane.push_line(format!(
                        "{} finished ({turns}t · {} · in={} out={})",
                        if ok { "✓" } else { "✗" },
                        fmt_ms(elapsed_ms),
                        fmt_count(usage.prompt_tokens),
                        fmt_count(usage.completion_tokens),
                    ));
                }
                self.telemetry.workers_completed = self.telemetry.workers_completed.saturating_add(1);
                let (icon, color) = if ok { ("✓", Color::Green) } else { ("✗", Color::Red) };
                let role_part = prev
                    .as_ref()
                    .map(|s| format!("{} · ", s.role))
                    .unwrap_or_default();
                self.pending_scrollback.push(Line::from(vec![
                    Span::raw("    "),
                    Span::styled(format!("{icon} [{id}] "), Style::default().fg(color).add_modifier(Modifier::BOLD)),
                    Span::styled(
                        format!(
                            "{role_part}{turns}t · {} · in={} out={}",
                            fmt_ms(elapsed_ms),
                            fmt_count(usage.prompt_tokens),
                            fmt_count(usage.completion_tokens),
                        ),
                        Style::default().fg(muted_gray()),
                    ),
                ]));
            }
            TuiEvent::RouterMeta {
                model,
                effort,
                escalated,
                spin_loop_cut,
            } => {
                if model.is_some() {
                    self.telemetry.active_router_model = model;
                }
                if effort.is_some() {
                    self.telemetry.active_router_effort = effort;
                }
                self.telemetry.router_escalated = escalated;
                self.telemetry.router_spin_cut = spin_loop_cut;
            }
            TuiEvent::CompactionStarted { compaction_id, reason } => {
                match compaction_id {
                    Some(cid) if self.active_compaction_id != Some(cid) => return,
                    None if !self.busy => return,
                    _ => {}
                }
                self.compacting = true;
                self.active_phase = "Compacting…".into();
                if self.turn_started_at.is_none() {
                    self.turn_started_at = Some(Instant::now());
                }
                if !reason.is_empty() {
                    self.flash(format!("Compacting context ({reason}) — you can queue steering now."));
                }
            }
            TuiEvent::Compaction { compaction_id, stage, before_tokens, after_tokens, reason } => {
                if let Some(cid) = compaction_id
                    && self.active_compaction_id != Some(cid)
                {
                    return;
                }
                self.compacting = false;
                if compaction_id.is_some() {
                    self.active_compaction_id = None;
                }
                if !self.busy {
                    self.active_phase = "Idle".into();
                } else if self.active_phase == "Compacting…" {
                    self.active_phase = "Working".into();
                }
                self.telemetry.last_prompt_tokens = after_tokens;
                self.pending_scrollback.push(Line::from(vec![
                    Span::styled("  ⚡ compacted ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                    Span::styled(
                        format!("({stage}): {} → {} tok ({reason})", fmt_count(before_tokens), fmt_count(after_tokens)),
                        Style::default().fg(muted_gray()),
                    ),
                ]));
                self.drain_queued_steering_if_ready();
            }
            TuiEvent::CompactionFinished { compaction_id } => {
                if let Some(cid) = compaction_id
                    && self.active_compaction_id != Some(cid)
                {
                    return;
                }
                self.compacting = false;
                if compaction_id.is_some() {
                    self.active_compaction_id = None;
                }
                if !self.busy {
                    self.active_phase = "Idle".into();
                } else if self.active_phase == "Compacting…" {
                    self.active_phase = "Working".into();
                }
                self.drain_queued_steering_if_ready();
            }
            TuiEvent::CompactionCancelled { compaction_id } => {
                if self.active_compaction_id != Some(compaction_id) {
                    return;
                }
                self.compacting = false;
                self.active_compaction_id = None;
                self.queued_steering.clear();
                if !self.busy {
                    self.active_phase = "Idle".into();
                }
                self.pending_scrollback.push(Line::from(Span::styled(
                    "  ■ compaction cancelled",
                    Style::default().fg(Color::Yellow),
                )));
                self.pending_scrollback.push(Line::default());
            }
            TuiEvent::CompactionError { compaction_id, error } => {
                if self.active_compaction_id != Some(compaction_id) {
                    return;
                }
                self.compacting = false;
                self.active_compaction_id = None;
                self.queued_steering.clear();
                if !self.busy {
                    self.active_phase = "Idle".into();
                }
                for line in render_markdown(&format!("**Error:** {error}"), width.saturating_sub(2)) {
                    self.pending_scrollback.push(line);
                }
                self.pending_scrollback.push(Line::default());
            }
            TuiEvent::SteeringAccepted { preview } => {
                self.pending_scrollback.push(Line::from(vec![
                    Span::styled("  ↳ steering applied: ", Style::default().fg(Color::Yellow)),
                    Span::styled(preview, Style::default().fg(muted_gray())),
                ]));
                self.flash("Steering applied before next model call.");
            }
            TuiEvent::SteeringRejected { text, reason } => {
                if self.composer.is_empty() {
                    self.composer.set_text(text);
                } else {
                    let existing = self.composer.text().to_string();
                    self.composer.set_text(format!("{existing}\n{text}"));
                }
                self.flash(format!("Steering not applied ({reason}) — restored to composer."));
            }
            TuiEvent::DiffOutput { summary, diff } => {
                self.pending_scrollback.push(Line::from(vec![
                    Span::styled("  ± /diff ", Style::default().fg(accent_cyan()).add_modifier(Modifier::BOLD)),
                    Span::styled(summary, Style::default().fg(muted_gray())),
                ]));
                if !diff.trim().is_empty() {
                    self.pending_scrollback.extend(render_diff_lines(&diff, "  "));
                }
                self.pending_scrollback.push(Line::default());
            }
            TuiEvent::VisualQc { turn, passed, attempt, max_attempts, detail } => {
                let (badge, color) = if passed {
                    (format!("👁 visual-qc PASSED [t{turn}]"), Color::Green)
                } else {
                    (format!("👁 visual-qc nudge [{attempt}/{max_attempts}]"), Color::Yellow)
                };
                self.pending_scrollback.push(Line::from(vec![
                    Span::raw("  "),
                    Span::styled(badge, Style::default().fg(color).add_modifier(Modifier::BOLD)),
                    Span::styled(format!(": {detail}"), Style::default().fg(muted_gray())),
                ]));
            }
            TuiEvent::VisualVerifier { turn, decision, rejects, max_rejects, detail } => {
                let (badge, color) = match decision.as_str() {
                    "approve" => {
                        self.telemetry.verifier_approves = self.telemetry.verifier_approves.saturating_add(1);
                        (format!("◈ verifier APPROVED [t{turn}]"), Color::Green)
                    }
                    "reject" => {
                        self.telemetry.verifier_rejects = self.telemetry.verifier_rejects.saturating_add(1);
                        (format!("◈ verifier REJECTED [{rejects}/{max_rejects} · t{turn}]"), Color::Red)
                    }
                    "skipped_low_headroom" => (format!("◈ verifier SKIPPED [t{turn}]"), Color::Yellow),
                    "unverified" => (format!("◈ verifier UNVERIFIED [t{turn}]"), Color::Yellow),
                    other => (format!("◈ verifier {other} [t{turn}]"), muted_gray()),
                };
                self.pending_scrollback.push(Line::from(vec![
                    Span::raw("  "),
                    Span::styled(badge, Style::default().fg(color).add_modifier(Modifier::BOLD)),
                    Span::styled(format!(": {detail}"), Style::default().fg(muted_gray())),
                ]));
            }
            TuiEvent::RunComplete { .. } => {
                self.last_run_outcome = Some(crate::herdr_status::RunOutcome::Completed);
                let tail = self.stream.finalize(width);
                self.pending_scrollback.extend(tail);
                self.busy = false;
                self.compacting = false;
                self.active_compaction_id = None;
                self.active_run_id = None;
                self.status_flash = None;
                self.active_phase = "Idle".into();
                self.active_reasoning.clear();
                self.active_tools.clear();
                self.active_subagents.clear();
                for lane in &mut self.worker_lanes {
                    lane.flush_partial();
                    lane.active = false;
                }
                self.telemetry.active_router_model = None;
                self.telemetry.active_router_effort = None;
                self.telemetry.router_escalated = false;
                self.telemetry.router_spin_cut = false;
                self.pending_scrollback.push(Line::default());
                self.drain_queued_steering_if_ready();
            }
            TuiEvent::RunCancelled => {
                self.last_run_outcome = Some(crate::herdr_status::RunOutcome::Cancelled);
                let tail = self.stream.finalize(width);
                self.pending_scrollback.extend(tail);
                self.busy = false;
                self.compacting = false;
                self.active_compaction_id = None;
                self.queued_steering.clear();
                self.active_run_id = None;
                self.status_flash = None;
                self.active_phase = "Idle".into();
                self.active_reasoning.clear();
                self.active_tools.clear();
                self.active_subagents.clear();
                for lane in &mut self.worker_lanes {
                    lane.flush_partial();
                    lane.active = false;
                }
                self.telemetry.active_router_model = None;
                self.telemetry.active_router_effort = None;
                self.telemetry.router_escalated = false;
                self.telemetry.router_spin_cut = false;
                self.pending_scrollback.push(Line::from(Span::styled(
                    "  ■ interrupted",
                    Style::default().fg(Color::Yellow),
                )));
                self.pending_scrollback.push(Line::default());
            }
            TuiEvent::RunError(err) => {
                self.last_run_outcome = Some(crate::herdr_status::RunOutcome::Failed(err.clone()));
                self.stream.clear();
                self.busy = false;
                self.compacting = false;
                self.active_compaction_id = None;
                self.queued_steering.clear();
                self.active_run_id = None;
                self.status_flash = None;
                self.active_phase = "Idle".into();
                self.active_reasoning.clear();
                self.active_tools.clear();
                self.active_subagents.clear();
                for lane in &mut self.worker_lanes {
                    lane.flush_partial();
                    lane.active = false;
                }
                self.telemetry.active_router_model = None;
                self.telemetry.active_router_effort = None;
                self.telemetry.router_escalated = false;
                self.telemetry.router_spin_cut = false;
                for line in render_markdown(&format!("**Error:** {err}"), width.saturating_sub(2)) {
                    self.pending_scrollback.push(line);
                }
                self.pending_scrollback.push(Line::default());
            }
            TuiEvent::SystemNotice(msg) => {
                self.push_notice(msg);
            }
            TuiEvent::FastModeSync(fast) => {
                self.config.fast = fast;
            }
            TuiEvent::RemoteUserMessage { source, text } => {
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    let bg = surface_bg();
                    let row_style = Style::default().bg(bg);
                    let src_badge = source
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && *s != "tui")
                        .map(|s| format!("[{s}] "));
                    for (idx, line) in trimmed.lines().enumerate() {
                        let prefix = if idx == 0 { "› " } else { "  " };
                        let mut spans = vec![Span::styled(
                            prefix,
                            Style::default().fg(accent_cyan()).bg(bg).add_modifier(Modifier::BOLD),
                        )];
                        if idx == 0
                            && let Some(ref badge) = src_badge
                        {
                            spans.push(Span::styled(badge.clone(), Style::default().fg(muted_gray()).bg(bg)));
                        }
                        spans.push(Span::styled(
                            line.to_string(),
                            Style::default().bg(bg).add_modifier(Modifier::BOLD),
                        ));
                        self.pending_scrollback.push(Line::from(spans).style(row_style));
                    }
                    self.pending_scrollback.push(Line::default());
                }
            }
            TuiEvent::HistoryAssistant { text, status } => {
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    for line in render_markdown(trimmed, width.saturating_sub(2)) {
                        self.pending_scrollback.push(line);
                    }
                }
                if let Some(st) = status.as_deref().filter(|s| !s.is_empty() && *s != "done") {
                    self.pending_scrollback.push(Line::from(Span::styled(
                        format!("  [{st}]"),
                        Style::default().fg(muted_gray()),
                    )));
                }
                self.pending_scrollback.push(Line::default());
            }
            TuiEvent::SessionReset { notice } => {
                self.busy = false;
                self.status_flash = None;
                self.active_phase = "Idle".into();
                self.active_reasoning.clear();
                self.stream.clear();
                self.active_tools.clear();
                self.active_subagents.clear();
                // A canonical `/new` is the same reset as a local `/clear`: drop run-scoped
                // compaction, steering, worker-lane, router, and verifier state too.
                self.compacting = false;
                self.compaction_seq = self.compaction_seq.saturating_add(1);
                self.active_compaction_id = None;
                self.queued_steering.clear();
                self.active_run_id = None;
                self.worker_lanes.clear();
                self.focused_lane = None;
                self.telemetry.last_prompt_tokens = 0;
                self.telemetry.last_cached_tokens = 0;
                self.telemetry.last_cached_tokens_reported = false;
                self.telemetry.turns = 0;
                self.telemetry.active_router_model = None;
                self.telemetry.active_router_effort = None;
                self.telemetry.router_escalated = false;
                self.telemetry.router_spin_cut = false;
                self.telemetry.workers_completed = 0;
                self.telemetry.verifier_approves = 0;
                self.telemetry.verifier_rejects = 0;
                if let Some(msg) = notice {
                    self.push_notice(msg);
                }
            }
            TuiEvent::SessionRevoked(msg) => {
                self.busy = false;
                self.status_flash = None;
                self.active_phase = "Idle".into();
                self.active_reasoning.clear();
                self.stream.clear();
                self.active_tools.clear();
                self.active_subagents.clear();
                self.push_notice(msg);
                self.quit = true;
            }
        }
    }
}

pub fn fmt_count(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{:.1}M", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{:.1}k", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

pub fn fmt_bytes(n: usize) -> String {
    if n >= 1024 * 1024 {
        format!("{:.1}MB", n as f64 / (1024.0 * 1024.0))
    } else if n >= 1024 {
        format!("{:.1}KB", n as f64 / 1024.0)
    } else {
        format!("{n}B")
    }
}

pub fn shorten_home(path: &std::path::Path) -> String {
    let raw = path.display().to_string();
    if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        let home_str = PathBuf::from(home).display().to_string();
        if raw == home_str {
            return "~".into();
        }
        if let Some(rest) = raw.strip_prefix(&format!("{home_str}/")) {
            return format!("~/{rest}");
        }
    }
    raw
}

pub fn fmt_ms(ms: u64) -> String {
    if ms >= 1000 {
        format!("{:.2}s", ms as f64 / 1000.0)
    } else {
        format!("{ms}ms")
    }
}

fn run_id_matches(active_run_id: Option<&str>, event_run_id: Option<&str>) -> bool {
    match (active_run_id, event_run_id) {
        (Some(active), Some(ev)) => active == ev,
        // If no run scope is active yet, reject explicitly scoped stale events from prior runs.
        (None, Some(_)) => false,
        (_, None) => true,
    }
}

/// Resolve a non-orchestrator `agent` event label to its active worker lane.
/// Strictly ignores `"orchestrator"` and prefers exact `task:{instance_id}` / `task:{id}` matches.
fn find_subagent_mut<'a>(
    subagents: &'a mut [ActiveSubagent],
    agent: &str,
) -> Option<&'a mut ActiveSubagent> {
    if agent == "orchestrator" {
        return None;
    }
    if let Some(stripped) = agent.strip_prefix("task:") {
        if let Some(pos) = subagents
            .iter()
            .position(|s| s.instance_id.as_deref() == Some(stripped))
        {
            return subagents.get_mut(pos);
        }
        if let Some(pos) = subagents.iter().position(|s| s.id == stripped) {
            return subagents.get_mut(pos);
        }
    }
    if let Some(stripped) = agent.strip_prefix("worker:") {
        if let Some(pos) = subagents
            .iter()
            .position(|s| s.instance_id.as_deref() == Some(stripped))
        {
            return subagents.get_mut(pos);
        }
        if let Some(pos) = subagents.iter().position(|s| s.id == stripped) {
            return subagents.get_mut(pos);
        }
    }
    let pos = subagents
        .iter()
        .position(|s| s.instance_id.as_deref() == Some(agent) || s.id == agent)?;
    subagents.get_mut(pos)
}
