//! Canonical permanent live stateful owner session (`alex.canonical_session.v1`).
//!
//! Maintains ONE continuous owner session across every connected surface (Web tabs,
//! TUI, Voice, and persistent `/v1/chat/completions` or `/v1/responses` turns):
//! - Persisted atomically (`0600`, `O_NOFOLLOW`, temp-rename) at
//!   `<alex_dir>/runtime/session/canonical.json`.
//! - Reconciles interrupted in-flight turns cleanly on restart so restarts preserve
//!   the continuous self until an explicit `/new` (`POST /_alex/session/reset`).
//! - Broadcasts live typed SSE events (`turn.user`, `turn.delta`, `turn.reasoning`,
//!   `turn.tool_started`, `turn.tool_finished`, `turn.child_update`, `turn.done`,
//!   `turn.stopped`, `session.reset`) to all connected subscribers.

use std::path::PathBuf;
use std::sync::Mutex;

use alex_agentd::alex_llm::ChatMessage;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::broadcast;

use crate::identity_repo::{
    ensure_dir_nofollow, read_confined_regular_optional, write_confined_atomic,
};

pub const CANONICAL_SESSION_SCHEMA: &str = "alex.canonical_session.v1";
const SESSION_SUBDIR: &str = "session";
const SESSION_FILE: &str = "canonical.json";
const MAX_CANONICAL_TURNS: usize = 200;
const MAX_TOOL_OUTPUT_PREVIEW_CHARS: usize = 240;
const MAX_ARGS_SUMMARY_CHARS: usize = 160;
const EVENT_CHANNEL_CAPACITY: usize = 2048;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CanonicalToolCall {
    pub call_id: String,
    pub name: String,
    pub args_summary: String,
    pub status: String, // "running" | "done" | "error"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_preview: Option<String>,
    pub started_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CanonicalChildUpdate {
    pub child_id: String,
    pub label: String,
    pub status: String, // "queued" | "running" | "succeeded" | "failed" | "cancelled"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CanonicalTurn {
    pub id: String,
    pub turn_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_id: Option<String>,
    pub role: String, // "user" | "alex"
    pub text: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reasoning: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub status: String, // "done" | "streaming" | "stopped" | "error"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<CanonicalToolCall>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<CanonicalChildUpdate>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalSessionSnapshot {
    pub schema: String,
    pub session_id: String,
    pub rev: u64,
    pub seq: u64,
    pub busy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_turn_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_response_id: Option<String>,
    pub turns: Vec<CanonicalTurn>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalSessionEvent {
    pub seq: u64,
    pub event: String,
    pub session_id: String,
    pub ts_ms: u64,
    pub payload: Value,
}

struct InnerState {
    snapshot: CanonicalSessionSnapshot,
}

pub struct CanonicalSessionStore {
    session_dir: PathBuf,
    inner: Mutex<InnerState>,
    tx: broadcast::Sender<CanonicalSessionEvent>,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn new_canonical_session_id() -> String {
    let hex = uuid::Uuid::new_v4().simple().to_string();
    format!("canon-{}", &hex[..24])
}

fn fresh_snapshot(ts: u64) -> CanonicalSessionSnapshot {
    CanonicalSessionSnapshot {
        schema: CANONICAL_SESSION_SCHEMA.to_string(),
        session_id: new_canonical_session_id(),
        rev: 1,
        seq: 0,
        busy: false,
        active_turn_id: None,
        active_response_id: None,
        turns: Vec::new(),
        created_at_ms: ts,
        updated_at_ms: ts,
    }
}

fn truncate_chars(s: &str, max: usize) -> String {
    let mut out: String = s.chars().take(max).collect();
    if s.chars().count() > max {
        out.push('…');
    }
    out
}

fn is_child_spawning_tool(name: &str) -> bool {
    matches!(
        name,
        "task" | "spawn_agent" | "agent_spawn" | "delegate" | "delegate_task" | "subagent" | "self_diagnose"
    ) || name.contains("spawn")
        || name.contains("subagent")
        || name.contains("delegate")
}

impl CanonicalSessionStore {
    /// Open or initialize `<runtime_dir>/session/canonical.json`.
    pub fn open(runtime_dir: PathBuf) -> Result<Self> {
        ensure_dir_nofollow(&runtime_dir, Some(0o700))
            .with_context(|| format!("ensuring runtime dir {}", runtime_dir.display()))?;
        let session_dir = runtime_dir.join(SESSION_SUBDIR);
        ensure_dir_nofollow(&session_dir, Some(0o700))
            .with_context(|| format!("ensuring canonical session dir {}", session_dir.display()))?;

        let ts = now_ms();
        let mut needs_persist = false;
        let snapshot = match read_confined_regular_optional(&session_dir, SESSION_FILE)
            .ok()
            .flatten()
            .and_then(|bytes| serde_json::from_slice::<CanonicalSessionSnapshot>(&bytes).ok())
            .filter(|s| s.schema == CANONICAL_SESSION_SCHEMA && !s.session_id.is_empty())
        {
            Some(mut loaded) => {
                // Reconcile any interrupted streaming turn left behind by a crash/restart.
                let mut reconciled = false;
                for turn in &mut loaded.turns {
                    if turn.status == "streaming" {
                        turn.status = "stopped".to_string();
                        turn.updated_at_ms = ts;
                        for tc in &mut turn.tool_calls {
                            if tc.status == "running" {
                                tc.status = "error".to_string();
                                tc.ok = Some(false);
                                tc.finished_at_ms = Some(ts);
                            }
                        }
                        for ch in &mut turn.children {
                            if ch.status == "queued" || ch.status == "running" {
                                ch.status = "cancelled".to_string();
                                ch.updated_at_ms = ts;
                            }
                        }
                        reconciled = true;
                    }
                }
                if loaded.busy || loaded.active_turn_id.is_some() || reconciled {
                    loaded.busy = false;
                    loaded.active_turn_id = None;
                    loaded.active_response_id = None;
                    loaded.updated_at_ms = ts;
                    needs_persist = true;
                }
                loaded.seq = 0; // Fresh monotonic stream sequence per daemon boot.
                loaded
            }
            None => {
                needs_persist = true;
                fresh_snapshot(ts)
            }
        };

        let (tx, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        let store = Self {
            session_dir,
            inner: Mutex::new(InnerState { snapshot }),
            tx,
        };
        if needs_persist {
            let snap = store.snapshot();
            let _ = store.persist_snapshot(&snap);
        }
        Ok(store)
    }

    pub fn snapshot(&self) -> CanonicalSessionSnapshot {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot
            .clone()
    }

    /// Atomically subscribe to live events AND capture the exact matching snapshot
    /// under the same mutex so no event can ever slip between snapshot and stream.
    pub fn subscribe_with_snapshot(
        &self,
    ) -> (
        CanonicalSessionSnapshot,
        broadcast::Receiver<CanonicalSessionEvent>,
    ) {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let rx = self.tx.subscribe();
        (guard.snapshot.clone(), rx)
    }

    /// Reconstruct user/assistant `ChatMessage` history for daemon boot memory continuity.
    pub fn replay_chat_messages(&self) -> Vec<ChatMessage> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        for turn in &guard.snapshot.turns {
            let trimmed = turn.text.trim();
            if trimmed.is_empty() {
                continue;
            }
            if turn.role == "user" {
                out.push(ChatMessage::user_text(turn.text.clone()));
            } else if turn.role == "alex" && turn.status != "error" {
                out.push(ChatMessage::Assistant {
                    content: Some(turn.text.clone()),
                    reasoning_content: if turn.reasoning.is_empty() {
                        None
                    } else {
                        Some(turn.reasoning.clone())
                    },
                    tool_calls: Vec::new(),
                });
            }
        }
        out
    }

    fn persist_snapshot(&self, snap: &CanonicalSessionSnapshot) -> Result<()> {
        let bytes = serde_json::to_vec(snap).context("serializing canonical session")?;
        write_confined_atomic(&self.session_dir, SESSION_FILE, &bytes, 0o600)
            .context("persisting canonical session atomically")
    }

    fn trim_turns(turns: &mut Vec<CanonicalTurn>) {
        if turns.len() > MAX_CANONICAL_TURNS {
            let drop_count = turns.len() - MAX_CANONICAL_TURNS;
            turns.drain(0..drop_count);
        }
    }

    fn next_event(
        state: &mut CanonicalSessionSnapshot,
        event: &str,
        ts: u64,
        payload: Value,
    ) -> CanonicalSessionEvent {
        state.seq = state.seq.saturating_add(1);
        state.updated_at_ms = ts;
        CanonicalSessionEvent {
            seq: state.seq,
            event: event.to_string(),
            session_id: state.session_id.clone(),
            ts_ms: ts,
            payload,
        }
    }

    /// Record a new user message + initial streaming assistant turn, persist, and broadcast `turn.user`.
    pub fn begin_turn(
        &self,
        turn_id: &str,
        response_id: &str,
        user_text: &str,
        model: &str,
        source: &str,
    ) {
        let ts = now_ms();
        let (snap_to_persist, events) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let s = &mut guard.snapshot;
            let mut evs = Vec::with_capacity(2);

            // If a previous turn was still marked streaming (preempted), mark it stopped cleanly first.
            if let Some(prev_tid) = s.active_turn_id.take()
                && prev_tid != turn_id
                && let Some(prev) = s
                    .turns
                    .iter_mut()
                    .rev()
                    .find(|t| t.role == "alex" && t.turn_id == prev_tid && t.status == "streaming")
            {
                prev.status = "stopped".to_string();
                prev.updated_at_ms = ts;
                let prev_rid = prev.response_id.clone();
                evs.push(Self::next_event(
                    s,
                    "turn.stopped",
                    ts,
                    json!({
                        "turn_id": prev_tid,
                        "response_id": prev_rid,
                        "busy": false,
                    }),
                ));
            }

            let user_turn = CanonicalTurn {
                id: format!("user-{turn_id}"),
                turn_id: turn_id.to_string(),
                response_id: Some(response_id.to_string()),
                role: "user".to_string(),
                text: user_text.to_string(),
                reasoning: String::new(),
                model: Some(model.to_string()),
                source: Some(source.to_string()),
                status: "done".to_string(),
                error: None,
                tool_calls: Vec::new(),
                children: Vec::new(),
                created_at_ms: ts,
                updated_at_ms: ts,
            };
            let alex_turn = CanonicalTurn {
                id: format!("alex-{turn_id}"),
                turn_id: turn_id.to_string(),
                response_id: Some(response_id.to_string()),
                role: "alex".to_string(),
                text: String::new(),
                reasoning: String::new(),
                model: Some(model.to_string()),
                source: Some(source.to_string()),
                status: "streaming".to_string(),
                error: None,
                tool_calls: Vec::new(),
                children: Vec::new(),
                created_at_ms: ts,
                updated_at_ms: ts,
            };

            s.turns.push(user_turn.clone());
            s.turns.push(alex_turn.clone());
            Self::trim_turns(&mut s.turns);
            s.rev = s.rev.saturating_add(1);
            s.busy = true;
            s.active_turn_id = Some(turn_id.to_string());
            s.active_response_id = Some(response_id.to_string());

            evs.push(Self::next_event(
                s,
                "turn.user",
                ts,
                json!({
                    "turn_id": turn_id,
                    "response_id": response_id,
                    "user_turn": user_turn,
                    "alex_turn": alex_turn,
                    "busy": true,
                    "rev": s.rev,
                }),
            ));
            (s.clone(), evs)
        };

        let _ = self.persist_snapshot(&snap_to_persist);
        for ev in events {
            let _ = self.tx.send(ev);
        }
    }

    pub fn append_delta(&self, turn_id: &str, response_id: &str, delta: &str) {
        if delta.is_empty() {
            return;
        }
        let ts = now_ms();
        let ev = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let s = &mut guard.snapshot;
            if let Some(turn) = s
                .turns
                .iter_mut()
                .rev()
                .find(|t| t.role == "alex" && t.turn_id == turn_id)
            {
                turn.text.push_str(delta);
                turn.updated_at_ms = ts;
            } else {
                return;
            }
            Self::next_event(
                s,
                "turn.delta",
                ts,
                json!({
                    "turn_id": turn_id,
                    "response_id": response_id,
                    "delta": delta,
                }),
            )
        };
        let _ = self.tx.send(ev);
    }

    pub fn append_reasoning(&self, turn_id: &str, response_id: &str, delta: &str) {
        if delta.is_empty() {
            return;
        }
        let ts = now_ms();
        let ev = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let s = &mut guard.snapshot;
            if let Some(turn) = s
                .turns
                .iter_mut()
                .rev()
                .find(|t| t.role == "alex" && t.turn_id == turn_id)
            {
                turn.reasoning.push_str(delta);
                turn.updated_at_ms = ts;
            } else {
                return;
            }
            Self::next_event(
                s,
                "turn.reasoning",
                ts,
                json!({
                    "turn_id": turn_id,
                    "response_id": response_id,
                    "delta": delta,
                }),
            )
        };
        let _ = self.tx.send(ev);
    }

    pub fn record_tool_started(
        &self,
        turn_id: &str,
        response_id: &str,
        call_id: &str,
        name: &str,
        args_summary: &str,
    ) {
        let ts = now_ms();
        let args_clean = truncate_chars(args_summary, MAX_ARGS_SUMMARY_CHARS);
        let tool = CanonicalToolCall {
            call_id: call_id.to_string(),
            name: name.to_string(),
            args_summary: args_clean.clone(),
            status: "running".to_string(),
            ok: None,
            output_preview: None,
            started_at_ms: ts,
            finished_at_ms: None,
        };
        let child_opt = if is_child_spawning_tool(name) {
            Some(CanonicalChildUpdate {
                child_id: call_id.to_string(),
                label: if args_clean.is_empty() {
                    name.to_string()
                } else {
                    format!("{name} · {args_clean}")
                },
                status: "running".to_string(),
                detail: None,
                updated_at_ms: ts,
            })
        } else {
            None
        };

        let events = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let s = &mut guard.snapshot;
            let Some(turn) = s
                .turns
                .iter_mut()
                .rev()
                .find(|t| t.role == "alex" && t.turn_id == turn_id)
            else {
                return;
            };
            turn.tool_calls.push(tool.clone());
            if let Some(ref child) = child_opt {
                turn.children.push(child.clone());
            }
            turn.updated_at_ms = ts;
            let mut evs = vec![Self::next_event(
                s,
                "turn.tool_started",
                ts,
                json!({
                    "turn_id": turn_id,
                    "response_id": response_id,
                    "tool": tool,
                }),
            )];
            if let Some(child) = child_opt {
                evs.push(Self::next_event(
                    s,
                    "turn.child_update",
                    ts,
                    json!({
                        "turn_id": turn_id,
                        "response_id": response_id,
                        "child": child,
                    }),
                ));
            }
            evs
        };
        for ev in events {
            let _ = self.tx.send(ev);
        }
    }

    pub fn record_tool_finished(
        &self,
        turn_id: &str,
        response_id: &str,
        call_id: &str,
        name: &str,
        ok: bool,
        output: &str,
    ) {
        let ts = now_ms();
        let preview = if output.trim().is_empty() {
            None
        } else {
            Some(truncate_chars(output.trim(), MAX_TOOL_OUTPUT_PREVIEW_CHARS))
        };
        let (snap_to_persist, events) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let s = &mut guard.snapshot;
            let Some(turn) = s
                .turns
                .iter_mut()
                .rev()
                .find(|t| t.role == "alex" && t.turn_id == turn_id)
            else {
                return;
            };
            let finished_tool = if let Some(existing) = turn
                .tool_calls
                .iter_mut()
                .rev()
                .find(|tc| tc.call_id == call_id)
            {
                existing.status = if ok { "done" } else { "error" }.to_string();
                existing.ok = Some(ok);
                existing.output_preview = preview.clone();
                existing.finished_at_ms = Some(ts);
                existing.clone()
            } else {
                let tc = CanonicalToolCall {
                    call_id: call_id.to_string(),
                    name: name.to_string(),
                    args_summary: String::new(),
                    status: if ok { "done" } else { "error" }.to_string(),
                    ok: Some(ok),
                    output_preview: preview.clone(),
                    started_at_ms: ts,
                    finished_at_ms: Some(ts),
                };
                turn.tool_calls.push(tc.clone());
                tc
            };

            let updated_child = if let Some(ch) = turn
                .children
                .iter_mut()
                .rev()
                .find(|c| c.child_id == call_id)
            {
                ch.status = if ok { "succeeded" } else { "failed" }.to_string();
                ch.detail = preview.clone();
                ch.updated_at_ms = ts;
                Some(ch.clone())
            } else {
                None
            };

            turn.updated_at_ms = ts;
            let mut evs = vec![Self::next_event(
                s,
                "turn.tool_finished",
                ts,
                json!({
                    "turn_id": turn_id,
                    "response_id": response_id,
                    "tool": finished_tool,
                }),
            )];
            if let Some(child) = updated_child {
                evs.push(Self::next_event(
                    s,
                    "turn.child_update",
                    ts,
                    json!({
                        "turn_id": turn_id,
                        "response_id": response_id,
                        "child": child,
                    }),
                ));
            }
            (s.clone(), evs)
        };
        let _ = self.persist_snapshot(&snap_to_persist);
        for ev in events {
            let _ = self.tx.send(ev);
        }
    }

    pub fn record_child_update(
        &self,
        turn_id: &str,
        child_id: &str,
        label: &str,
        status: &str,
        detail: Option<String>,
    ) {
        let ts = now_ms();
        let (snap_to_persist, ev) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let s = &mut guard.snapshot;
            let Some(turn) = s
                .turns
                .iter_mut()
                .rev()
                .find(|t| t.role == "alex" && t.turn_id == turn_id)
            else {
                return;
            };
            let child = if let Some(existing) = turn
                .children
                .iter_mut()
                .rev()
                .find(|c| c.child_id == child_id)
            {
                if !label.is_empty() {
                    existing.label = label.to_string();
                }
                existing.status = status.to_string();
                if detail.is_some() {
                    existing.detail = detail;
                }
                existing.updated_at_ms = ts;
                existing.clone()
            } else {
                let c = CanonicalChildUpdate {
                    child_id: child_id.to_string(),
                    label: label.to_string(),
                    status: status.to_string(),
                    detail,
                    updated_at_ms: ts,
                };
                turn.children.push(c.clone());
                c
            };
            let rid = turn.response_id.clone();
            turn.updated_at_ms = ts;
            let ev = Self::next_event(
                s,
                "turn.child_update",
                ts,
                json!({
                    "turn_id": turn_id,
                    "response_id": rid,
                    "child": child,
                }),
            );
            (s.clone(), ev)
        };
        let _ = self.persist_snapshot(&snap_to_persist);
        let _ = self.tx.send(ev);
    }

    pub fn finish_turn_done(
        &self,
        turn_id: &str,
        response_id: &str,
        final_text: &str,
        final_reasoning: &str,
        model: &str,
        error: Option<&str>,
    ) {
        let ts = now_ms();
        let (snap_to_persist, ev) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let s = &mut guard.snapshot;
            let Some(turn) = s
                .turns
                .iter_mut()
                .rev()
                .find(|t| t.role == "alex" && t.turn_id == turn_id)
            else {
                return;
            };
            // Do not overwrite an already-stopped turn with `done`.
            if turn.status == "stopped" {
                return;
            }
            if !final_text.is_empty() {
                turn.text = final_text.to_string();
            }
            if !final_reasoning.is_empty() {
                turn.reasoning = final_reasoning.to_string();
            }
            turn.model = Some(model.to_string());
            turn.status = if error.is_some() && turn.text.is_empty() {
                "error".to_string()
            } else {
                "done".to_string()
            };
            turn.error = error.map(str::to_string);
            turn.updated_at_ms = ts;
            let finished = turn.clone();

            if s.active_turn_id.as_deref() == Some(turn_id) {
                s.busy = false;
                s.active_turn_id = None;
                s.active_response_id = None;
            }
            s.rev = s.rev.saturating_add(1);
            let ev = Self::next_event(
                s,
                "turn.done",
                ts,
                json!({
                    "turn_id": turn_id,
                    "response_id": response_id,
                    "turn": finished,
                    "busy": s.busy,
                    "rev": s.rev,
                }),
            );
            (s.clone(), ev)
        };
        let _ = self.persist_snapshot(&snap_to_persist);
        let _ = self.tx.send(ev);
    }

    /// Mark an active turn stopped (idempotent). Returns `Some(turn_id)` if a turn transitioned to stopped.
    pub fn finish_turn_stopped(&self, turn_id: Option<&str>) -> Option<String> {
        let ts = now_ms();
        let (snap_to_persist, ev, stopped_tid) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let s = &mut guard.snapshot;
            let target_tid = turn_id
                .map(str::to_string)
                .or_else(|| s.active_turn_id.clone())?;
            let turn = s
                .turns
                .iter_mut()
                .rev()
                .find(|t| t.role == "alex" && t.turn_id == target_tid)?;
            if turn.status != "streaming" {
                if s.active_turn_id.as_deref() == Some(target_tid.as_str()) {
                    s.busy = false;
                    s.active_turn_id = None;
                    s.active_response_id = None;
                }
                return None;
            }
            turn.status = "stopped".to_string();
            turn.updated_at_ms = ts;
            for tc in &mut turn.tool_calls {
                if tc.status == "running" {
                    tc.status = "error".to_string();
                    tc.ok = Some(false);
                    tc.finished_at_ms = Some(ts);
                }
            }
            for ch in &mut turn.children {
                if ch.status == "queued" || ch.status == "running" {
                    ch.status = "cancelled".to_string();
                    ch.updated_at_ms = ts;
                }
            }
            let stopped_turn = turn.clone();
            let rid = turn.response_id.clone();

            if s.active_turn_id.as_deref() == Some(target_tid.as_str()) {
                s.busy = false;
                s.active_turn_id = None;
                s.active_response_id = None;
            }
            s.rev = s.rev.saturating_add(1);
            let ev = Self::next_event(
                s,
                "turn.stopped",
                ts,
                json!({
                    "turn_id": target_tid,
                    "response_id": rid,
                    "turn": stopped_turn,
                    "busy": s.busy,
                    "rev": s.rev,
                }),
            );
            (s.clone(), ev, target_tid)
        };
        let _ = self.persist_snapshot(&snap_to_persist);
        let _ = self.tx.send(ev);
        Some(stopped_tid)
    }

    /// Start a clean new canonical session (`/new`), persist atomically, and broadcast `session.reset`.
    pub fn reset(&self) -> CanonicalSessionSnapshot {
        let ts = now_ms();
        let (next_snap, ev) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let prev_seq = guard.snapshot.seq;
            let mut fresh = fresh_snapshot(ts);
            fresh.seq = prev_seq;
            let reset_payload = json!({
                "session_id": fresh.session_id,
                "rev": fresh.rev,
                "busy": false,
                "turns": [],
            });
            let ev = Self::next_event(&mut fresh, "session.reset", ts, reset_payload);
            guard.snapshot = fresh.clone();
            (fresh, ev)
        };
        let _ = self.persist_snapshot(&next_snap);
        let _ = self.tx.send(ev);
        next_snap
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_runtime(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "alex-canonical-{name}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn canonical_session_persists_across_restart_and_reconciles_interrupted_turn() {
        let dir = temp_runtime("persist");
        let store = CanonicalSessionStore::open(dir.clone()).unwrap();
        let orig_sid = store.snapshot().session_id;

        store.begin_turn("t-1", "r-1", "hello alex", "alex", "web");
        store.append_delta("t-1", "r-1", "hi ");
        store.append_delta("t-1", "r-1", "felipe");
        store.record_tool_started("t-1", "r-1", "call-1", "read_file", "README.md");
        store.record_tool_finished("t-1", "r-1", "call-1", "read_file", true, "ok");
        store.finish_turn_done("t-1", "r-1", "hi felipe", "", "alex", None);

        // Start a second turn that stays mid-flight when process restarts.
        store.begin_turn("t-2", "r-2", "second turn", "alex", "web");
        store.append_delta("t-2", "r-2", "partial");

        let reopened = CanonicalSessionStore::open(dir.clone()).unwrap();
        let snap = reopened.snapshot();
        assert_eq!(snap.session_id, orig_sid);
        assert!(!snap.busy);
        assert!(snap.active_turn_id.is_none());
        assert_eq!(snap.turns.len(), 4);
        assert_eq!(snap.turns[0].text, "hello alex");
        assert_eq!(snap.turns[1].text, "hi felipe");
        assert_eq!(snap.turns[1].status, "done");
        assert_eq!(snap.turns[1].tool_calls.len(), 1);
        assert_eq!(snap.turns[3].status, "stopped");

        // Reset creates a fresh session ID and empty persisted turns.
        let after_reset = reopened.reset();
        assert_ne!(after_reset.session_id, orig_sid);
        assert!(after_reset.turns.is_empty());

        let reopened2 = CanonicalSessionStore::open(dir.clone()).unwrap();
        assert_eq!(reopened2.snapshot().session_id, after_reset.session_id);
        assert!(reopened2.snapshot().turns.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
