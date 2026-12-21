//! Canonical permanent live stateful owner session (`alex.canonical_session.v1`).
//!
//! Maintains ONE continuous owner session across every connected surface (Web tabs,
//! TUI, Voice, and persistent `/v1/chat/completions` or `/v1/responses` turns):
//! - Persisted atomically (`0600`, `O_NOFOLLOW`, temp-rename) at
//!   `<alex_dir>/runtime/session/canonical.json`.
//! - Reconciles interrupted in-flight turns cleanly on restart so restarts preserve
//!   the continuous self until an explicit `/new` (`POST /_alex/session/reset`).
//! - Broadcasts live typed SSE events (`turn.user`, `turn.delta`, `turn.reasoning`,
//!   `turn.tool_started`, `turn.tool_finished`, `turn.child_started`, `turn.child_delta`,
//!   `turn.child_tool_started`, `turn.child_tool_finished`, `turn.child_finished`,
//!   `turn.child_update`, `turn.done`, `turn.stopped`, `session.reset`) to all connected
//!   subscribers so every open window sees identical clickable tool pills and Live
//!   Sub-Agent Session Inspector Drawers in lockstep.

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
const MAX_TOOL_OUTPUT_PREVIEW_CHARS: usize = 320;
const MAX_ARGS_SUMMARY_CHARS: usize = 240;
const MAX_CHILD_TRANSCRIPT_CHARS: usize = 32_768;
const EVENT_CHANNEL_CAPACITY: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CanonicalChildMeta {
    pub child_id: String,
    pub label: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_preview: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CanonicalToolCall {
    pub call_id: String,
    pub name: String,
    #[serde(default)]
    pub args_summary: String,
    pub status: String, // "running" | "done" | "error"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_preview: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child: Option<CanonicalChildMeta>,
    pub started_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_ms: Option<u64>,
}

fn default_child_kind() -> String {
    "subagent".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CanonicalChildUpdate {
    pub child_id: String,
    pub label: String,
    #[serde(default = "default_child_kind")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_preview: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_prompt: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub transcript: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reasoning: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_detail: Option<String>,
    pub status: String, // "working" | "done" | "error"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub calls: Vec<CanonicalToolCall>,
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
    epoch: u64,
    snapshot: CanonicalSessionSnapshot,
}

struct PersistCursor {
    epoch: u64,
    session_id: String,
    rev: u64,
    seq: u64,
}

pub struct CanonicalSessionStore {
    session_dir: PathBuf,
    inner: Mutex<InnerState>,
    persist_lock: Mutex<PersistCursor>,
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

fn append_bounded(buf: &mut String, delta: &str, max_chars: usize) {
    if delta.is_empty() || buf.chars().count() >= max_chars {
        return;
    }
    let remaining = max_chars.saturating_sub(buf.chars().count());
    buf.extend(delta.chars().take(remaining));
}

fn ensure_child_mut<'a>(
    turn: &'a mut CanonicalTurn,
    child_id: &str,
    ts: u64,
) -> &'a mut CanonicalChildUpdate {
    if let Some(pos) = turn.children.iter().position(|c| c.child_id == child_id) {
        return &mut turn.children[pos];
    }
    turn.children.push(CanonicalChildUpdate {
        child_id: child_id.to_string(),
        label: child_id.to_string(),
        kind: default_child_kind(),
        slot: None,
        task_preview: None,
        task_prompt: None,
        transcript: String::new(),
        reasoning: String::new(),
        summary: None,
        duration_ms: None,
        status_detail: None,
        status: "working".to_string(),
        detail: None,
        calls: Vec::new(),
        updated_at_ms: ts,
    });
    turn.children.last_mut().expect("child just pushed")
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
            .with_context(|| {
                format!(
                    "reading canonical session {}",
                    session_dir.join(SESSION_FILE).display()
                )
            })? {
            Some(bytes) => {
                let mut loaded: CanonicalSessionSnapshot = serde_json::from_slice(&bytes)
                    .with_context(|| {
                        format!(
                            "corrupt canonical session {}",
                            session_dir.join(SESSION_FILE).display()
                        )
                    })?;
                if loaded.schema != CANONICAL_SESSION_SCHEMA || loaded.session_id.is_empty() {
                    anyhow::bail!(
                        "invalid canonical session schema/id in {}",
                        session_dir.join(SESSION_FILE).display()
                    );
                }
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
                            if ch.status == "working" || ch.status == "queued" || ch.status == "running" {
                                ch.status = "error".to_string();
                                ch.status_detail = Some("cancelled".to_string());
                                ch.updated_at_ms = ts;
                            }
                            for cc in &mut ch.calls {
                                if cc.status == "running" {
                                    cc.status = "error".to_string();
                                    cc.ok = Some(false);
                                    cc.finished_at_ms = Some(ts);
                                }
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
        let init_cursor = PersistCursor {
            epoch: 0,
            session_id: snapshot.session_id.clone(),
            rev: snapshot.rev,
            seq: snapshot.seq,
        };
        let store = Self {
            session_dir,
            inner: Mutex::new(InnerState { epoch: 0, snapshot }),
            persist_lock: Mutex::new(init_cursor),
            tx,
        };
        if needs_persist {
            let snap = store.snapshot();
            store.persist_snapshot(&snap, 0)?;
        }
        Ok(store)
    }

    /// Return a monotonically safe starting `turn_seq` strictly greater than any persisted turn ID.
    pub fn next_turn_seq_hint(&self) -> u64 {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut max_seen: u64 = guard.snapshot.turns.len() as u64;
        for turn in &guard.snapshot.turns {
            if let Some(tail) = turn.turn_id.rsplit('-').next()
                && let Ok(n) = tail.parse::<u64>()
            {
                max_seen = max_seen.max(n);
            }
        }
        max_seen.saturating_add(1).max(1)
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

    fn persist_snapshot(&self, snap: &CanonicalSessionSnapshot, epoch: u64) -> Result<()> {
        let mut cursor = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        // Prevent out-of-order concurrent writers (or pre-reset writers) from clobbering a newer snapshot on disk.
        if epoch < cursor.epoch
            || (epoch == cursor.epoch
                && cursor.session_id == snap.session_id
                && (snap.rev < cursor.rev || (snap.rev == cursor.rev && snap.seq < cursor.seq)))
        {
            return Ok(());
        }
        let bytes = serde_json::to_vec(snap).context("serializing canonical session")?;
        write_confined_atomic(&self.session_dir, SESSION_FILE, &bytes, 0o600)
            .context("persisting canonical session atomically")?;
        cursor.epoch = epoch;
        cursor.session_id = snap.session_id.clone();
        cursor.rev = snap.rev;
        cursor.seq = snap.seq;
        Ok(())
    }

    fn persist_best_effort(&self, snap: &CanonicalSessionSnapshot, epoch: u64, op: &str) {
        if let Err(err) = self.persist_snapshot(snap, epoch) {
            eprintln!("warn: canonical session persist failed during {op}: {err:#}");
        }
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
        let (snap_to_persist, epoch, events) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let epoch = guard.epoch;
            let s = &mut guard.snapshot;
            let mut evs = Vec::with_capacity(2);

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
            (s.clone(), epoch, evs)
        };

        self.persist_best_effort(&snap_to_persist, epoch, "begin_turn");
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
        self.record_tool_started_rich(turn_id, response_id, call_id, name, args_summary, None);
    }

    pub fn record_tool_started_rich(
        &self,
        turn_id: &str,
        response_id: &str,
        call_id: &str,
        name: &str,
        args_preview: &str,
        child: Option<CanonicalChildMeta>,
    ) {
        let ts = now_ms();
        let args_clean = truncate_chars(args_preview, MAX_ARGS_SUMMARY_CHARS);
        let tool = CanonicalToolCall {
            call_id: call_id.to_string(),
            name: name.to_string(),
            args_summary: args_clean,
            status: "running".to_string(),
            ok: None,
            duration_ms: None,
            output_preview: None,
            child: child.clone(),
            started_at_ms: ts,
            finished_at_ms: None,
        };

        let ev = {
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
            if let Some(existing) = turn.tool_calls.iter_mut().find(|tc| tc.call_id == call_id) {
                *existing = tool.clone();
            } else {
                turn.tool_calls.push(tool.clone());
            }
            if let Some(ref meta) = child {
                let ch = ensure_child_mut(turn, &meta.child_id, ts);
                if !meta.label.is_empty() {
                    ch.label = meta.label.clone();
                }
                if !meta.kind.is_empty() {
                    ch.kind = meta.kind.clone();
                }
                if meta.slot.is_some() {
                    ch.slot = meta.slot.clone();
                }
                if let Some(ref tp) = meta.task_preview {
                    ch.task_preview = Some(tp.clone());
                    if ch.task_prompt.is_none() {
                        ch.task_prompt = Some(tp.clone());
                    }
                }
                ch.status = "working".to_string();
                ch.updated_at_ms = ts;
                if let Some(existing) = ch.calls.iter_mut().find(|c| c.call_id == call_id) {
                    *existing = tool.clone();
                } else {
                    ch.calls.push(tool.clone());
                }
            }
            turn.updated_at_ms = ts;
            Self::next_event(
                s,
                "turn.tool_started",
                ts,
                json!({
                    "turn_id": turn_id,
                    "response_id": response_id,
                    "tool": tool,
                }),
            )
        };
        let _ = self.tx.send(ev);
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
        self.record_tool_finished_rich(turn_id, response_id, call_id, name, ok, 0, output, None);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_tool_finished_rich(
        &self,
        turn_id: &str,
        response_id: &str,
        call_id: &str,
        name: &str,
        ok: bool,
        duration_ms: u64,
        output_preview: &str,
        child: Option<CanonicalChildMeta>,
    ) {
        let ts = now_ms();
        let preview = if output_preview.trim().is_empty() {
            None
        } else {
            Some(truncate_chars(output_preview.trim(), MAX_TOOL_OUTPUT_PREVIEW_CHARS))
        };
        let (snap_to_persist, epoch, ev) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let epoch = guard.epoch;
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
                existing.duration_ms = Some(duration_ms);
                existing.output_preview = preview.clone();
                if child.is_some() {
                    existing.child = child.clone();
                }
                existing.finished_at_ms = Some(ts);
                existing.clone()
            } else {
                let tc = CanonicalToolCall {
                    call_id: call_id.to_string(),
                    name: name.to_string(),
                    args_summary: String::new(),
                    status: if ok { "done" } else { "error" }.to_string(),
                    ok: Some(ok),
                    duration_ms: Some(duration_ms),
                    output_preview: preview.clone(),
                    child: child.clone(),
                    started_at_ms: ts,
                    finished_at_ms: Some(ts),
                };
                turn.tool_calls.push(tc.clone());
                tc
            };

            if let Some(ref meta) = finished_tool.child {
                let ch = ensure_child_mut(turn, &meta.child_id, ts);
                if !meta.label.is_empty() {
                    ch.label = meta.label.clone();
                }
                if meta.slot.is_some() {
                    ch.slot = meta.slot.clone();
                }
                if let Some(existing) = ch.calls.iter_mut().find(|c| c.call_id == call_id) {
                    *existing = finished_tool.clone();
                } else {
                    ch.calls.push(finished_tool.clone());
                }
                if ch.calls.iter().any(|c| c.status == "running") {
                    ch.status = "working".to_string();
                } else if ch.calls.iter().any(|c| c.status == "error") {
                    ch.status = "error".to_string();
                } else {
                    ch.status = "done".to_string();
                }
                ch.updated_at_ms = ts;
            }

            turn.updated_at_ms = ts;
            let ev = Self::next_event(
                s,
                "turn.tool_finished",
                ts,
                json!({
                    "turn_id": turn_id,
                    "response_id": response_id,
                    "tool": finished_tool,
                }),
            );
            (s.clone(), epoch, ev)
        };
        self.persist_best_effort(&snap_to_persist, epoch, "record_tool_finished");
        let _ = self.tx.send(ev);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_child_started(
        &self,
        turn_id: &str,
        response_id: &str,
        child_id: &str,
        label: &str,
        kind: &str,
        task: &str,
        slot_id: Option<&str>,
    ) {
        let ts = now_ms();
        let preview = if task.is_empty() {
            None
        } else {
            Some(truncate_chars(task, 140))
        };
        let (snap_to_persist, epoch, ev) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let epoch = guard.epoch;
            let s = &mut guard.snapshot;
            let Some(turn) = s
                .turns
                .iter_mut()
                .rev()
                .find(|t| t.role == "alex" && t.turn_id == turn_id)
            else {
                return;
            };
            let ch = ensure_child_mut(turn, child_id, ts);
            if !label.is_empty() {
                ch.label = label.to_string();
            }
            if !kind.is_empty() {
                ch.kind = kind.to_string();
            }
            if let Some(slot) = slot_id.filter(|v| !v.is_empty()) {
                ch.slot = Some(slot.to_string());
            }
            if !task.is_empty() {
                ch.task_prompt = Some(task.to_string());
                ch.task_preview = preview;
            }
            ch.status = "working".to_string();
            ch.updated_at_ms = ts;
            let child_snap = ch.clone();
            turn.updated_at_ms = ts;
            let ev = Self::next_event(
                s,
                "turn.child_started",
                ts,
                json!({
                    "turn_id": turn_id,
                    "response_id": response_id,
                    "child_id": child_id,
                    "label": child_snap.label,
                    "kind": child_snap.kind,
                    "task": task,
                    "slot_id": child_snap.slot,
                    "child": child_snap,
                }),
            );
            (s.clone(), epoch, ev)
        };
        self.persist_best_effort(&snap_to_persist, epoch, "record_child_started");
        let _ = self.tx.send(ev);
    }

    pub fn record_child_delta(
        &self,
        turn_id: &str,
        response_id: &str,
        child_id: &str,
        text_delta: Option<&str>,
        reasoning_delta: Option<&str>,
    ) {
        if text_delta.is_none_or(str::is_empty) && reasoning_delta.is_none_or(str::is_empty) {
            return;
        }
        let ts = now_ms();
        let ev = {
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
            let ch = ensure_child_mut(turn, child_id, ts);
            if let Some(td) = text_delta {
                append_bounded(&mut ch.transcript, td, MAX_CHILD_TRANSCRIPT_CHARS);
            }
            if let Some(rd) = reasoning_delta {
                append_bounded(&mut ch.reasoning, rd, MAX_CHILD_TRANSCRIPT_CHARS);
            }
            ch.status = "working".to_string();
            ch.updated_at_ms = ts;
            turn.updated_at_ms = ts;
            Self::next_event(
                s,
                "turn.child_delta",
                ts,
                json!({
                    "turn_id": turn_id,
                    "response_id": response_id,
                    "child_id": child_id,
                    "text_delta": text_delta,
                    "reasoning_delta": reasoning_delta,
                }),
            )
        };
        let _ = self.tx.send(ev);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_child_tool_started(
        &self,
        turn_id: &str,
        response_id: &str,
        child_id: &str,
        call_id: &str,
        tool: &str,
        args_preview: &str,
        slot_id: Option<&str>,
    ) {
        let ts = now_ms();
        let args_clean = truncate_chars(args_preview, MAX_ARGS_SUMMARY_CHARS);
        let ev = {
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
            let ch = ensure_child_mut(turn, child_id, ts);
            if let Some(slot) = slot_id.filter(|v| !v.is_empty()) {
                ch.slot = Some(slot.to_string());
            }
            let call_rec = CanonicalToolCall {
                call_id: call_id.to_string(),
                name: tool.to_string(),
                args_summary: args_clean.clone(),
                status: "running".to_string(),
                ok: None,
                duration_ms: None,
                output_preview: None,
                child: Some(CanonicalChildMeta {
                    child_id: ch.child_id.clone(),
                    label: ch.label.clone(),
                    kind: ch.kind.clone(),
                    slot: ch.slot.clone(),
                    task_preview: ch.task_preview.clone(),
                }),
                started_at_ms: ts,
                finished_at_ms: None,
            };
            if let Some(existing) = ch.calls.iter_mut().find(|c| c.call_id == call_id) {
                *existing = call_rec.clone();
            } else {
                ch.calls.push(call_rec.clone());
            }
            ch.status = "working".to_string();
            ch.updated_at_ms = ts;
            turn.updated_at_ms = ts;
            Self::next_event(
                s,
                "turn.child_tool_started",
                ts,
                json!({
                    "turn_id": turn_id,
                    "response_id": response_id,
                    "child_id": child_id,
                    "call_id": call_id,
                    "tool": tool,
                    "args_preview": args_clean,
                    "slot_id": slot_id,
                    "call": call_rec,
                }),
            )
        };
        let _ = self.tx.send(ev);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_child_tool_finished(
        &self,
        turn_id: &str,
        response_id: &str,
        child_id: &str,
        call_id: &str,
        tool: &str,
        ok: bool,
        duration_ms: u64,
        output_preview: &str,
        slot_id: Option<&str>,
    ) {
        let ts = now_ms();
        let preview = if output_preview.trim().is_empty() {
            None
        } else {
            Some(truncate_chars(output_preview.trim(), MAX_TOOL_OUTPUT_PREVIEW_CHARS))
        };
        let (snap_to_persist, epoch, ev) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let epoch = guard.epoch;
            let s = &mut guard.snapshot;
            let Some(turn) = s
                .turns
                .iter_mut()
                .rev()
                .find(|t| t.role == "alex" && t.turn_id == turn_id)
            else {
                return;
            };
            let ch = ensure_child_mut(turn, child_id, ts);
            if let Some(slot) = slot_id.filter(|v| !v.is_empty()) {
                ch.slot = Some(slot.to_string());
            }
            let meta = CanonicalChildMeta {
                child_id: ch.child_id.clone(),
                label: ch.label.clone(),
                kind: ch.kind.clone(),
                slot: ch.slot.clone(),
                task_preview: ch.task_preview.clone(),
            };
            let call_rec = if let Some(existing) = ch.calls.iter_mut().find(|c| c.call_id == call_id) {
                existing.status = if ok { "done" } else { "error" }.to_string();
                existing.ok = Some(ok);
                existing.duration_ms = Some(duration_ms);
                existing.output_preview = preview.clone();
                existing.finished_at_ms = Some(ts);
                existing.clone()
            } else {
                let rec = CanonicalToolCall {
                    call_id: call_id.to_string(),
                    name: tool.to_string(),
                    args_summary: String::new(),
                    status: if ok { "done" } else { "error" }.to_string(),
                    ok: Some(ok),
                    duration_ms: Some(duration_ms),
                    output_preview: preview.clone(),
                    child: Some(meta),
                    started_at_ms: ts,
                    finished_at_ms: Some(ts),
                };
                ch.calls.push(rec.clone());
                rec
            };
            ch.updated_at_ms = ts;
            turn.updated_at_ms = ts;
            let ev = Self::next_event(
                s,
                "turn.child_tool_finished",
                ts,
                json!({
                    "turn_id": turn_id,
                    "response_id": response_id,
                    "child_id": child_id,
                    "call_id": call_id,
                    "tool": tool,
                    "ok": ok,
                    "duration_ms": duration_ms,
                    "output_preview": preview,
                    "slot_id": slot_id,
                    "call": call_rec,
                }),
            );
            (s.clone(), epoch, ev)
        };
        self.persist_best_effort(&snap_to_persist, epoch, "record_child_tool_finished");
        let _ = self.tx.send(ev);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_child_finished(
        &self,
        turn_id: &str,
        response_id: &str,
        child_id: &str,
        status_detail: &str,
        ok: bool,
        summary: &str,
        duration_ms: u64,
        slot_id: Option<&str>,
    ) {
        let ts = now_ms();
        let summary_opt = if summary.trim().is_empty() {
            None
        } else {
            Some(truncate_chars(summary.trim(), 2048))
        };
        let (snap_to_persist, epoch, ev) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let epoch = guard.epoch;
            let s = &mut guard.snapshot;
            let Some(turn) = s
                .turns
                .iter_mut()
                .rev()
                .find(|t| t.role == "alex" && t.turn_id == turn_id)
            else {
                return;
            };
            let ch = ensure_child_mut(turn, child_id, ts);
            if let Some(slot) = slot_id.filter(|v| !v.is_empty()) {
                ch.slot = Some(slot.to_string());
            }
            ch.status = if ok { "done" } else { "error" }.to_string();
            ch.status_detail = Some(status_detail.to_string());
            ch.summary = summary_opt.clone();
            ch.detail = summary_opt.clone();
            ch.duration_ms = Some(duration_ms);
            ch.updated_at_ms = ts;
            let child_snap = ch.clone();
            turn.updated_at_ms = ts;
            let ev = Self::next_event(
                s,
                "turn.child_finished",
                ts,
                json!({
                    "turn_id": turn_id,
                    "response_id": response_id,
                    "child_id": child_id,
                    "status": status_detail,
                    "ok": ok,
                    "summary": summary_opt,
                    "duration_ms": duration_ms,
                    "slot_id": child_snap.slot,
                    "child": child_snap,
                }),
            );
            (s.clone(), epoch, ev)
        };
        self.persist_best_effort(&snap_to_persist, epoch, "record_child_finished");
        let _ = self.tx.send(ev);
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
        let (snap_to_persist, epoch, ev) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let epoch = guard.epoch;
            let s = &mut guard.snapshot;
            let Some(turn) = s
                .turns
                .iter_mut()
                .rev()
                .find(|t| t.role == "alex" && t.turn_id == turn_id)
            else {
                return;
            };
            let ch = ensure_child_mut(turn, child_id, ts);
            if !label.is_empty() {
                ch.label = label.to_string();
            }
            ch.status = match status {
                "queued" | "running" | "working" => "working",
                "succeeded" | "done" => "done",
                _ => "error",
            }
            .to_string();
            ch.status_detail = Some(status.to_string());
            if detail.is_some() {
                ch.detail = detail.clone();
                if ch.summary.is_none() {
                    ch.summary = detail;
                }
            }
            ch.updated_at_ms = ts;
            let child = ch.clone();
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
            (s.clone(), epoch, ev)
        };
        self.persist_best_effort(&snap_to_persist, epoch, "record_child_update");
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
        let (snap_to_persist, epoch, ev) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let epoch = guard.epoch;
            let s = &mut guard.snapshot;
            let Some(turn) = s
                .turns
                .iter_mut()
                .rev()
                .find(|t| t.role == "alex" && t.turn_id == turn_id)
            else {
                return;
            };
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
            (s.clone(), epoch, ev)
        };
        self.persist_best_effort(&snap_to_persist, epoch, "finish_turn_done");
        let _ = self.tx.send(ev);
    }

    /// Mark an active turn stopped (idempotent). Returns `Some(turn_id)` if a turn transitioned to stopped.
    pub fn finish_turn_stopped(&self, turn_id: Option<&str>) -> Option<String> {
        let ts = now_ms();
        let (snap_to_persist, epoch, ev, stopped_tid) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let epoch = guard.epoch;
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
                if ch.status == "working" || ch.status == "queued" || ch.status == "running" {
                    ch.status = "error".to_string();
                    ch.status_detail = Some("cancelled".to_string());
                    ch.updated_at_ms = ts;
                }
                for cc in &mut ch.calls {
                    if cc.status == "running" {
                        cc.status = "error".to_string();
                        cc.ok = Some(false);
                        cc.finished_at_ms = Some(ts);
                    }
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
            (s.clone(), epoch, ev, target_tid)
        };
        self.persist_best_effort(&snap_to_persist, epoch, "finish_turn_stopped");
        let _ = self.tx.send(ev);
        Some(stopped_tid)
    }

    /// Start a clean new canonical session (`/new`), persist atomically BEFORE committing memory,
    /// and broadcast `session.reset`. Returns `Err` without mutating in-memory state if disk write fails.
    pub fn reset(&self) -> Result<CanonicalSessionSnapshot> {
        let ts = now_ms();
        // Serialize disk persistence with any in-flight writers so a stale write cannot win the race,
        // and verify durable atomic persistence BEFORE swapping in-memory state or broadcasting reset.
        let mut cursor = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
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
            let next_epoch = guard.epoch.saturating_add(1);
            let bytes = serde_json::to_vec(&fresh).context("serializing reset canonical session")?;
            write_confined_atomic(&self.session_dir, SESSION_FILE, &bytes, 0o600)
                .context("persisting reset canonical session atomically")?;
            cursor.epoch = next_epoch;
            cursor.session_id = fresh.session_id.clone();
            cursor.rev = fresh.rev;
            cursor.seq = fresh.seq;
            guard.epoch = next_epoch;
            guard.snapshot = fresh.clone();
            (fresh, ev)
        };
        drop(cursor);
        let _ = self.tx.send(ev);
        Ok(next_snap)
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
        store.record_child_started("t-1", "r-1", "m-1", "Meeseeks #1", "subagent", "Audit repo", Some("slot-1"));
        store.record_child_delta("t-1", "r-1", "m-1", Some("Checking files..."), Some("thinking"));
        store.record_child_tool_started("t-1", "r-1", "m-1", "mc-1", "read_file", "Cargo.toml", Some("slot-1"));
        store.record_child_tool_finished("t-1", "r-1", "m-1", "mc-1", "read_file", true, 12, "ok", Some("slot-1"));
        store.record_child_finished("t-1", "r-1", "m-1", "completed", true, "All clean", 45, Some("slot-1"));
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
        assert_eq!(snap.turns[1].children.len(), 1);
        assert_eq!(snap.turns[1].children[0].transcript, "Checking files...");
        assert_eq!(snap.turns[1].children[0].calls.len(), 1);
        assert_eq!(snap.turns[1].children[0].status, "done");
        assert_eq!(snap.turns[3].status, "stopped");

        // Reset creates a fresh session ID and empty persisted turns.
        let after_reset = reopened.reset().unwrap();
        assert_ne!(after_reset.session_id, orig_sid);
        assert!(after_reset.turns.is_empty());

        let reopened2 = CanonicalSessionStore::open(dir.clone()).unwrap();
        assert_eq!(reopened2.snapshot().session_id, after_reset.session_id);
        assert!(reopened2.snapshot().turns.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn canonical_session_next_turn_seq_hint_and_reset_fail_closed_on_disk_error() {
        let dir = temp_runtime("reset-fail");
        let store = CanonicalSessionStore::open(dir.clone()).unwrap();
        store.begin_turn("alex-cmd-boot1-7", "r-7", "hello", "alex", "web");
        store.finish_turn_done("alex-cmd-boot1-7", "r-7", "world", "", "alex", None);

        let reopened = CanonicalSessionStore::open(dir.clone()).unwrap();
        assert!(reopened.next_turn_seq_hint() >= 8);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let session_dir = dir.join(SESSION_SUBDIR);
            let orig_sid = reopened.snapshot().session_id;
            let (_, mut rx) = reopened.subscribe_with_snapshot();
            std::fs::set_permissions(&session_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
            let res = reopened.reset();
            std::fs::set_permissions(&session_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

            assert!(res.is_err(), "reset must fail when canonical.json cannot be persisted");
            assert_eq!(
                reopened.snapshot().session_id,
                orig_sid,
                "failed reset must NOT mutate in-memory session_id"
            );
            assert_eq!(
                reopened.snapshot().turns.len(),
                2,
                "failed reset must NOT discard in-memory turns"
            );
            assert!(
                rx.try_recv().is_err(),
                "failed reset must NOT broadcast a fake session.reset event"
            );
        }

        // Corrupt canonical.json must fail closed on open() and NEVER silently overwrite the file.
        let corrupt_dir = temp_runtime("corrupt-open");
        let corrupt_session_dir = corrupt_dir.join(SESSION_SUBDIR);
        std::fs::create_dir_all(&corrupt_session_dir).unwrap();
        let corrupt_path = corrupt_session_dir.join(SESSION_FILE);
        std::fs::write(&corrupt_path, b"{not valid json").unwrap();
        assert!(
            CanonicalSessionStore::open(corrupt_dir.clone()).is_err(),
            "open() must fail closed on corrupt canonical.json instead of overwriting it"
        );
        assert_eq!(
            std::fs::read(&corrupt_path).unwrap(),
            b"{not valid json",
            "open() must leave corrupt canonical.json untouched for forensic recovery"
        );
        let _ = std::fs::remove_dir_all(&corrupt_dir);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn canonical_session_two_subscribers_receive_identical_live_events_and_reset() {
        let dir = temp_runtime("multi-sub");
        let store = CanonicalSessionStore::open(dir.clone()).unwrap();
        let (snap_a, mut rx_a) = store.subscribe_with_snapshot();
        let (snap_b, mut rx_b) = store.subscribe_with_snapshot();
        assert_eq!(snap_a.session_id, snap_b.session_id);

        store.begin_turn("t-live", "r-live", "check repo", "alex", "tui");
        store.record_tool_started("t-live", "r-live", "c-1", "read", "Cargo.toml");
        store.record_tool_finished("t-live", "r-live", "c-1", "read", true, "ok");
        store.record_child_started("t-live", "r-live", "ch-1", "Audit", "subagent", "scan", Some("slot-1"));
        store.record_child_delta("t-live", "r-live", "ch-1", Some("working"), None);
        store.record_child_finished("t-live", "r-live", "ch-1", "completed", true, "done", 22, Some("slot-1"));
        store.append_reasoning("t-live", "r-live", "thinking");
        store.append_delta("t-live", "r-live", "All good!");
        store.finish_turn_done("t-live", "r-live", "All good!", "thinking", "alex", None);
        let reset_snap = store.reset().unwrap();

        let expected = [
            "turn.user",
            "turn.tool_started",
            "turn.tool_finished",
            "turn.child_started",
            "turn.child_delta",
            "turn.child_finished",
            "turn.reasoning",
            "turn.delta",
            "turn.done",
            "session.reset",
        ];
        for name in expected {
            let ev_a = rx_a.recv().await.unwrap();
            let ev_b = rx_b.recv().await.unwrap();
            assert_eq!(ev_a.event, name);
            assert_eq!(ev_b.event, name);
            assert_eq!(ev_a.seq, ev_b.seq);
        }
        assert_ne!(reset_snap.session_id, snap_a.session_id);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
