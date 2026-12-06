//! Model conversation context: a versioned snapshot plus a journal watermark, restored at
//! boot before any work is admitted (council/30, Astra brain:40/111/115).
//!
//! * **The fold.** `Fold::apply` is a pure function of journaled envelopes, run by the
//!   journal under the same lock as queue admission. It keeps the conversation only: a typed
//!   `user_text` or `command_submitted` becomes a user turn when its `Decision` is journaled
//!   (so refused, duplicate and observer frames never do); `input_transcript` parts become a
//!   speech turn; a reply's `agent_delta` text becomes a model turn at its `agent_done`. No
//!   log, media, command state or effect is ever in it.
//! * **The snapshot** (`context.json` next to the journal, `rth.context-snapshot/v1`) is
//!   the whole fold plus the watermark: `journal_bytes` of a COMMITTED prefix (a journal
//!   barrier reply, never an append or a seq) and that prefix's SHA-256. The fold copy and the
//!   barrier are taken at the same instant, so the prefix contains exactly what the fold
//!   covers. It is written atomically (temp, fsync, rename, directory fsync) after the barrier.
//! * **Tail rule.** At boot the journal bytes after the watermark are parsed line by line and
//!   folded with the same `apply`, whoever wrote them (this build after its last snapshot, or
//!   an older artifact after a rollback). Lines that do not parse are counted, never guessed.
//! * **Status.** `not_restored` for a missing, unreadable, incompatible (format, instance or
//!   session), stale (watermark past the journal's end) or mismatching (prefix hash)
//!   snapshot; the context then starts empty, and a new lineage begins at the current end.
//!   Otherwise the backend decides: the fake's whole model state IS this transcript, so it is
//!   `restored` (`backend_state`); Gemini can only be given the turns as text history, so it is
//!   `partial` (`text_history`) once that history was sent (`not_restored` until then), and
//!   `restored` only when the lineage holds no turns at all.
//! * **Effects are never replayed.** Restore hands the backend conversation state only.
//!   Commands keep their own interruption recovery (`commands.rs`); nothing is re-dispatched.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};

use alex_protocol::deploy::{CONTEXT_NONE, CONTEXT_PARTIAL, CONTEXT_RESTORED, ContextReport, InstanceIdentity};
use alex_protocol::{Envelope, Event, ResponseStatus, utc_ms};
use serde::{Deserialize, Serialize};

pub const SNAPSHOT_FORMAT: &str = "rth.context-snapshot/v1";
/// At most this many turns are kept; the oldest go first.
pub const MAX_TURNS: usize = 128;
/// At most this many bytes of turn text are kept; the oldest turns go first.
pub const MAX_CONTEXT_BYTES: usize = 32 * 1024;
/// One turn's text is cut at this many bytes (on a char boundary).
pub const MAX_TURN_BYTES: usize = 4 * 1024;
/// Pending inputs and open replies tracked between their records.
const MAX_PENDING: usize = 64;

/// One conversation turn, with where it came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Turn {
    /// `user` or `model`.
    pub role: String,
    pub text: String,
    /// `typed`, `command`, `speech` (provider transcription) or `reply`.
    pub kind: String,
    /// The envelope this turn was folded from (the input, or the reply's terminal).
    pub event: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_id: Option<String>,
    /// For a reply: how it ended (`completed`, `cancelled`, `failed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// For speech: whether the provider marked the transcription finished.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished: Option<bool>,
    /// For speech: `provider_turn` when the utterance began at a provider turn boundary with its
    /// predecessor unfinished, so its beginning is uncertain (it may be a late tail of the one
    /// before, Astra A-R6). Such a turn is a display segment, never restore-eligible input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boundary: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Fold {
    pub turns: VecDeque<Turn>,
    pub truncated_turns: u64,
    /// Journal offset where this lineage began (see `ContextReport::lineage_since`).
    pub lineage_since: u64,
    /// Typed inputs waiting for their Decision: (envelope id, text, kind).
    pending: VecDeque<(String, String, String)>,
    /// Replies being streamed: (response id, text so far).
    replies: VecDeque<(String, String)>,
    /// Speech being transcribed: (utterance id or "", text so far, first part envelope).
    speech: VecDeque<(String, String, String)>,
    /// Open utterances that began at a `provider_turn` boundary (uncertain beginning). Absent
    /// from older snapshots, and not written while empty, so their bytes are unchanged.
    #[serde(default, skip_serializing_if = "VecDeque::is_empty")]
    uncertain: VecDeque<String>,
}

fn clip(mut s: String) -> String {
    if s.len() > MAX_TURN_BYTES {
        let mut cut = MAX_TURN_BYTES;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
    s
}

fn bounded<T>(q: &mut VecDeque<T>, item: T) {
    q.push_back(item);
    while q.len() > MAX_PENDING {
        q.pop_front();
    }
}

impl Fold {
    pub fn starting_at(offset: u64) -> Self {
        Fold { lineage_since: offset, ..Default::default() }
    }

    fn push(&mut self, turn: Turn) {
        self.turns.push_back(Turn { text: clip(turn.text.clone()), ..turn });
        let mut bytes: usize = self.turns.iter().map(|t| t.text.len()).sum();
        while self.turns.len() > MAX_TURNS || bytes > MAX_CONTEXT_BYTES {
            let Some(old) = self.turns.pop_front() else { break };
            bytes -= old.text.len();
            self.truncated_turns += 1;
        }
    }

    /// Close every open utterance as an UNFINISHED speech turn (`finished: false`): used only
    /// at an explicit local boundary (the adapter abandoned them) and by the boot policy.
    pub fn close_open_speech(&mut self, except: Option<&str>) {
        let keep: VecDeque<_> = self.speech.iter().filter(|(k, _, _)| Some(k.as_str()) == except).cloned().collect();
        let closing: Vec<_> = self.speech.drain(..).filter(|(k, _, _)| Some(k.as_str()) != except).collect();
        self.speech = keep;
        for (key, text, event) in closing {
            let boundary = self.take_uncertain(&key);
            if !text.trim().is_empty() {
                self.push(Turn { role: "user".into(), text, kind: "speech".into(), event, response_id: None, status: None, finished: Some(false), boundary });
            }
        }
    }

    /// `provider_turn` if `key` began at one (and forget it: the utterance is closing).
    fn take_uncertain(&mut self, key: &str) -> Option<String> {
        let i = self.uncertain.iter().position(|k| k == key)?;
        self.uncertain.remove(i);
        Some("provider_turn".into())
    }

    /// Utterances still waiting for their own `final`.
    pub fn open_speech(&self) -> usize {
        self.speech.len()
    }

    /// Fold one journaled envelope (see the module docs for the rules).
    pub fn apply(&mut self, env: &Envelope) {
        match &env.event {
            Event::UserText { text, .. } if env.received.is_some() => bounded(&mut self.pending, (env.id.clone(), text.clone(), "typed".into())),
            Event::CommandSubmitted { text, .. } if env.received.is_some() => {
                bounded(&mut self.pending, (env.id.clone(), text.clone(), "command".into()))
            }
            Event::Decision { trigger_event, .. } => {
                if let Some(i) = self.pending.iter().position(|(id, _, _)| id == trigger_event) {
                    let (id, text, kind) = self.pending.remove(i).unwrap();
                    self.push(Turn { role: "user".into(), text, kind, event: id, response_id: None, status: None, finished: None, boundary: None });
                }
            }
            Event::InputTranscript { text, utterance_id, is_final, boundary, .. } => {
                // Utterances are assembled by their own id across unrelated replies and closed
                // only by their own `final`, a labelled local or provider-turn boundary, or the
                // boot policy.
                // Nothing pairs speech with a reply (brain:119/125).
                let key = utterance_id.clone().unwrap_or_default();
                if matches!(boundary.as_deref(), Some("local" | "provider_turn")) {
                    self.close_open_speech(Some(&key));
                }
                if boundary.as_deref() == Some("provider_turn") && !self.uncertain.contains(&key) {
                    bounded(&mut self.uncertain, key.clone());
                }
                match self.speech.iter_mut().find(|(k, _, _)| *k == key) {
                    Some((_, acc, _)) => {
                        if acc.len() < MAX_TURN_BYTES {
                            acc.push_str(text);
                        }
                    }
                    None => bounded(&mut self.speech, (key.clone(), text.clone(), env.id.clone())),
                }
                if *is_final == Some(true)
                    && let Some(i) = self.speech.iter().position(|(k, _, _)| *k == key)
                {
                    let (_, text, event) = self.speech.remove(i).unwrap();
                    let boundary = self.take_uncertain(&key);
                    if !text.trim().is_empty() {
                        self.push(Turn { role: "user".into(), text, kind: "speech".into(), event, response_id: None, status: None, finished: Some(true), boundary });
                    }
                }
            }
            Event::AgentDelta { response_id, text } => match self.replies.iter_mut().find(|(r, _)| r == response_id) {
                Some((_, acc)) => {
                    if acc.len() < MAX_TURN_BYTES {
                        acc.push_str(text);
                    }
                }
                None => bounded(&mut self.replies, (response_id.clone(), text.clone())),
            },
            Event::AgentDone { response_id, status } => {
                if let Some(i) = self.replies.iter().position(|(r, _)| r == response_id) {
                    let (rid, text) = self.replies.remove(i).unwrap();
                    if !text.is_empty() {
                        let status = match status {
                            ResponseStatus::Completed => "completed",
                            ResponseStatus::Cancelled => "cancelled",
                            ResponseStatus::Failed => "failed",
                        };
                        self.push(Turn {
                            role: "model".into(),
                            text,
                            kind: "reply".into(),
                            event: env.id.clone(),
                            response_id: Some(rid),
                            status: Some(status.into()),
                            finished: None,
                            boundary: None,
                        });
                    }
                }
            }
            _ => {}
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Watermark {
    pub journal_bytes: u64,
    pub prefix_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    pub snapshot_format: String,
    pub instance_id: String,
    pub session_id: String,
    pub watermark: Watermark,
    pub fold: Fold,
    pub written_utc_ms: u64,
    /// The boot that wrote it (producer id).
    pub written_by: String,
}

/// `ALEX_CONTEXT` (or legacy `RTH_CONTEXT`), else `context.json` next to the journal.
pub fn default_path(journal: &Path) -> PathBuf {
    match std::env::var_os("ALEX_CONTEXT").or_else(|| std::env::var_os("RTH_CONTEXT")) {
        Some(p) if !p.is_empty() => PathBuf::from(p),
        _ => journal.parent().unwrap_or(Path::new(".")).join("context.json"),
    }
}

/// The snapshot as read, before the journal is opened: either a candidate watermark to check
/// or why there is none.
pub enum Loaded {
    Candidate(Box<Snapshot>),
    Missing,
    Unusable(String),
}

pub fn load(path: &Path, instance: Option<&InstanceIdentity>) -> Loaded {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Loaded::Missing,
        Err(e) => return Loaded::Unusable(format!("snapshot unreadable: {e}")),
    };
    let v: serde_json::Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(e) => return Loaded::Unusable(format!("snapshot is corrupt: {e}")),
    };
    if v.get("snapshot_format").and_then(|f| f.as_str()) != Some(SNAPSHOT_FORMAT) {
        return Loaded::Unusable(format!("snapshot format {} is not {SNAPSHOT_FORMAT} (incompatible)", v.get("snapshot_format").unwrap_or(&serde_json::Value::Null)));
    }
    let snap: Snapshot = match serde_json::from_value(v) {
        Ok(s) => s,
        Err(e) => return Loaded::Unusable(format!("snapshot is corrupt: {e}")),
    };
    let Some(inst) = instance else { return Loaded::Unusable("no instance session to check the snapshot against".into()) };
    if snap.instance_id != inst.instance_id || snap.session_id != inst.session_id {
        return Loaded::Unusable(format!("snapshot belongs to {} / {}, not this instance session (incompatible)", snap.instance_id, snap.session_id));
    }
    Loaded::Candidate(Box::new(snap))
}

/// Which backend gets the context, for the status rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendKind {
    /// The fake: its model state is exactly the transcript.
    Fake,
    /// Gemini Live: only text history can be given back.
    Gemini,
    /// An OpenAI-Realtime-wire provider: only text items can be given back (no resumption).
    OpenAIRealtime,
    /// Alex-First OpenAI-compatible Chat Completions backend (`alex-llm`).
    AlexLlm,
}

impl BackendKind {
    /// How restored text reaches this provider, for restore details.
    pub fn history_wire(self) -> &'static str {
        match self {
            BackendKind::Fake => "backend state",
            BackendKind::Gemini => "clientContent text history",
            BackendKind::OpenAIRealtime => "conversation.item.create text items",
            BackendKind::AlexLlm => "OpenAI chat messages history",
        }
    }
}

/// The restore decision, from the candidate and what the journal recovery found.
pub struct Decided {
    pub fold: Fold,
    pub report: ContextReport,
}

fn none(detail: String, journal_len: u64) -> Decided {
    let report = ContextReport {
        status: CONTEXT_NONE.into(),
        method: "none".into(),
        snapshot: None,
        watermark: None,
        lineage_since: Some(journal_len),
        turns: 0,
        tail_records: 0,
        truncated_turns: 0,
        detail: format!("{detail}; context starts empty, history is retained"),
    };
    Decided { fold: Fold::starting_at(journal_len), report }
}

pub fn decide(loaded: Loaded, rec: &crate::journal::Recovery, backend: BackendKind) -> Decided {
    let snap = match loaded {
        Loaded::Missing => return none("no snapshot".into(), rec.len),
        Loaded::Unusable(why) => return none(why, rec.len),
        Loaded::Candidate(s) => s,
    };
    let w = &snap.watermark;
    if w.journal_bytes > rec.len {
        return none(format!("stale snapshot: it covers {} journal bytes, the journal has {}", w.journal_bytes, rec.len), rec.len);
    }
    if rec.prefix_sha256.as_deref() != Some(w.prefix_sha256.as_str()) {
        return none(format!("the journal's first {} bytes no longer hash to the snapshot's prefix", w.journal_bytes), rec.len);
    }
    let Some(tail) = &rec.tail else {
        return none(format!("journal tail after the watermark is over {} bytes; not folded", crate::journal::MAX_TAIL_BYTES), rec.len);
    };
    let mut fold = snap.fold.clone();
    let (mut folded, mut unreadable) = (0u64, 0u64);
    for line in tail.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        match std::str::from_utf8(line).ok().and_then(|l| serde_json::from_str::<Envelope>(l).ok()) {
            Some(env) => {
                fold.apply(&env);
                folded += 1;
            }
            None => unreadable += 1,
        }
    }
    let mut detail = format!(
        "snapshot by {} at {} journal bytes; {folded} tail records folded; lineage since journal byte {} (earlier history was never in this context)",
        snap.written_by, w.journal_bytes, fold.lineage_since
    );
    if unreadable > 0 {
        detail += &format!("; {unreadable} tail records did not parse and were skipped");
    }
    // Boot policy: utterances still open belong to the previous process's provider session,
    // which can never finish them; they become unfinished speech turns, and say so.
    let open = fold.open_speech();
    if open > 0 {
        fold.close_open_speech(None);
        detail += &format!("; {open} unfinished utterances closed at boot (finished=false)");
    }
    let turns = fold.turns.len() as u64;
    let exact = if unreadable > 0 { CONTEXT_PARTIAL } else { CONTEXT_RESTORED };
    let (status, method) = match backend {
        BackendKind::Fake => (exact, "backend_state"),
        BackendKind::Gemini | BackendKind::OpenAIRealtime | BackendKind::AlexLlm if turns == 0 => {
            detail += "; the lineage has no turns, so there is nothing to give back";
            (exact, "none")
        }
        BackendKind::Gemini | BackendKind::OpenAIRealtime | BackendKind::AlexLlm => {
            detail += &format!("; pending: the turns are sent as {} when the provider session is ready", backend.history_wire());
            (CONTEXT_NONE, "text_history")
        }
    };
    let report = ContextReport {
        status: status.into(),
        method: method.into(),
        snapshot: Some(SNAPSHOT_FORMAT.into()),
        watermark: Some(w.journal_bytes),
        lineage_since: Some(fold.lineage_since),
        turns,
        tail_records: folded,
        truncated_turns: fold.truncated_turns,
        detail,
    };
    Decided { fold, report }
}

/// Set a rejected snapshot aside (never deleted) before a new lineage overwrites the path.
pub fn set_aside(path: &Path) -> Option<PathBuf> {
    if !path.exists() {
        return None;
    }
    let aside = path.with_extension(format!("rejected-{}.json", utc_ms()));
    std::fs::rename(path, &aside).ok().map(|_| aside)
}

pub fn write(path: &Path, snap: &Snapshot) -> std::io::Result<()> {
    crate::instance::write_atomic(path, &serde_json::to_vec(snap).expect("snapshot serializes"))
}

/// The fake's deterministic memory over a context: the latest "remember …" the user said.
pub fn remembered(turns: &[Turn]) -> Option<String> {
    turns.iter().rev().filter(|t| t.role == "user").find_map(|t| {
        let lower = t.text.to_lowercase();
        let at = lower.find("remember")?;
        if lower.contains("what") && lower.contains('?') {
            return None; // a recall question, not a fact
        }
        let rest = t.text[at + "remember".len()..].trim_start_matches([':', ',', ' ']);
        let rest = rest.strip_prefix("that ").unwrap_or(rest).trim().trim_end_matches(['.', '!']);
        (!rest.is_empty()).then(|| rest.to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alex_protocol::{MonotonicClock, Received, Source, Stamper};

    fn host_text(h: &mut Stamper, text: &str) -> Envelope {
        let mut e = h.stamp(Event::UserText { request_id: "q".into(), text: text.into() }, None);
        e.received = Some(Received { by: "guest".into(), t_ns: 1 });
        e
    }

    fn decision(g: &mut Stamper, trigger: &str) -> Envelope {
        g.stamp(
            Event::Decision {
                decision_id: "d".into(),
                episode_id: "e".into(),
                trigger_event: trigger.into(),
                context_rev: 1,
                candidate_schema: "c".into(),
                candidates: vec![],
                selected: "respond".into(),
                policy: "p".into(),
                latency_ns: 0,
                training_eligibility: "unknown".into(),
                utterance_id: None,
            },
            None,
        )
    }

    #[test]
    fn the_fold_keeps_decided_inputs_and_finished_replies_only() {
        let mut h = Stamper::new(Source::Host, "host-t", Box::new(MonotonicClock::start()));
        let mut g = Stamper::new(Source::Guest, "guest-t", Box::new(MonotonicClock::start()));
        let mut f = Fold::default();
        let q1 = host_text(&mut h, "remember that the code word is heron");
        f.apply(&q1);
        assert!(f.turns.is_empty(), "no turn before the decision");
        f.apply(&decision(&mut g, &q1.id));
        f.apply(&g.stamp(Event::AgentDelta { response_id: "r1".into(), text: "OK, ".into() }, None));
        f.apply(&g.stamp(Event::AgentDelta { response_id: "r1".into(), text: "noted.".into() }, None));
        assert_eq!(f.turns.len(), 1, "an unfinished reply is not a turn yet");
        f.apply(&g.stamp(Event::AgentDone { response_id: "r1".into(), status: ResponseStatus::Completed }, None));
        // An observer's refused frame never gets a decision, so it never becomes a turn.
        f.apply(&host_text(&mut h, "remember that it is a trap"));
        assert_eq!(f.turns.iter().map(|t| (t.role.as_str(), t.text.as_str())).collect::<Vec<_>>(), vec![("user", "remember that the code word is heron"), ("model", "OK, noted.")]);
        assert_eq!(remembered(&f.turns.iter().cloned().collect::<Vec<_>>()).as_deref(), Some("the code word is heron"));
    }

    #[test]
    fn the_context_is_bounded_and_counts_what_it_dropped() {
        let mut h = Stamper::new(Source::Host, "host-t", Box::new(MonotonicClock::start()));
        let mut g = Stamper::new(Source::Guest, "guest-t", Box::new(MonotonicClock::start()));
        let mut f = Fold::default();
        for i in 0..(MAX_TURNS + 10) {
            let q = host_text(&mut h, &format!("message {i}"));
            f.apply(&q);
            f.apply(&decision(&mut g, &q.id));
        }
        assert_eq!(f.turns.len(), MAX_TURNS);
        assert_eq!(f.truncated_turns, 10);
        assert_eq!(f.turns.front().unwrap().text, "message 10");
    }

    fn speech(g: &mut Stamper, uid: &str, seq: u64, text: &str, fin: bool) -> Envelope {
        g.stamp(
            Event::InputTranscript {
                text: text.into(),
                utterance_id: Some(uid.into()),
                utterance_seq: Some(seq),
                is_final: fin.then_some(true),
                response_id: None,
                association: Some("unknown".into()),
                boundary: None,
            },
            None,
        )
    }

    /// Astra brain:125: an utterance whose parts straddle an unrelated reply is ONE user turn,
    /// closed by its own `final`; the reply is not paired with it. Snapshot + tail and a
    /// straight fold agree.
    #[test]
    fn an_utterance_split_by_an_unrelated_reply_stays_one_turn() {
        let mut g = Stamper::new(Source::Guest, "guest-t", Box::new(MonotonicClock::start()));
        let envs = vec![
            speech(&mut g, "b-u1", 0, "remember the code ", false),
            g.stamp(Event::AgentDelta { response_id: "rA".into(), text: "unrelated".into() }, None),
            g.stamp(Event::AgentDone { response_id: "rA".into(), status: ResponseStatus::Completed }, None),
            speech(&mut g, "b-u1", 1, "word is violet", true),
        ];
        let mut straight = Fold::default();
        envs.iter().for_each(|e| straight.apply(e));
        let got: Vec<_> = straight.turns.iter().map(|t| (t.role.as_str(), t.text.as_str(), t.finished)).collect();
        assert_eq!(got, vec![("model", "unrelated", None), ("user", "remember the code word is violet", Some(true))]);
        // Split at every point: a snapshot of the prefix fold, then the tail folded.
        for cut in 0..=envs.len() {
            let mut snap = Fold::default();
            envs[..cut].iter().for_each(|e| snap.apply(e));
            let mut resumed: Fold = serde_json::from_str(&serde_json::to_string(&snap).unwrap()).unwrap();
            envs[cut..].iter().for_each(|e| resumed.apply(e));
            assert_eq!(resumed, straight, "cut at {cut}");
        }
        // A local or provider-turn boundary closes the abandoned utterance as unfinished.
        for label in ["local", "provider_turn"] {
            let mut f = Fold::default();
            f.apply(&speech(&mut g, "b-u2", 0, "half a thought", false));
            let mut next = speech(&mut g, "b-u3", 0, "new", false);
            if let Event::InputTranscript { boundary, .. } = &mut next.event {
                *boundary = Some(label.into());
            }
            f.apply(&next);
            assert_eq!(f.turns.back().map(|t| (t.text.as_str(), t.finished)), Some(("half a thought", Some(false))), "{label}");
            assert_eq!(f.open_speech(), 1);
        }
    }

    /// Astra A-R6: a segment that began at a `provider_turn` boundary keeps that mark through a
    /// snapshot at every cut point and is never restore-selected, even when finished; snapshots
    /// written before the mark existed still load, and an empty mark is not written.
    #[test]
    fn an_uncertain_beginning_survives_snapshots_and_old_snapshots_still_load() {
        let mut g = Stamper::new(Source::Guest, "guest-t", Box::new(MonotonicClock::start()));
        let mut first = speech(&mut g, "b-u2", 0, "delete ", false);
        if let Event::InputTranscript { boundary, .. } = &mut first.event {
            *boundary = Some("provider_turn".into());
        }
        let envs = [speech(&mut g, "b-u1", 0, "do not ", false), first, speech(&mut g, "b-u2", 1, "everything", true)];
        let mut straight = Fold::default();
        envs.iter().for_each(|e| straight.apply(e));
        let got: Vec<_> = straight.turns.iter().map(|t| (t.text.as_str(), t.finished, t.boundary.as_deref())).collect();
        assert_eq!(got, vec![("do not ", Some(false), None), ("delete everything", Some(true), Some("provider_turn"))]);
        let turns: Vec<_> = straight.turns.iter().cloned().collect();
        assert!(crate::gemini::settled_history(&turns).0.is_empty(), "neither the prefix nor the uncertain tail is restored");
        for cut in 0..=envs.len() {
            let mut snap = Fold::default();
            envs[..cut].iter().for_each(|e| snap.apply(e));
            let mut resumed: Fold = serde_json::from_str(&serde_json::to_string(&snap).unwrap()).unwrap();
            envs[cut..].iter().for_each(|e| resumed.apply(e));
            assert_eq!(resumed, straight, "cut at {cut}");
        }
        // Old shapes: no `uncertain` on the fold, no `boundary` on a turn.
        let empty = serde_json::to_string(&Fold::default()).unwrap();
        assert!(!empty.contains("uncertain"), "{empty}");
        let old_turn = r#"{"role":"user","text":"hi","kind":"speech","event":"e","finished":true}"#;
        let t: Turn = serde_json::from_str(old_turn).unwrap();
        assert_eq!(t.boundary, None);
        assert_eq!(serde_json::to_string(&t).unwrap(), old_turn, "an unmarked turn keeps its old bytes");
    }
}
