//! Zero-dependency structured event capture interface (`alex.event.v1`).
//!
//! Shared across Core (`alex-harness`), CLI/TUI, `alex-serve` (`runtime/state.db` in Track 2),
//! and out-of-process plugins so turns, tool calls, child events, compactions, and task receipts
//! flow through ONE uniform contract without pulling SQLite or HTTP servers into Core.

use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::utc_ms;

/// Canonical schema identifier for structured event records.
pub const EVENT_RECORD_SCHEMA_V1: &str = "alex.event.v1";

/// Origin/provenance of an event record (aligned with `alex.trace.v1`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventProvenance {
    #[default]
    User,
    Trainer,
    Benchmark,
    #[serde(rename = "self")]
    SelfRun,
    System,
}

/// Typed structured event payload captured by `EventSink` implementations.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EventPayload {
    TurnStarted {
        model: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thinking: Option<String>,
        step: u64,
    },
    TurnCompleted {
        step: u64,
        status: String,
        prompt_tokens: u64,
        cached_tokens: u64,
        completion_tokens: u64,
        reasoning_tokens: u64,
        wall_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        finish_reason: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        content: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reasoning: Option<String>,
    },
    ToolStarted {
        step: u64,
        call_id: String,
        name: String,
        args: String,
    },
    ToolFinished {
        step: u64,
        call_id: String,
        name: String,
        ok: bool,
        wall_ms: u64,
        output_bytes: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error_class: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        media_sha256: Vec<String>,
    },
    ChildEvent {
        child_id: String,
        label: String,
        child_kind: String,
        status: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<Value>,
    },
    Compaction {
        step: u64,
        zone: String,
        stage: String,
        before_tokens: u64,
        after_tokens: u64,
        wall_ms: u64,
    },
    TaskReceipt {
        executor: String,
        exit_reason: String,
        wall_ms: u64,
        human_intervened: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repo_rev_before: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repo_rev_after: Option<String>,
        #[serde(default, skip_serializing_if = "Value::is_null")]
        metadata: Value,
    },
    Custom {
        event_type: String,
        #[serde(default)]
        data: Value,
    },
}

/// One structured event record emitted into an `EventSink`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventRecord {
    pub schema: String,
    pub ts_utc_ms: u64,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_task_id: Option<String>,
    #[serde(default)]
    pub provenance: EventProvenance,
    #[serde(flatten)]
    pub payload: EventPayload,
}

impl EventRecord {
    pub fn new(session_id: impl Into<String>, payload: EventPayload) -> Self {
        Self {
            schema: EVENT_RECORD_SCHEMA_V1.to_string(),
            ts_utc_ms: utc_ms(),
            session_id: session_id.into(),
            turn_id: None,
            task_id: None,
            parent_task_id: None,
            provenance: EventProvenance::User,
            payload,
        }
    }

    pub fn with_turn_id(mut self, turn_id: impl Into<String>) -> Self {
        self.turn_id = Some(turn_id.into());
        self
    }

    pub fn with_task_id(mut self, task_id: impl Into<String>) -> Self {
        self.task_id = Some(task_id.into());
        self
    }

    pub fn with_parent_task_id(mut self, parent_task_id: impl Into<String>) -> Self {
        self.parent_task_id = Some(parent_task_id.into());
        self
    }

    pub fn with_provenance(mut self, provenance: EventProvenance) -> Self {
        self.provenance = provenance;
        self
    }

    pub fn with_ts_utc_ms(mut self, ts_utc_ms: u64) -> Self {
        self.ts_utc_ms = ts_utc_ms;
        self
    }

    /// Serialize this record to a single compact JSON line (terminated by `\n`).
    pub fn to_jsonl_line(&self) -> io::Result<String> {
        let mut line = serde_json::to_string(self)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        line.push('\n');
        Ok(line)
    }

    /// Parse a single JSONL line back into an `EventRecord`.
    pub fn from_jsonl_line(line: &str) -> io::Result<Self> {
        serde_json::from_str(line.trim())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

/// Core event capture sink implemented by JSONL spools, `state.db` writers, and test buffers.
pub trait EventSink: Send + Sync {
    /// Emit one structured event record.
    fn emit(&self, record: &EventRecord) -> io::Result<()>;

    /// Flush any buffered records to underlying storage.
    fn flush(&self) -> io::Result<()> {
        Ok(())
    }

    /// Human-readable sink identifier for diagnostics.
    fn name(&self) -> &str {
        "event_sink"
    }
}

/// Zero-overhead no-op sink for ephemeral/disabled capture paths.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopEventSink;

impl EventSink for NoopEventSink {
    fn emit(&self, _record: &EventRecord) -> io::Result<()> {
        Ok(())
    }

    fn name(&self) -> &str {
        "noop"
    }
}

/// Thread-safe append-only JSONL spool sink (default sink for standalone CLI & plugins).
pub struct JsonlEventSink {
    path: PathBuf,
    writer: Mutex<BufWriter<File>>,
    flush_each: bool,
}

impl JsonlEventSink {
    /// Open or create a JSONL spool file at `path`, flushing after every record.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::open_with_flush(path, true)
    }

    /// Open or create a JSONL spool file at `path` with explicit per-record flush control.
    pub fn open_with_flush(path: impl AsRef<Path>, flush_each: bool) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        Ok(Self {
            path,
            writer: Mutex::new(BufWriter::new(file)),
            flush_each,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl EventSink for JsonlEventSink {
    fn emit(&self, record: &EventRecord) -> io::Result<()> {
        let line = record.to_jsonl_line()?;
        let mut guard = self
            .writer
            .lock()
            .map_err(|_| io::Error::other("jsonl event sink mutex poisoned"))?;
        guard.write_all(line.as_bytes())?;
        if self.flush_each {
            guard.flush()?;
        }
        Ok(())
    }

    fn flush(&self) -> io::Result<()> {
        let mut guard = self
            .writer
            .lock()
            .map_err(|_| io::Error::other("jsonl event sink mutex poisoned"))?;
        guard.flush()
    }

    fn name(&self) -> &str {
        "jsonl"
    }
}

/// In-memory event buffer useful for tests, inspection, and batch flushing.
#[derive(Debug, Default)]
pub struct MemoryEventSink {
    records: Mutex<Vec<EventRecord>>,
}

impl MemoryEventSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> Vec<EventRecord> {
        self.records
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn len(&self) -> usize {
        self.records.lock().map(|g| g.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl EventSink for MemoryEventSink {
    fn emit(&self, record: &EventRecord) -> io::Result<()> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| io::Error::other("memory event sink mutex poisoned"))?;
        guard.push(record.clone());
        Ok(())
    }

    fn name(&self) -> &str {
        "memory"
    }
}

/// Multiplexes every emitted record across multiple child sinks (e.g., `state.db` + JSONL).
#[derive(Default)]
pub struct FanoutEventSink {
    sinks: Vec<Arc<dyn EventSink>>,
}

impl FanoutEventSink {
    pub fn new(sinks: Vec<Arc<dyn EventSink>>) -> Self {
        Self { sinks }
    }

    pub fn push(&mut self, sink: Arc<dyn EventSink>) {
        self.sinks.push(sink);
    }
}

impl EventSink for FanoutEventSink {
    fn emit(&self, record: &EventRecord) -> io::Result<()> {
        let mut first_err: Option<io::Error> = None;
        for sink in &self.sinks {
            if let Err(err) = sink.emit(record)
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn flush(&self) -> io::Result<()> {
        let mut first_err: Option<io::Error> = None;
        for sink in &self.sinks {
            if let Err(err) = sink.flush()
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn name(&self) -> &str {
        "fanout"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn jsonl_event_sink_round_trips_all_core_event_variants() {
        let dir = std::env::temp_dir().join(format!(
            "alex-event-sink-{}-{}",
            std::process::id(),
            utc_ms()
        ));
        let path = dir.join("events.jsonl");
        let sink = JsonlEventSink::open(&path).expect("open jsonl sink");

        let records = vec![
            EventRecord::new(
                "sess-1",
                EventPayload::TurnStarted {
                    model: "alex-pro".into(),
                    thinking: Some("high".into()),
                    step: 1,
                },
            )
            .with_turn_id("turn-1")
            .with_provenance(EventProvenance::User),
            EventRecord::new(
                "sess-1",
                EventPayload::ToolStarted {
                    step: 1,
                    call_id: "call_1".into(),
                    name: "read".into(),
                    args: r#"{"path":"SOUL.md"}"#.into(),
                },
            )
            .with_turn_id("turn-1"),
            EventRecord::new(
                "sess-1",
                EventPayload::ToolFinished {
                    step: 1,
                    call_id: "call_1".into(),
                    name: "read".into(),
                    ok: true,
                    wall_ms: 12,
                    output_bytes: 128,
                    output: Some("# Alex".into()),
                    error_class: None,
                    media_sha256: vec!["deadbeef".into()],
                },
            )
            .with_turn_id("turn-1"),
            EventRecord::new(
                "sess-1",
                EventPayload::ChildEvent {
                    child_id: "worker-1".into(),
                    label: "audit".into(),
                    child_kind: "task".into(),
                    status: "completed".into(),
                    detail: Some(json!({"turns": 2})),
                },
            )
            .with_turn_id("turn-1")
            .with_task_id("task-2")
            .with_parent_task_id("task-1"),
            EventRecord::new(
                "sess-1",
                EventPayload::TaskReceipt {
                    executor: "llm".into(),
                    exit_reason: "ok".into(),
                    wall_ms: 420,
                    human_intervened: false,
                    repo_rev_before: Some("abc1234".into()),
                    repo_rev_after: Some("def5678".into()),
                    metadata: json!({"tokens": 512}),
                },
            )
            .with_task_id("task-2")
            .with_provenance(EventProvenance::SelfRun),
            EventRecord::new(
                "sess-1",
                EventPayload::TurnCompleted {
                    step: 1,
                    status: "completed".into(),
                    prompt_tokens: 1000,
                    cached_tokens: 800,
                    completion_tokens: 120,
                    reasoning_tokens: 40,
                    wall_ms: 500,
                    finish_reason: Some("stop".into()),
                    content: Some("Done.".into()),
                    reasoning: Some("Checked SOUL.md.".into()),
                },
            )
            .with_turn_id("turn-1"),
        ];

        for rec in &records {
            sink.emit(rec).expect("emit record");
        }
        sink.flush().expect("flush");

        let raw = std::fs::read_to_string(&path).expect("read jsonl");
        let parsed: Vec<EventRecord> = raw
            .lines()
            .map(|l| EventRecord::from_jsonl_line(l).expect("parse record"))
            .collect();
        assert_eq!(parsed, records);
        assert!(raw.contains(r#""schema":"alex.event.v1""#));
        assert!(raw.contains(r#""kind":"task_receipt""#));
        assert!(raw.contains(r#""provenance":"self""#));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fanout_and_noop_sinks_deliver_all_records() {
        let mem1 = Arc::new(MemoryEventSink::new());
        let mem2 = Arc::new(MemoryEventSink::new());
        let mut fanout = FanoutEventSink::new(vec![mem1.clone(), Arc::new(NoopEventSink)]);
        fanout.push(mem2.clone());

        let rec = EventRecord::new(
            "sess-fan",
            EventPayload::Compaction {
                step: 3,
                zone: "warm".into(),
                stage: "radix_summary".into(),
                before_tokens: 120_000,
                after_tokens: 24_000,
                wall_ms: 85,
            },
        );
        fanout.emit(&rec).expect("fanout emit");
        fanout.flush().expect("fanout flush");

        assert_eq!(mem1.len(), 1);
        assert_eq!(mem2.len(), 1);
        assert_eq!(mem1.snapshot()[0], rec);
        assert_eq!(mem2.snapshot()[0], rec);
    }
}
