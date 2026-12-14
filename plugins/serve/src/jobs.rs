//! Unified `alex-jobs` contract (RFC 0007 §3.4):
//! - Durable append-only JSONL state under `/alex/runtime/jobs/jobs.jsonl` (mode `0600`)
//! - Startup restart reconciliation + torn-tail truncation (marks interrupted `queued|running` jobs `failed` cleanly)
//! - Live cursor-coupled SSE broadcast stream (`snapshot` replay on connect + strictly ordered real-time updates)
//! - Cancellation hook registry for running tasks
//!
//! Kinds: `agent.install`, `pet.studio`, `voice.train`, `code.delegate`, `simworld.eval`, `diagnose.incident`
//! States: `queued` -> `running` -> `succeeded | failed | cancelled`

use std::collections::HashMap;
use std::fmt;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
#[cfg(unix)]
use std::os::unix::io::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use alex_protocol::utc_ms;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{Mutex, broadcast, watch};

#[cfg(unix)]
use crate::identity_repo::{ensure_confined_dir_fd, ensure_dir_nofollow_fd, open_regular_file_at_fd};
#[cfg(not(unix))]
use crate::identity_repo::{ensure_dir_nofollow, open_regular_file_confined};
use crate::identity_repo::AlexVolumeLayout;

pub const MAX_ACTIVE_JOBS: usize = 64;
pub const MAX_RETAINED_JOBS: usize = 256;
pub const MAX_TITLE_CHARS: usize = 160;
pub const MAX_STAGE_CHARS: usize = 96;
pub const MAX_ERROR_CHARS: usize = 512;
pub const MAX_METADATA_BYTES: usize = 8 * 1024;

/// Typed error for `/_alex/jobs*` operations so HTTP handlers map status codes accurately.
#[derive(Debug, Clone)]
pub enum JobError {
    InvalidInput(String),
    NotFound(String),
    Conflict(String),
    TooManyRequests(String),
    Internal(String),
}

impl JobError {
    pub fn http_status(&self) -> u16 {
        match self {
            Self::InvalidInput(_) => 400,
            Self::NotFound(_) => 404,
            Self::Conflict(_) => 409,
            Self::TooManyRequests(_) => 429,
            Self::Internal(_) => 500,
        }
    }
}

impl fmt::Display for JobError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(m)
            | Self::NotFound(m)
            | Self::Conflict(m)
            | Self::TooManyRequests(m)
            | Self::Internal(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for JobError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum JobKind {
    #[serde(rename = "agent.install")]
    AgentInstall,
    #[serde(rename = "pet.studio")]
    PetStudio,
    #[serde(rename = "voice.train")]
    VoiceTrain,
    #[serde(rename = "code.delegate")]
    CodeDelegate,
    #[serde(rename = "simworld.eval")]
    SimworldEval,
    #[serde(rename = "diagnose.incident")]
    DiagnoseIncident,
}

impl JobKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AgentInstall => "agent.install",
            Self::PetStudio => "pet.studio",
            Self::VoiceTrain => "voice.train",
            Self::CodeDelegate => "code.delegate",
            Self::SimworldEval => "simworld.eval",
            Self::DiagnoseIncident => "diagnose.incident",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "agent.install" => Some(Self::AgentInstall),
            "pet.studio" => Some(Self::PetStudio),
            "voice.train" => Some(Self::VoiceTrain),
            "code.delegate" => Some(Self::CodeDelegate),
            "simworld.eval" => Some(Self::SimworldEval),
            "diagnose.incident" => Some(Self::DiagnoseIncident),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Queued,
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

impl JobStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Cancelled)
    }

    pub const fn can_transition_to(self, next: Self) -> bool {
        match self {
            Self::Queued => matches!(next, Self::Queued | Self::Running | Self::Failed | Self::Cancelled),
            Self::Running => matches!(next, Self::Running | Self::Succeeded | Self::Failed | Self::Cancelled),
            Self::Succeeded | Self::Failed | Self::Cancelled => false,
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "queued" => Some(Self::Queued),
            "running" => Some(Self::Running),
            "succeeded" => Some(Self::Succeeded),
            "failed" => Some(Self::Failed),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlexJob {
    pub id: String,
    pub kind: JobKind,
    pub status: JobStatus,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress_pct: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_job_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub metadata: Value,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateJobRequest {
    pub kind: JobKind,
    pub title: String,
    #[serde(default)]
    pub stage: Option<String>,
    #[serde(default)]
    pub external_job_id: Option<String>,
    #[serde(default)]
    pub terminal_id: Option<String>,
    #[serde(default)]
    pub metadata: Option<Value>,
}

#[derive(Debug, Clone, Default)]
pub struct JobUpdate {
    pub status: Option<JobStatus>,
    pub stage: Option<Option<String>>,
    pub progress_pct: Option<Option<u8>>,
    pub external_job_id: Option<Option<String>>,
    pub terminal_id: Option<Option<String>>,
    pub error: Option<Option<String>>,
    pub metadata: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobEvent {
    pub seq: u64,
    pub event: String,
    pub ts_utc_ms: u64,
    pub job: AlexJob,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JobLogRecord {
    ts_utc_ms: u64,
    event: String,
    job: AlexJob,
}

struct JobStoreInner {
    jsonl_dir: PathBuf,
    #[cfg(unix)]
    jsonl_dir_fd: OwnedFd,
    jsonl_name: String,
    dirty_truncate_len: Option<u64>,
    jobs: HashMap<String, AlexJob>,
    order: Vec<String>,
    cancel_hooks: HashMap<String, watch::Sender<bool>>,
    /// Jobs currently inside a non-cancellable external publication commit phase.
    committing_jobs: std::collections::HashSet<String>,
    #[cfg(test)]
    fail_next_succeeded_update: bool,
    event_seq: u64,
}

/// Durable, broadcast-backed job store for `/_alex/jobs*`.
pub struct JobStore {
    inner: Mutex<JobStoreInner>,
    events: broadcast::Sender<JobEvent>,
    reconciled_on_boot: u64,
}

impl JobStore {
    /// Open (or create) the durable JSONL job log anchored strictly to `/alex` volume root via
    /// `openat(O_DIRECTORY | O_NOFOLLOW)` so ancestor swaps cannot redirect later appends.
    pub fn open_and_reconcile_in_layout(layout: &AlexVolumeLayout) -> Result<Arc<Self>> {
        #[cfg(unix)]
        let dir_fd = ensure_confined_dir_fd(&layout.root, &["runtime", "jobs"], Some(0o700))?;
        Self::open_and_reconcile_inner(
            layout.jobs_dir.clone(),
            #[cfg(unix)]
            dir_fd,
            "jobs.jsonl".to_string(),
        )
    }

    /// Open (or create) the durable JSONL job log with strict `O_NOFOLLOW`/`0600` confinement,
    /// repair any torn crash tail cleanly before appending, and reconcile interrupted `queued|running`
    /// jobs from a prior process lifecycle to `failed`.
    pub fn open_and_reconcile(jsonl_path: PathBuf) -> Result<Arc<Self>> {
        let jsonl_dir = jsonl_path
            .parent()
            .context("jobs.jsonl path missing parent directory")?
            .to_path_buf();
        let jsonl_name = jsonl_path
            .file_name()
            .and_then(|n| n.to_str())
            .context("jobs.jsonl path missing valid UTF-8 filename")?
            .to_string();

        #[cfg(unix)]
        let dir_fd = ensure_dir_nofollow_fd(&jsonl_dir, Some(0o700))?;
        #[cfg(not(unix))]
        ensure_dir_nofollow(&jsonl_dir, Some(0o700))?;

        Self::open_and_reconcile_inner(
            jsonl_dir,
            #[cfg(unix)]
            dir_fd,
            jsonl_name,
        )
    }

    fn open_and_reconcile_inner(
        jsonl_dir: PathBuf,
        #[cfg(unix)] jsonl_dir_fd: OwnedFd,
        jsonl_name: String,
    ) -> Result<Arc<Self>> {
        let jsonl_path = jsonl_dir.join(&jsonl_name);
        #[cfg(unix)]
        let mut file = open_regular_file_at_fd(
            jsonl_dir_fd.as_raw_fd(),
            &jsonl_dir,
            &jsonl_name,
            true,
            false,
            true,
            Some(0o600),
        )
        .with_context(|| format!("opening jobs log {}", jsonl_path.display()))?;
        #[cfg(not(unix))]
        let mut file = open_regular_file_confined(&jsonl_dir, &jsonl_name, true, false, true, Some(0o600))
            .with_context(|| format!("opening jobs log {}", jsonl_path.display()))?;

        let mut raw_bytes = Vec::new();
        file.read_to_end(&mut raw_bytes)
            .with_context(|| format!("reading jobs log {}", jsonl_path.display()))?;

        let mut jobs: HashMap<String, AlexJob> = HashMap::new();
        let mut order: Vec<String> = Vec::new();

        // Parse every newline-terminated line and track the byte boundary of the last complete line.
        let mut pos = 0usize;
        while let Some(rel_nl) = raw_bytes[pos..].iter().position(|&b| b == b'\n') {
            let line_end = pos + rel_nl;
            if let Ok(line_str) = std::str::from_utf8(&raw_bytes[pos..line_end]) {
                let trimmed = line_str.trim();
                if !trimmed.is_empty()
                    && let Ok(rec) = serde_json::from_str::<JobLogRecord>(trimmed)
                {
                    if !jobs.contains_key(&rec.job.id) {
                        order.push(rec.job.id.clone());
                    }
                    jobs.insert(rec.job.id.clone(), rec.job);
                }
            }
            pos = line_end + 1;
        }

        // Repair any non-newline-terminated trailing bytes BEFORE allowing any new append.
        if pos < raw_bytes.len() {
            let tail = &raw_bytes[pos..];
            let valid_tail = std::str::from_utf8(tail)
                .ok()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .and_then(|s| serde_json::from_str::<JobLogRecord>(s).ok());
            if let Some(rec) = valid_tail {
                if !jobs.contains_key(&rec.job.id) {
                    order.push(rec.job.id.clone());
                }
                jobs.insert(rec.job.id.clone(), rec.job);
                file.seek(SeekFrom::End(0))?;
                file.write_all(b"\n")?;
                file.sync_data()?;
            } else {
                // Truncate torn crash fragment so the next record starts cleanly on its own line.
                file.set_len(pos as u64)
                    .with_context(|| format!("truncating torn tail in {}", jsonl_path.display()))?;
                file.sync_data()?;
            }
        }
        drop(file);

        // Reconcile any non-terminal jobs interrupted by restart/upgrade.
        let now = utc_ms();
        let mut reconciled = 0u64;
        let ids_to_reconcile: Vec<String> = order
            .iter()
            .filter(|id| jobs.get(*id).is_some_and(|j| !j.status.is_terminal()))
            .cloned()
            .collect();
        let mut dirty_truncate_len: Option<u64> = None;
        for id in ids_to_reconcile {
            if let Some(job) = jobs.get_mut(&id) {
                job.status = JobStatus::Failed;
                job.error = Some("interrupted by server restart (reconciled on boot)".to_string());
                job.updated_at_ms = now;
                job.finished_at_ms = Some(now);
                append_jsonl_record(
                    #[cfg(unix)]
                    jsonl_dir_fd.as_raw_fd(),
                    &jsonl_dir,
                    &jsonl_name,
                    &mut dirty_truncate_len,
                    &JobLogRecord {
                        ts_utc_ms: now,
                        event: "job.failed".to_string(),
                        job: job.clone(),
                    },
                )?;
                reconciled += 1;
            }
        }

        trim_retained(&mut jobs, &mut order);
        let (events, _) = broadcast::channel(256);
        Ok(Arc::new(Self {
            inner: Mutex::new(JobStoreInner {
                jsonl_dir,
                #[cfg(unix)]
                jsonl_dir_fd,
                jsonl_name,
                dirty_truncate_len,
                jobs,
                order,
                cancel_hooks: HashMap::new(),
                committing_jobs: std::collections::HashSet::new(),
                #[cfg(test)]
                fail_next_succeeded_update: false,
                event_seq: 0,
            }),
            events,
            reconciled_on_boot: reconciled,
        }))
    }

    pub fn reconciled_on_boot(&self) -> u64 {
        self.reconciled_on_boot
    }

    /// Best-effort synchronous snapshot of currently non-terminal job IDs (used during
    /// startup reconciliation in `DiagnoseManager::open`).
    pub fn try_live_job_ids(&self) -> Option<std::collections::HashSet<String>> {
        let g = self.inner.try_lock().ok()?;
        Some(
            g.jobs
                .iter()
                .filter(|(_, job)| !job.status.is_terminal())
                .map(|(id, _)| id.clone())
                .collect(),
        )
    }

    pub fn subscribe(&self) -> broadcast::Receiver<JobEvent> {
        self.events.subscribe()
    }

    /// Atomically subscribe to live events and capture a consistent snapshot + event cursor `seq`
    /// under the store mutex so SSE clients never miss or reorder events around snapshot delivery.
    pub async fn subscribe_with_snapshot(&self) -> (u64, Vec<AlexJob>, u64, broadcast::Receiver<JobEvent>) {
        let g = self.inner.lock().await;
        let rx = self.events.subscribe();
        let jobs = list_from_inner(&g, None, None);
        (g.event_seq, jobs, self.reconciled_on_boot, rx)
    }

    /// Capture a consistent snapshot + event cursor `seq` (used for SSE lag resync).
    pub async fn snapshot_with_cursor(&self) -> (u64, Vec<AlexJob>, u64) {
        let g = self.inner.lock().await;
        let jobs = list_from_inner(&g, None, None);
        (g.event_seq, jobs, self.reconciled_on_boot)
    }

    /// Create a new `queued` job durably and return `(job, cancel_rx)`.
    pub async fn create(&self, req: CreateJobRequest) -> Result<(AlexJob, watch::Receiver<bool>), JobError> {
        let title = sanitize_bounded_str("title", &req.title, 1, MAX_TITLE_CHARS)
            .map_err(|e| JobError::InvalidInput(format!("{e:#}")))?;
        let stage = match req.stage.as_deref() {
            Some(s) if !s.trim().is_empty() => Some(
                sanitize_bounded_str("stage", s, 1, MAX_STAGE_CHARS)
                    .map_err(|e| JobError::InvalidInput(format!("{e:#}")))?,
            ),
            _ => None,
        };
        let external_job_id = match req.external_job_id.as_deref() {
            Some(s) if !s.trim().is_empty() => Some(
                sanitize_id_field("external_job_id", s, 128)
                    .map_err(|e| JobError::InvalidInput(format!("{e:#}")))?,
            ),
            _ => None,
        };
        let terminal_id = match req.terminal_id.as_deref() {
            Some(s) if !s.trim().is_empty() => Some(
                sanitize_id_field("terminal_id", s, 128)
                    .map_err(|e| JobError::InvalidInput(format!("{e:#}")))?,
            ),
            _ => None,
        };
        let metadata = validate_metadata(req.metadata.unwrap_or_else(|| Value::Object(Default::default())))
            .map_err(|e| JobError::InvalidInput(format!("{e:#}")))?;

        let mut g = self.inner.lock().await;
        let active_count = g.jobs.values().filter(|j| !j.status.is_terminal()).count();
        if active_count >= MAX_ACTIVE_JOBS {
            return Err(JobError::TooManyRequests(format!(
                "active job limit reached ({MAX_ACTIVE_JOBS}); wait for running jobs or cancel one first"
            )));
        }

        let now = utc_ms();
        let id = format!("job-{}", uuid::Uuid::new_v4().simple());
        let job = AlexJob {
            id: id.clone(),
            kind: req.kind,
            status: JobStatus::Queued,
            title,
            stage,
            progress_pct: Some(0),
            external_job_id,
            terminal_id,
            error: None,
            metadata,
            created_at_ms: now,
            updated_at_ms: now,
            finished_at_ms: None,
        };

        let inner = &mut *g;
        append_jsonl_record(
            #[cfg(unix)]
            inner.jsonl_dir_fd.as_raw_fd(),
            &inner.jsonl_dir,
            &inner.jsonl_name,
            &mut inner.dirty_truncate_len,
            &JobLogRecord {
                ts_utc_ms: now,
                event: "job.created".to_string(),
                job: job.clone(),
            },
        )
        .map_err(|e| JobError::Internal(format!("{e:#}")))?;

        g.event_seq = g.event_seq.saturating_add(1);
        let ev = JobEvent {
            seq: g.event_seq,
            event: "job.created".to_string(),
            ts_utc_ms: now,
            job: job.clone(),
        };

        let (cancel_tx, cancel_rx) = watch::channel(false);
        g.order.push(id.clone());
        g.jobs.insert(id.clone(), job.clone());
        g.cancel_hooks.insert(id, cancel_tx);
        let inner = &mut *g;
        trim_retained(&mut inner.jobs, &mut inner.order);
        let _ = self.events.send(ev);
        Ok((job, cancel_rx))
    }

    pub async fn get(&self, id: &str) -> Option<AlexJob> {
        let g = self.inner.lock().await;
        g.jobs.get(id).cloned()
    }

    /// List jobs newest-first with optional `kind` and `status` filters.
    pub async fn list(&self, kind: Option<JobKind>, status: Option<JobStatus>) -> Vec<AlexJob> {
        let g = self.inner.lock().await;
        list_from_inner(&g, kind, status)
    }

    /// Apply a state or progress transition durably. Enforces the state machine centrally and
    /// signals the cancellation hook if transitioning to `cancelled`.
    #[cfg(test)]
    pub async fn inject_next_succeeded_update_failure(&self) {
        let mut g = self.inner.lock().await;
        g.fail_next_succeeded_update = true;
    }

    pub async fn update(&self, id: &str, patch: JobUpdate) -> Result<AlexJob, JobError> {
        let mut g = self.inner.lock().await;
        let existing = g
            .jobs
            .get(id)
            .ok_or_else(|| JobError::NotFound(format!("job `{id}` not found")))?
            .clone();
        if existing.status.is_terminal() {
            return Err(JobError::Conflict(format!(
                "job `{id}` is already in terminal state `{}`",
                existing.status.as_str()
            )));
        }

        let mut next = existing.clone();
        let now = utc_ms();
        if let Some(st) = patch.status {
            if st == JobStatus::Cancelled && g.committing_jobs.contains(id) {
                return Err(JobError::Conflict(format!(
                    "job `{id}` is already committing an external publication and cannot be cancelled"
                )));
            }
            if !existing.status.can_transition_to(st) {
                return Err(JobError::Conflict(format!(
                    "invalid job transition `{}` -> `{}` for `{id}`",
                    existing.status.as_str(),
                    st.as_str()
                )));
            }
            next.status = st;
            if st.is_terminal() {
                next.finished_at_ms = Some(now);
                if st == JobStatus::Succeeded {
                    next.progress_pct = Some(100);
                }
            }
        }
        if let Some(stage_opt) = patch.stage {
            next.stage = match stage_opt {
                Some(s) if !s.trim().is_empty() => Some(
                    sanitize_bounded_str("stage", &s, 1, MAX_STAGE_CHARS)
                        .map_err(|e| JobError::InvalidInput(format!("{e:#}")))?,
                ),
                _ => None,
            };
        }
        if let Some(pct_opt) = patch.progress_pct {
            next.progress_pct = pct_opt.map(|p| p.min(100));
        }
        if let Some(ext_opt) = patch.external_job_id {
            next.external_job_id = match ext_opt {
                Some(s) if !s.trim().is_empty() => Some(
                    sanitize_id_field("external_job_id", &s, 128)
                        .map_err(|e| JobError::InvalidInput(format!("{e:#}")))?,
                ),
                _ => None,
            };
        }
        if let Some(term_opt) = patch.terminal_id {
            next.terminal_id = match term_opt {
                Some(s) if !s.trim().is_empty() => Some(
                    sanitize_id_field("terminal_id", &s, 128)
                        .map_err(|e| JobError::InvalidInput(format!("{e:#}")))?,
                ),
                _ => None,
            };
        }
        if let Some(err_opt) = patch.error {
            next.error = err_opt.map(|e| truncate_clean(&e, MAX_ERROR_CHARS));
        }
        if let Some(meta) = patch.metadata {
            next.metadata = validate_metadata(meta).map_err(|e| JobError::InvalidInput(format!("{e:#}")))?;
        }
        next.updated_at_ms = now;

        let ev_name = match next.status {
            JobStatus::Succeeded => "job.completed",
            JobStatus::Failed => "job.failed",
            JobStatus::Cancelled => "job.cancelled",
            JobStatus::Queued | JobStatus::Running => "job.updated",
        };
        let inner = &mut *g;
        #[cfg(test)]
        if next.status == JobStatus::Succeeded && inner.fail_next_succeeded_update {
            inner.fail_next_succeeded_update = false;
            return Err(JobError::Internal("injected transient jsonl persist failure".into()));
        }
        append_jsonl_record(
            #[cfg(unix)]
            inner.jsonl_dir_fd.as_raw_fd(),
            &inner.jsonl_dir,
            &inner.jsonl_name,
            &mut inner.dirty_truncate_len,
            &JobLogRecord {
                ts_utc_ms: now,
                event: ev_name.to_string(),
                job: next.clone(),
            },
        )
        .map_err(|e| JobError::Internal(format!("{e:#}")))?;

        g.event_seq = g.event_seq.saturating_add(1);
        let ev = JobEvent {
            seq: g.event_seq,
            event: ev_name.to_string(),
            ts_utc_ms: now,
            job: next.clone(),
        };

        if next.status == JobStatus::Cancelled {
            g.committing_jobs.remove(id);
            if let Some(tx) = g.cancel_hooks.remove(id) {
                let _ = tx.send(true);
            }
        } else if next.status.is_terminal() {
            g.committing_jobs.remove(id);
            g.cancel_hooks.remove(id);
        }
        g.jobs.insert(id.to_string(), next.clone());
        let _ = self.events.send(ev);
        Ok(next)
    }

    /// Cancel a `queued` or `running` job, signaling its cancellation hook and persisting durably.
    pub async fn cancel(&self, id: &str) -> Result<AlexJob, JobError> {
        self.update(
            id,
            JobUpdate {
                status: Some(JobStatus::Cancelled),
                ..Default::default()
            },
        )
        .await
    }

    /// Atomically claim the non-cancellable external-publication commit phase for `id` under the
    /// `JobStore` mutex. Returns `Ok(false)` if the job is already cancelled, terminal, or missing;
    /// otherwise inserts `id` into `committing_jobs` so any concurrent `cancel(id)` returns
    /// `409 Conflict` until `end_publish_commit(id)` or a terminal job update runs.
    pub async fn begin_publish_commit(&self, id: &str) -> Result<bool, JobError> {
        let mut g = self.inner.lock().await;
        let Some(job) = g.jobs.get(id) else {
            return Ok(false);
        };
        if job.status.is_terminal() {
            return Ok(false);
        }
        g.committing_jobs.insert(id.to_string());
        Ok(true)
    }

    /// Release the external-publication commit lock for `id` after an external write settles.
    pub async fn end_publish_commit(&self, id: &str) {
        self.inner.lock().await.committing_jobs.remove(id);
    }
}

fn list_from_inner(g: &JobStoreInner, kind: Option<JobKind>, status: Option<JobStatus>) -> Vec<AlexJob> {
    g.order
        .iter()
        .rev()
        .filter_map(|id| g.jobs.get(id))
        .filter(|j| kind.is_none_or(|k| j.kind == k))
        .filter(|j| status.is_none_or(|s| j.status == s))
        .cloned()
        .collect()
}

fn append_jsonl_record(
    #[cfg(unix)] dir_fd: std::os::unix::io::RawFd,
    dir: &Path,
    name: &str,
    dirty_truncate_len: &mut Option<u64>,
    rec: &JobLogRecord,
) -> Result<()> {
    let mut line = serde_json::to_string(rec)?;
    line.push('\n');
    #[cfg(unix)]
    let mut f = open_regular_file_at_fd(dir_fd, dir, name, true, true, true, Some(0o600))
        .with_context(|| format!("opening jobs jsonl `{name}` in {}", dir.display()))?;
    #[cfg(not(unix))]
    let mut f = open_regular_file_confined(dir, name, true, true, true, Some(0o600))
        .with_context(|| format!("opening jobs jsonl `{name}` in {}", dir.display()))?;

    // If a prior failed write/sync could not truncate back to its pre-append boundary,
    // truncate to that exact retained byte offset and sync before appending any new record.
    if let Some(target_len) = *dirty_truncate_len {
        f.set_len(target_len)
            .and_then(|()| f.sync_data())
            .with_context(|| format!("truncating unacknowledged tail to {target_len} in `{name}`"))?;
        *dirty_truncate_len = None;
    }

    let start_len = f.seek(SeekFrom::End(0))?;
    if let Err(write_err) = f.write_all(line.as_bytes()).and_then(|()| f.sync_data()) {
        if let Err(repair_err) = f.set_len(start_len).and_then(|()| f.sync_data()) {
            *dirty_truncate_len = Some(match *dirty_truncate_len {
                Some(prev) => prev.min(start_len),
                None => start_len,
            });
            return Err(write_err).context(format!(
                "appending record to jobs jsonl `{name}` failed (tail rollback also failed: {repair_err})"
            ));
        }
        return Err(write_err).with_context(|| format!("appending record to jobs jsonl `{name}`"));
    }
    Ok(())
}

fn trim_retained(jobs: &mut HashMap<String, AlexJob>, order: &mut Vec<String>) {
    while order.len() > MAX_RETAINED_JOBS {
        if let Some(pos) = order
            .iter()
            .position(|id| jobs.get(id).is_some_and(|j| j.status.is_terminal()))
        {
            let evicted = order.remove(pos);
            jobs.remove(&evicted);
        } else {
            break;
        }
    }
}

fn sanitize_bounded_str(field: &str, raw: &str, min: usize, max: usize) -> Result<String> {
    let trimmed = raw.trim();
    let count = trimmed.chars().count();
    if count < min || count > max {
        bail!("{field} must be between {min} and {max} characters");
    }
    if trimmed.chars().any(|c| c.is_control()) {
        bail!("{field} must not contain control characters");
    }
    Ok(trimmed.to_string())
}

fn sanitize_id_field(field: &str, raw: &str, max: usize) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > max {
        bail!("{field} must be 1..={max} ASCII characters");
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        bail!("{field} contains invalid characters");
    }
    Ok(trimmed.to_string())
}

fn truncate_clean(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

fn validate_metadata(val: Value) -> Result<Value> {
    if !val.is_object() {
        bail!("metadata must be a JSON object");
    }
    let serialized = serde_json::to_vec(&val)?;
    if serialized.len() > MAX_METADATA_BYTES {
        bail!("metadata exceeds {MAX_METADATA_BYTES} byte limit");
    }
    check_no_secret_keys(&val, 0)?;
    Ok(val)
}

const FORBIDDEN_KEY_SUBSTRINGS: &[&str] = &[
    "secret",
    "token",
    "password",
    "passwd",
    "credential",
    "bearer",
    "apikey",
    "privatekey",
    "authorization",
    "cookie",
    "authcode",
    "oauthcode",
    "devicecode",
    "usercode",
    "codeverifier",
    "pkce",
    "verificationuri",
    "verificationurl",
    "redirecturl",
    "redirecturi",
    "callbackurl",
    "callbackuri",
    "sessionid",
    "jwt",
];

fn normalize_key(k: &str) -> String {
    k.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn check_no_secret_keys(val: &Value, depth: usize) -> Result<()> {
    if depth > 8 {
        bail!("metadata nesting exceeds maximum depth (8)");
    }
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let norm = normalize_key(k);
                if FORBIDDEN_KEY_SUBSTRINGS.iter().any(|bad| norm.contains(bad)) {
                    bail!("metadata key `{k}` is forbidden (credentials must never enter alex-jobs)");
                }
                check_no_secret_keys(v, depth + 1)?;
            }
        }
        Value::Array(items) => {
            for item in items {
                check_no_secret_keys(item, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, OpenOptions};

    #[tokio::test]
    async fn jobs_lifecycle_sse_cancel_and_restart_reconciliation() {
        let dir = std::env::temp_dir().join(format!("alex-jobs-test-{}", uuid::Uuid::new_v4()));
        let jsonl = dir.join("jobs.jsonl");
        let store = JobStore::open_and_reconcile(jsonl.clone()).expect("open store");
        assert_eq!(store.reconciled_on_boot(), 0);

        let (snap_seq, snap_jobs, _, mut rx) = store.subscribe_with_snapshot().await;
        assert_eq!(snap_seq, 0);
        assert!(snap_jobs.is_empty());

        // Reject forbidden secret/OAuth metadata keys across camelCase, snake_case, and hyphenated forms.
        for bad_key in [
            "access_token",
            "accessToken",
            "clientSecret",
            "oauth_code",
            "device_code",
            "deviceCode",
            "user_code",
            "userCode",
            "codeVerifier",
            "redirect_url",
            "callbackUrl",
            "x-api-key",
            "session_id",
        ] {
            let mut obj = serde_json::Map::new();
            obj.insert(bad_key.to_string(), Value::String("leak".into()));
            assert!(
                matches!(
                    store
                        .create(CreateJobRequest {
                            kind: JobKind::AgentInstall,
                            title: "install codex".into(),
                            stage: None,
                            external_job_id: None,
                            terminal_id: None,
                            metadata: Some(Value::Object(obj)),
                        })
                        .await,
                    Err(JobError::InvalidInput(_))
                ),
                "expected key `{bad_key}` to be rejected"
            );
        }

        // Create two jobs: cancel one via update(Cancelled) (must fire hook!), leave one running.
        let (j1, mut cancel_rx1) = store
            .create(CreateJobRequest {
                kind: JobKind::PetStudio,
                title: "bake owl".into(),
                stage: Some("concept".into()),
                external_job_id: None,
                terminal_id: None,
                metadata: Some(serde_json::json!({ "character": "owl" })),
            })
            .await
            .expect("create j1");
        assert_eq!(j1.status, JobStatus::Queued);
        let ev1 = rx.recv().await.expect("created event");
        assert_eq!(ev1.event, "job.created");
        assert_eq!(ev1.seq, 1);
        assert_eq!(ev1.job.id, j1.id);

        let cancelled = store
            .update(
                &j1.id,
                JobUpdate {
                    status: Some(JobStatus::Cancelled),
                    ..Default::default()
                },
            )
            .await
            .expect("cancel j1 via update");
        assert_eq!(cancelled.status, JobStatus::Cancelled);
        assert!(*cancel_rx1.borrow_and_update(), "update(Cancelled) must signal cancel_rx");
        // Cannot cancel terminal job twice.
        assert!(matches!(store.cancel(&j1.id).await, Err(JobError::Conflict(_))));

        let (j2, _cancel_rx2) = store
            .create(CreateJobRequest {
                kind: JobKind::VoiceTrain,
                title: "VoxCPM2 LoRA".into(),
                stage: Some("uploading".into()),
                external_job_id: Some("verda-gpu-99".into()),
                terminal_id: Some("term-1".into()),
                metadata: None,
            })
            .await
            .expect("create j2");
        let running = store
            .update(
                &j2.id,
                JobUpdate {
                    status: Some(JobStatus::Running),
                    stage: Some(Some("training".into())),
                    progress_pct: Some(Some(42)),
                    ..Default::default()
                },
            )
            .await
            .expect("mark running");
        assert_eq!(running.status, JobStatus::Running);
        assert_eq!(running.progress_pct, Some(42));

        // Transition running -> queued MUST be rejected!
        assert!(matches!(
            store
                .update(
                    &j2.id,
                    JobUpdate {
                        status: Some(JobStatus::Queued),
                        ..Default::default()
                    }
                )
                .await,
            Err(JobError::Conflict(_))
        ));

        // Append a simulated torn trailing line (NO trailing newline) + relax file mode to 0644 to test fchmod repair.
        let mut f = OpenOptions::new().append(true).open(&jsonl).unwrap();
        f.write_all(b"{\"ts_utc_ms\":123,\"event\":\"truncated").unwrap();
        drop(f);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&jsonl, fs::Permissions::from_mode(0o644)).unwrap();
        }
        drop(store);

        // Reboot #1 -> truncates torn tail, enforces 0600, and reconciles running j2 to failed!
        let rebooted1 = JobStore::open_and_reconcile(jsonl.clone()).expect("reboot #1 reconcile");
        assert_eq!(rebooted1.reconciled_on_boot(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&jsonl).unwrap().permissions().mode() & 0o7777;
            assert_eq!(mode, 0o600, "jobs.jsonl mode must be enforced to 0600");
        }
        let j2_after1 = rebooted1.get(&j2.id).await.expect("j2 reconciled");
        assert_eq!(j2_after1.status, JobStatus::Failed);
        assert_eq!(j2_after1.external_job_id.as_deref(), Some("verda-gpu-99"));

        // Create a NEW job after torn-tail recovery.
        let (j3, _) = rebooted1
            .create(CreateJobRequest {
                kind: JobKind::SimworldEval,
                title: "post-recovery eval".into(),
                stage: None,
                external_job_id: None,
                terminal_id: None,
                metadata: None,
            })
            .await
            .expect("create j3 after recovery");
        let _ = rebooted1
            .update(
                &j3.id,
                JobUpdate {
                    status: Some(JobStatus::Running),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let _ = rebooted1
            .update(
                &j3.id,
                JobUpdate {
                    status: Some(JobStatus::Succeeded),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        drop(rebooted1);

        // Reboot #2 -> MUST preserve reconciled j2 (NOT re-reconcile it!) AND newly created j3!
        let rebooted2 = JobStore::open_and_reconcile(jsonl.clone()).expect("reboot #2");
        assert_eq!(rebooted2.reconciled_on_boot(), 0, "j2 must remain durably failed across 2nd reboot");
        assert_eq!(rebooted2.get(&j1.id).await.unwrap().status, JobStatus::Cancelled);
        assert_eq!(rebooted2.get(&j2.id).await.unwrap().status, JobStatus::Failed);
        assert_eq!(rebooted2.get(&j3.id).await.unwrap().status, JobStatus::Succeeded);

        let _ = fs::remove_dir_all(&dir);
    }
}
