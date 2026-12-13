//! Unified `alex-jobs` contract (RFC 0007 §3.4):
//! - Durable append-only JSONL state under `/alex/runtime/jobs/jobs.jsonl` (mode `0600`)
//! - Startup restart reconciliation (marks interrupted `queued|running` jobs `failed` cleanly)
//! - Live SSE broadcast stream (`snapshot` replay on connect + real-time updates)
//! - Cancellation hook registry for running tasks
//!
//! Kinds: `agent.install`, `pet.studio`, `voice.train`, `code.delegate`, `simworld.eval`
//! States: `queued` -> `running` -> `succeeded | failed | cancelled`

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write as _};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use alex_protocol::utc_ms;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{Mutex, broadcast, watch};

pub const MAX_ACTIVE_JOBS: usize = 64;
pub const MAX_RETAINED_JOBS: usize = 256;
pub const MAX_TITLE_CHARS: usize = 160;
pub const MAX_STAGE_CHARS: usize = 96;
pub const MAX_ERROR_CHARS: usize = 512;
pub const MAX_METADATA_BYTES: usize = 8 * 1024;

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
}

impl JobKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AgentInstall => "agent.install",
            Self::PetStudio => "pet.studio",
            Self::VoiceTrain => "voice.train",
            Self::CodeDelegate => "code.delegate",
            Self::SimworldEval => "simworld.eval",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "agent.install" => Some(Self::AgentInstall),
            "pet.studio" => Some(Self::PetStudio),
            "voice.train" => Some(Self::VoiceTrain),
            "code.delegate" => Some(Self::CodeDelegate),
            "simworld.eval" => Some(Self::SimworldEval),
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
    jsonl_path: PathBuf,
    jobs: HashMap<String, AlexJob>,
    order: Vec<String>,
    cancel_hooks: HashMap<String, watch::Sender<bool>>,
}

/// Durable, broadcast-backed job store for `/_alex/jobs*`.
pub struct JobStore {
    inner: Mutex<JobStoreInner>,
    events: broadcast::Sender<JobEvent>,
    reconciled_on_boot: u64,
}

impl JobStore {
    /// Open (or create) the durable JSONL job log and reconcile any interrupted `queued|running`
    /// jobs from a prior process lifecycle cleanly to `failed`.
    pub fn open_and_reconcile(jsonl_path: PathBuf) -> Result<Arc<Self>> {
        if let Some(parent) = jsonl_path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("creating jobs dir {}", parent.display()))?;
            #[cfg(unix)]
            {
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }

        let mut jobs: HashMap<String, AlexJob> = HashMap::new();
        let mut order: Vec<String> = Vec::new();
        if jsonl_path.exists() {
            if jsonl_path.symlink_metadata()?.file_type().is_symlink() {
                bail!("refusing to open symlinked jobs log {}", jsonl_path.display());
            }
            let file = fs::File::open(&jsonl_path)
                .with_context(|| format!("opening jobs log {}", jsonl_path.display()))?;
            let reader = BufReader::new(file);
            for line in reader.lines().map_while(Result::ok) {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                // Ignore a torn trailing JSON line cleanly on crash recovery.
                let Ok(rec) = serde_json::from_str::<JobLogRecord>(trimmed) else {
                    continue;
                };
                if !jobs.contains_key(&rec.job.id) {
                    order.push(rec.job.id.clone());
                }
                jobs.insert(rec.job.id.clone(), rec.job);
            }
        }

        // Reconcile any non-terminal jobs interrupted by restart/upgrade.
        let now = utc_ms();
        let mut reconciled = 0u64;
        let ids_to_reconcile: Vec<String> = order
            .iter()
            .filter(|id| jobs.get(*id).is_some_and(|j| !j.status.is_terminal()))
            .cloned()
            .collect();
        for id in ids_to_reconcile {
            if let Some(job) = jobs.get_mut(&id) {
                job.status = JobStatus::Failed;
                job.error = Some("interrupted by server restart (reconciled on boot)".to_string());
                job.updated_at_ms = now;
                job.finished_at_ms = Some(now);
                append_jsonl_record(
                    &jsonl_path,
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
                jsonl_path,
                jobs,
                order,
                cancel_hooks: HashMap::new(),
            }),
            events,
            reconciled_on_boot: reconciled,
        }))
    }

    pub fn reconciled_on_boot(&self) -> u64 {
        self.reconciled_on_boot
    }

    pub fn subscribe(&self) -> broadcast::Receiver<JobEvent> {
        self.events.subscribe()
    }

    /// Create a new `queued` job durably and return `(job, cancel_rx)`.
    pub async fn create(&self, req: CreateJobRequest) -> Result<(AlexJob, watch::Receiver<bool>)> {
        let title = sanitize_bounded_str("title", &req.title, 1, MAX_TITLE_CHARS)?;
        let stage = match req.stage.as_deref() {
            Some(s) if !s.trim().is_empty() => Some(sanitize_bounded_str("stage", s, 1, MAX_STAGE_CHARS)?),
            _ => None,
        };
        let external_job_id = match req.external_job_id.as_deref() {
            Some(s) if !s.trim().is_empty() => Some(sanitize_id_field("external_job_id", s, 128)?),
            _ => None,
        };
        let terminal_id = match req.terminal_id.as_deref() {
            Some(s) if !s.trim().is_empty() => Some(sanitize_id_field("terminal_id", s, 128)?),
            _ => None,
        };
        let metadata = validate_metadata(req.metadata.unwrap_or_else(|| Value::Object(Default::default())))?;

        let mut g = self.inner.lock().await;
        let active_count = g.jobs.values().filter(|j| !j.status.is_terminal()).count();
        if active_count >= MAX_ACTIVE_JOBS {
            bail!("active job limit reached ({MAX_ACTIVE_JOBS}); wait for running jobs or cancel one first");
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

        let ev = JobEvent {
            event: "job.created".to_string(),
            ts_utc_ms: now,
            job: job.clone(),
        };
        append_jsonl_record(
            &g.jsonl_path,
            &JobLogRecord {
                ts_utc_ms: now,
                event: ev.event.clone(),
                job: job.clone(),
            },
        )?;

        let (cancel_tx, cancel_rx) = watch::channel(false);
        g.order.push(id.clone());
        g.jobs.insert(id.clone(), job.clone());
        g.cancel_hooks.insert(id, cancel_tx);
        let inner = &mut *g;
        trim_retained(&mut inner.jobs, &mut inner.order);
        drop(g);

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
        g.order
            .iter()
            .rev()
            .filter_map(|id| g.jobs.get(id))
            .filter(|j| kind.is_none_or(|k| j.kind == k))
            .filter(|j| status.is_none_or(|s| j.status == s))
            .cloned()
            .collect()
    }

    /// Apply a state or progress transition durably. Refuses transitions out of terminal states.
    pub async fn update(&self, id: &str, patch: JobUpdate) -> Result<AlexJob> {
        let mut g = self.inner.lock().await;
        let existing = g
            .jobs
            .get(id)
            .with_context(|| format!("job `{id}` not found"))?
            .clone();
        if existing.status.is_terminal() {
            bail!(
                "job `{id}` is already in terminal state `{}`",
                existing.status.as_str()
            );
        }

        let mut next = existing;
        let now = utc_ms();
        if let Some(st) = patch.status {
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
                Some(s) if !s.trim().is_empty() => Some(sanitize_bounded_str("stage", &s, 1, MAX_STAGE_CHARS)?),
                _ => None,
            };
        }
        if let Some(pct_opt) = patch.progress_pct {
            next.progress_pct = pct_opt.map(|p| p.min(100));
        }
        if let Some(ext_opt) = patch.external_job_id {
            next.external_job_id = match ext_opt {
                Some(s) if !s.trim().is_empty() => Some(sanitize_id_field("external_job_id", &s, 128)?),
                _ => None,
            };
        }
        if let Some(term_opt) = patch.terminal_id {
            next.terminal_id = match term_opt {
                Some(s) if !s.trim().is_empty() => Some(sanitize_id_field("terminal_id", &s, 128)?),
                _ => None,
            };
        }
        if let Some(err_opt) = patch.error {
            next.error = err_opt.map(|e| truncate_clean(&e, MAX_ERROR_CHARS));
        }
        if let Some(meta) = patch.metadata {
            next.metadata = validate_metadata(meta)?;
        }
        next.updated_at_ms = now;

        let ev_name = match next.status {
            JobStatus::Succeeded => "job.completed",
            JobStatus::Failed => "job.failed",
            JobStatus::Cancelled => "job.cancelled",
            JobStatus::Queued | JobStatus::Running => "job.updated",
        };
        let ev = JobEvent {
            event: ev_name.to_string(),
            ts_utc_ms: now,
            job: next.clone(),
        };
        append_jsonl_record(
            &g.jsonl_path,
            &JobLogRecord {
                ts_utc_ms: now,
                event: ev.event.clone(),
                job: next.clone(),
            },
        )?;

        if next.status.is_terminal() {
            g.cancel_hooks.remove(id);
        }
        g.jobs.insert(id.to_string(), next.clone());
        drop(g);

        let _ = self.events.send(ev);
        Ok(next)
    }

    /// Cancel a `queued` or `running` job, signaling its cancellation hook and persisting durably.
    pub async fn cancel(&self, id: &str) -> Result<AlexJob> {
        let mut g = self.inner.lock().await;
        let existing = g
            .jobs
            .get(id)
            .with_context(|| format!("job `{id}` not found"))?
            .clone();
        if existing.status.is_terminal() {
            bail!(
                "job `{id}` is already in terminal state `{}`",
                existing.status.as_str()
            );
        }

        let now = utc_ms();
        let mut next = existing;
        next.status = JobStatus::Cancelled;
        next.updated_at_ms = now;
        next.finished_at_ms = Some(now);

        let ev = JobEvent {
            event: "job.cancelled".to_string(),
            ts_utc_ms: now,
            job: next.clone(),
        };
        append_jsonl_record(
            &g.jsonl_path,
            &JobLogRecord {
                ts_utc_ms: now,
                event: ev.event.clone(),
                job: next.clone(),
            },
        )?;

        if let Some(tx) = g.cancel_hooks.remove(id) {
            let _ = tx.send(true);
        }
        g.jobs.insert(id.to_string(), next.clone());
        drop(g);

        let _ = self.events.send(ev);
        Ok(next)
    }
}

fn append_jsonl_record(path: &Path, rec: &JobLogRecord) -> Result<()> {
    let mut line = serde_json::to_string(rec)?;
    line.push('\n');
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    let mut f = opts
        .open(path)
        .with_context(|| format!("opening jobs jsonl {}", path.display()))?;
    f.write_all(line.as_bytes())?;
    f.sync_data()?;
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

fn check_no_secret_keys(val: &Value, depth: usize) -> Result<()> {
    if depth > 8 {
        bail!("metadata nesting exceeds maximum depth (8)");
    }
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "token"
                        | "access_token"
                        | "refresh_token"
                        | "id_token"
                        | "api_key"
                        | "apikey"
                        | "password"
                        | "secret"
                        | "authorization"
                        | "cookie"
                        | "private_key"
                ) || lower.ends_with("_token")
                    || lower.ends_with("_secret")
                    || lower.ends_with("_password")
                    || lower.ends_with("_api_key")
                {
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

    #[tokio::test]
    async fn jobs_lifecycle_sse_cancel_and_restart_reconciliation() {
        let dir = std::env::temp_dir().join(format!("alex-jobs-test-{}", uuid::Uuid::new_v4()));
        let jsonl = dir.join("jobs.jsonl");
        let store = JobStore::open_and_reconcile(jsonl.clone()).expect("open store");
        assert_eq!(store.reconciled_on_boot(), 0);

        let mut rx = store.subscribe();

        // Reject forbidden secret metadata keys fail-closed.
        assert!(
            store
                .create(CreateJobRequest {
                    kind: JobKind::AgentInstall,
                    title: "install codex".into(),
                    stage: None,
                    external_job_id: None,
                    terminal_id: None,
                    metadata: Some(serde_json::json!({ "access_token": "leak" })),
                })
                .await
                .is_err()
        );

        // Create two jobs: cancel one, leave one running across simulated restart.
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
        assert_eq!(ev1.job.id, j1.id);

        let cancelled = store.cancel(&j1.id).await.expect("cancel j1");
        assert_eq!(cancelled.status, JobStatus::Cancelled);
        assert!(*cancel_rx1.borrow_and_update());
        // Cannot cancel terminal job twice.
        assert!(store.cancel(&j1.id).await.is_err());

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

        // Append a simulated torn trailing line as if the container crashed mid-write.
        let mut f = OpenOptions::new().append(true).open(&jsonl).unwrap();
        f.write_all(b"{\"ts_utc_ms\":123,\"event\":\"truncated").unwrap();
        drop(f);
        drop(store);

        // Re-open store -> must survive torn line & reconcile running j2 to failed while preserving external_job_id!
        let rebooted = JobStore::open_and_reconcile(jsonl.clone()).expect("reboot reconcile");
        assert_eq!(rebooted.reconciled_on_boot(), 1);
        let j1_after = rebooted.get(&j1.id).await.expect("j1 preserved");
        assert_eq!(j1_after.status, JobStatus::Cancelled);
        let j2_after = rebooted.get(&j2.id).await.expect("j2 reconciled");
        assert_eq!(j2_after.status, JobStatus::Failed);
        assert_eq!(j2_after.external_job_id.as_deref(), Some("verda-gpu-99"));
        assert!(j2_after.error.as_deref().unwrap_or("").contains("restart"));

        let _ = fs::remove_dir_all(&dir);
    }
}
