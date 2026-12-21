//! Escape Velocity Track 2 — Unified Fractal `Task` Engine & De-Enum Sweep.
//!
//! Collapses legacy closed enums (`JobKind`, `CodingAgentId`) and ad-hoc job/terminal registries
//! into ONE SQLite-backed fractal `Task` engine with:
//! - **4 physical executor kinds:** `Llm`, `Js`, `Pty`, `Process`
//! - **Open data-driven `ExecutorSpec`:** `claude`, `codex`, `agy`, and any future agent live in
//!   data (`argv_template`, `mode: Headless | Pty`, `completion_signal`, `default_env`), not Rust
//!   enums!
//! - **Physical states (`Queued | Waiting | Running | Terminal`)** + `ExitReason`
//!   (`Ok | Failed | Cancelled | Expired | Lost`) strictly decoupled from open Kanban stages/meta.
//! - **Deadlock-free `PermitPool`:** transitioning `Running -> Waiting` immediately releases the
//!   task's execution permit so nested fan-out works even at concurrency = 1.
//! - **Restart-idempotent `spawn(req)`** via `UNIQUE(parent_task_id, idempotency_key)` + monotonic
//!   isolation enforcement.
//! - **Deterministic zero-LLM `TaskReceipt`** on every terminal transition.
//! - **Boot re-adoption** of live `hc` terminals matched by `alex_job_id` label instead of failing
//!   in-flight tasks on daemon restart.
//! - **`mark_human_takeover`:** pins lease, suspends TTL, and permanently flags
//!   `human_intervened = true`.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex as StdMutex};

use alex_protocol::utc_ms;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

use crate::sandbox_isolation::{IsolationMode, WorkspaceTarget, enforce_monotonic_isolation};
use crate::state_db::{StateDb, TaskRow};

pub const LEASE_KIND_TERMINAL: &str = "terminal";
pub const LEASE_KIND_HUMAN_TAKEOVER: &str = "human_takeover";
pub const LEASE_KIND_OBSERVER: &str = "observer";

/// The 4 physical executor engines shipped in Rust. All specific agents (`claude`, `codex`,
/// `agy`, custom tools, workflows) are data-driven [`ExecutorSpec`] entries over these 4 kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutorKind {
    Llm,
    Js,
    Pty,
    Process,
}

impl ExecutorKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Llm => "llm",
            Self::Js => "js",
            Self::Pty => "pty",
            Self::Process => "process",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "llm" => Ok(Self::Llm),
            "js" => Ok(Self::Js),
            "pty" => Ok(Self::Pty),
            "process" => Ok(Self::Process),
            other => bail!("unknown executor_kind `{other}` (expected: llm, js, pty, process)"),
        }
    }
}

/// Execution I/O mode declared by an [`ExecutorSpec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutorMode {
    Headless,
    Pty,
}

/// Data-driven completion signal declared by an [`ExecutorSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CompletionSignal {
    /// Completes when the underlying OS process exits.
    ProcessExit,
    /// Completes when a JSONL stdout line contains `field == value`.
    JsonLine { field: String, value: String },
    /// Completes when terminal/stdout stream emits a sentinel marker token.
    Marker { token: String },
    /// Completes explicitly via host API / workflow return.
    ExplicitApi,
}

/// Open, data-driven executor specification (replaces closed `CodingAgentId` & `JobKind` enums).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutorSpec {
    pub name: String,
    pub kind: ExecutorKind,
    #[serde(default)]
    pub argv_template: Vec<String>,
    pub mode: ExecutorMode,
    pub completion_signal: CompletionSignal,
    #[serde(default)]
    pub default_env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_dir_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_ttl_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrency: Option<usize>,
}

impl ExecutorSpec {
    /// Render `argv_template` by substituting `{{key}}` placeholders from `vars` without invoking
    /// a shell (zero command injection).
    pub fn render_argv(&self, vars: &HashMap<String, String>) -> Result<Vec<String>> {
        let mut rendered = Vec::with_capacity(self.argv_template.len());
        for arg in &self.argv_template {
            let mut out = arg.clone();
            for (k, v) in vars {
                let placeholder = format!("{{{{{k}}}}}");
                if out.contains(&placeholder) {
                    out = out.replace(&placeholder, v);
                }
            }
            if out.contains("{{") && out.contains("}}") {
                bail!(
                    "executor `{}` argv template contains unresolved placeholder in `{out}`",
                    self.name
                );
            }
            rendered.push(out);
        }
        Ok(rendered)
    }
}

/// Data-driven task engine limits (replaces hardcoded 64/256 job caps).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskLimits {
    pub max_concurrent_running: usize,
    pub default_ttl_ms: Option<u64>,
}

impl Default for TaskLimits {
    fn default() -> Self {
        Self {
            max_concurrent_running: 16,
            default_ttl_ms: Some(30 * 60 * 1000),
        }
    }
}

/// Registry of open data-driven [`ExecutorSpec`] definitions.
#[derive(Debug, Clone, Default)]
pub struct ExecutorRegistry {
    specs: BTreeMap<String, ExecutorSpec>,
}

impl ExecutorRegistry {
    /// Built-in default data definitions covering the 4 physical engines plus default data specs
    /// for `claude`, `codex`, and `agy` (all overridable/extensible from `$ALEX_DIR/repo/`).
    pub fn with_defaults() -> Self {
        let mut reg = Self::default();
        for spec in default_executor_specs() {
            reg.register(spec);
        }
        reg
    }

    pub fn register(&mut self, spec: ExecutorSpec) {
        self.specs.insert(spec.name.clone(), spec);
    }

    pub fn get(&self, name: &str) -> Option<&ExecutorSpec> {
        self.specs.get(name)
    }

    pub fn list(&self) -> Vec<&ExecutorSpec> {
        self.specs.values().collect()
    }

    /// Load and merge custom `*.json` executor specs from a directory (e.g. `$ALEX_DIR/repo/executors`).
    pub fn load_from_dir(&mut self, dir: &Path) -> Result<usize> {
        if !dir.is_dir() {
            return Ok(0);
        }
        let mut loaded = 0usize;
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let bytes = fs::read(&path)
                .with_context(|| format!("failed to read executor spec {}", path.display()))?;
            let spec: ExecutorSpec = serde_json::from_slice(&bytes)
                .with_context(|| format!("invalid executor spec JSON {}", path.display()))?;
            if spec.name.trim().is_empty() {
                bail!("executor spec {} has empty name", path.display());
            }
            self.register(spec);
            loaded += 1;
        }
        Ok(loaded)
    }
}

pub fn default_executor_specs() -> Vec<ExecutorSpec> {
    vec![
        ExecutorSpec {
            name: "llm".into(),
            kind: ExecutorKind::Llm,
            argv_template: vec![],
            mode: ExecutorMode::Headless,
            completion_signal: CompletionSignal::ExplicitApi,
            default_env: BTreeMap::new(),
            auth_dir_name: None,
            default_ttl_ms: Some(15 * 60 * 1000),
            max_concurrency: None,
        },
        ExecutorSpec {
            name: "js".into(),
            kind: ExecutorKind::Js,
            argv_template: vec![],
            mode: ExecutorMode::Headless,
            completion_signal: CompletionSignal::ExplicitApi,
            default_env: BTreeMap::new(),
            auth_dir_name: None,
            default_ttl_ms: Some(60 * 60 * 1000),
            max_concurrency: None,
        },
        ExecutorSpec {
            name: "pty".into(),
            kind: ExecutorKind::Pty,
            argv_template: vec!["{{cmd}}".into()],
            mode: ExecutorMode::Pty,
            completion_signal: CompletionSignal::ProcessExit,
            default_env: BTreeMap::new(),
            auth_dir_name: None,
            default_ttl_ms: Some(30 * 60 * 1000),
            max_concurrency: None,
        },
        ExecutorSpec {
            name: "process".into(),
            kind: ExecutorKind::Process,
            argv_template: vec!["{{cmd}}".into()],
            mode: ExecutorMode::Headless,
            completion_signal: CompletionSignal::ProcessExit,
            default_env: BTreeMap::new(),
            auth_dir_name: None,
            default_ttl_ms: Some(10 * 60 * 1000),
            max_concurrency: None,
        },
        ExecutorSpec {
            name: "claude".into(),
            kind: ExecutorKind::Pty,
            argv_template: vec!["claude".into(), "--print".into(), "{{prompt}}".into()],
            mode: ExecutorMode::Pty,
            completion_signal: CompletionSignal::ProcessExit,
            default_env: BTreeMap::from([("NO_COLOR".into(), "1".into())]),
            auth_dir_name: Some("claude".into()),
            default_ttl_ms: Some(30 * 60 * 1000),
            max_concurrency: None,
        },
        ExecutorSpec {
            name: "codex".into(),
            kind: ExecutorKind::Pty,
            argv_template: vec!["codex".into(), "exec".into(), "{{prompt}}".into()],
            mode: ExecutorMode::Pty,
            completion_signal: CompletionSignal::ProcessExit,
            default_env: BTreeMap::new(),
            auth_dir_name: Some("codex".into()),
            default_ttl_ms: Some(30 * 60 * 1000),
            max_concurrency: None,
        },
        ExecutorSpec {
            name: "agy".into(),
            kind: ExecutorKind::Pty,
            argv_template: vec!["agy".into(), "run".into(), "{{prompt}}".into()],
            mode: ExecutorMode::Pty,
            completion_signal: CompletionSignal::ProcessExit,
            default_env: BTreeMap::new(),
            auth_dir_name: Some("agy".into()),
            default_ttl_ms: Some(30 * 60 * 1000),
            max_concurrency: None,
        },
    ]
}

/// Physical task lifecycle state (strictly separate from user/Kanban `stage`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    Queued,
    Waiting,
    Running,
    Terminal,
}

impl TaskState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Waiting => "waiting",
            Self::Running => "running",
            Self::Terminal => "terminal",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim() {
            "queued" => Ok(Self::Queued),
            "waiting" => Ok(Self::Waiting),
            "running" => Ok(Self::Running),
            "terminal" => Ok(Self::Terminal),
            other => bail!("unknown task state `{other}`"),
        }
    }

    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Queued, Self::Running | Self::Waiting | Self::Terminal)
                | (Self::Running, Self::Waiting | Self::Terminal)
                | (Self::Waiting, Self::Queued | Self::Running | Self::Terminal)
        )
    }
}

impl fmt::Display for TaskState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Terminal exit reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitReason {
    Ok,
    Failed,
    Cancelled,
    Expired,
    Lost,
}

impl ExitReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Expired => "expired",
            Self::Lost => "lost",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim() {
            "ok" => Ok(Self::Ok),
            "failed" => Ok(Self::Failed),
            "cancelled" => Ok(Self::Cancelled),
            "expired" => Ok(Self::Expired),
            "lost" => Ok(Self::Lost),
            other => bail!("unknown exit_reason `{other}`"),
        }
    }
}

/// Deterministic, zero-LLM engine receipt emitted on every finite task completion.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TaskReceipt {
    pub task_id: String,
    pub executor: String,
    pub executor_kind: ExecutorKind,
    pub duration_ms: u64,
    pub tokens: u64,
    pub tokens_in: u64,
    pub tokens_out: u64,
    pub cost_usd: f64,
    pub wh: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_rev: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_rev: Option<String>,
    pub exit_reason: ExitReason,
    pub human_intervened: bool,
    pub completed_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Usage metrics supplied when completing a task to build its deterministic [`TaskReceipt`].
#[derive(Debug, Clone, Default)]
pub struct TaskCompletionMetrics {
    pub tokens_in: u64,
    pub tokens_out: u64,
    pub cost_usd: f64,
    pub wh: f64,
    pub head_rev: Option<String>,
    pub error: Option<String>,
}

/// Request to spawn a new fractal Task.
#[derive(Debug, Clone)]
pub struct SpawnTaskRequest {
    pub id: Option<String>,
    pub parent_task_id: Option<String>,
    pub idempotency_key: Option<String>,
    pub executor: String,
    pub isolation: IsolationMode,
    pub workspace: WorkspaceTarget,
    pub stage: Option<String>,
    pub meta: Value,
    pub ttl_ms: Option<u64>,
    pub base_rev: Option<String>,
}

/// Result of [`TaskEngine::spawn`].
#[derive(Debug, Clone)]
pub struct SpawnOutcome {
    pub task: TaskRow,
    /// `true` if an existing task matching `(parent_task_id, idempotency_key)` was re-attached
    /// instead of inserting a duplicate.
    pub reattached: bool,
}

/// Snapshot of a live `hc` terminal observed during boot reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveTerminalInfo {
    pub terminal_id: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    pub running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
}

/// Report from [`TaskEngine::reconcile_on_boot`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootReconcileReport {
    pub readopted_task_ids: Vec<String>,
    pub completed_task_ids: Vec<String>,
    pub lost_task_ids: Vec<String>,
    pub waiting_preserved_ids: Vec<String>,
    pub queued_preserved_ids: Vec<String>,
}

/// Deadlock-free execution permit pool: holding a permit corresponds strictly to `Running`.
/// Transitioning a task to `Waiting` releases its permit immediately so child tasks can run
/// without nested-semaphore deadlocks.
#[derive(Clone, Debug)]
pub struct PermitPool {
    semaphore: Arc<Semaphore>,
    held: Arc<StdMutex<HashMap<String, OwnedSemaphorePermit>>>,
    capacity: usize,
}

impl PermitPool {
    pub fn new(max_concurrent_running: usize) -> Self {
        let cap = max_concurrent_running.max(1);
        Self {
            semaphore: Arc::new(Semaphore::new(cap)),
            held: Arc::new(StdMutex::new(HashMap::new())),
            capacity: cap,
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn available_permits(&self) -> usize {
        self.semaphore.available_permits()
    }

    pub fn held_count(&self) -> usize {
        self.held.lock().map(|m| m.len()).unwrap_or(0)
    }

    pub fn is_holding(&self, task_id: &str) -> bool {
        self.held
            .lock()
            .map(|m| m.contains_key(task_id))
            .unwrap_or(false)
    }

    /// Acquire an execution permit for `task_id` (idempotent if `task_id` already holds one).
    pub async fn acquire(&self, task_id: &str) -> Result<()> {
        if self.is_holding(task_id) {
            return Ok(());
        }
        let permit = Arc::clone(&self.semaphore)
            .acquire_owned()
            .await
            .context("task permit semaphore closed")?;
        let mut map = self
            .held
            .lock()
            .map_err(|_| anyhow::anyhow!("permit map poisoned"))?;
        map.insert(task_id.to_string(), permit);
        Ok(())
    }

    /// Release any permit held by `task_id` immediately (called on `Running -> Waiting` or
    /// `-> Terminal`).
    pub fn release(&self, task_id: &str) -> bool {
        let removed = self
            .held
            .lock()
            .ok()
            .and_then(|mut map| map.remove(task_id));
        removed.is_some()
    }
}

/// Unified fractal `Task` engine backed by [`StateDb`], [`ExecutorRegistry`], and [`PermitPool`].
#[derive(Clone, Debug)]
pub struct TaskEngine {
    db: StateDb,
    registry: Arc<StdMutex<ExecutorRegistry>>,
    permits: PermitPool,
    limits: TaskLimits,
}

impl TaskEngine {
    pub fn new(db: StateDb, registry: ExecutorRegistry, limits: TaskLimits) -> Self {
        let permits = PermitPool::new(limits.max_concurrent_running);
        Self {
            db,
            registry: Arc::new(StdMutex::new(registry)),
            permits,
            limits,
        }
    }

    pub fn db(&self) -> &StateDb {
        &self.db
    }

    pub fn permits(&self) -> &PermitPool {
        &self.permits
    }

    pub fn register_executor(&self, spec: ExecutorSpec) -> Result<()> {
        let mut guard = self
            .registry
            .lock()
            .map_err(|_| anyhow::anyhow!("executor registry poisoned"))?;
        guard.register(spec);
        Ok(())
    }

    pub fn get_executor(&self, name: &str) -> Result<Option<ExecutorSpec>> {
        let guard = self
            .registry
            .lock()
            .map_err(|_| anyhow::anyhow!("executor registry poisoned"))?;
        Ok(guard.get(name).cloned())
    }

    /// Spawn a new fractal task or re-attach to an existing task matching
    /// `(parent_task_id, idempotency_key)` (restart-safe idempotency!).
    pub fn spawn(&self, req: SpawnTaskRequest) -> Result<SpawnOutcome> {
        let spec = self
            .get_executor(&req.executor)?
            .ok_or_else(|| anyhow::anyhow!("unknown executor `{}` in registry", req.executor))?;

        let root_task_id = if let Some(parent_id) = req.parent_task_id.as_deref() {
            let parent = self
                .db
                .get_task(parent_id)?
                .ok_or_else(|| anyhow::anyhow!("parent task `{parent_id}` not found"))?;
            let parent_iso = IsolationMode::parse(&parent.isolation)?;
            enforce_monotonic_isolation(parent_iso, req.isolation)?;
            parent.root_task_id.or(Some(parent.id))
        } else {
            None
        };

        let now_ms = utc_ms() as i64;
        let id = req
            .id
            .unwrap_or_else(|| format!("tsk-{}", Uuid::new_v4().simple()));
        let root_id = root_task_id.unwrap_or_else(|| id.clone());
        let effective_ttl = req
            .ttl_ms
            .or(spec.default_ttl_ms)
            .or(self.limits.default_ttl_ms);
        let ttl_i64 = effective_ttl.map(|t| t as i64);
        let deadline_ms = ttl_i64.map(|t| now_ms.saturating_add(t));
        let workspace_json = serde_json::to_string(&req.workspace)?;
        let meta_json = if req.meta.is_null() {
            "{}".to_string()
        } else {
            serde_json::to_string(&req.meta)?
        };

        let row = TaskRow {
            id,
            parent_task_id: req.parent_task_id,
            root_task_id: Some(root_id),
            idempotency_key: req.idempotency_key,
            executor: spec.name,
            executor_kind: spec.kind.as_str().to_string(),
            isolation: req.isolation.as_str().to_string(),
            workspace_json,
            state: TaskState::Queued.as_str().to_string(),
            exit_reason: None,
            stage: req.stage,
            meta_json,
            ttl_ms: ttl_i64,
            deadline_ms,
            terminal_id: None,
            base_rev: req.base_rev,
            head_rev: None,
            human_intervened: false,
            receipt_json: None,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };

        let (stored, inserted_new) = self.db.insert_task_idempotent(&row)?;
        Ok(SpawnOutcome {
            task: stored,
            reattached: !inserted_new,
        })
    }

    /// Acquire an execution permit and transition a task (`Queued | Waiting`) -> `Running`.
    pub async fn start_running(
        &self,
        task_id: &str,
        terminal_id: Option<&str>,
    ) -> Result<TaskRow> {
        let current = self.require_task(task_id)?;
        let cur_state = TaskState::parse(&current.state)?;
        if cur_state != TaskState::Running && !cur_state.can_transition_to(TaskState::Running) {
            bail!("cannot transition task `{task_id}` from `{cur_state}` to `running`");
        }

        // Acquire execution permit BEFORE marking Running.
        self.permits.acquire(task_id).await?;

        let mut row = self.require_task(task_id)?;
        let cur_state = TaskState::parse(&row.state)?;
        if cur_state == TaskState::Terminal {
            // Task was cancelled/expired while waiting for a permit; release immediately!
            self.permits.release(task_id);
            bail!("task `{task_id}` transitioned to terminal while awaiting execution permit");
        }
        row.state = TaskState::Running.as_str().to_string();
        if let Some(tid) = terminal_id {
            row.terminal_id = Some(tid.to_string());
        }
        row.updated_at_ms = utc_ms() as i64;
        self.db.update_task(&row)?;
        if let Some(tid) = terminal_id {
            self.db
                .acquire_task_lease(task_id, LEASE_KIND_TERMINAL, tid)?;
        }
        Ok(row)
    }

    /// Transition `Running | Queued -> Waiting` and **immediately release** the task's execution
    /// permit so child tasks can acquire permits with zero nested-semaphore deadlock!
    pub fn enter_waiting(&self, task_id: &str) -> Result<TaskRow> {
        let mut row = self.require_task(task_id)?;
        let cur_state = TaskState::parse(&row.state)?;
        if cur_state != TaskState::Waiting && !cur_state.can_transition_to(TaskState::Waiting) {
            bail!("cannot transition task `{task_id}` from `{cur_state}` to `waiting`");
        }
        row.state = TaskState::Waiting.as_str().to_string();
        row.updated_at_ms = utc_ms() as i64;
        self.db.update_task(&row)?;
        self.permits.release(task_id);
        Ok(row)
    }

    /// Transition any non-terminal task to `Terminal`, release its execution permit, and persist
    /// a deterministic zero-LLM [`TaskReceipt`].
    pub fn complete_task(
        &self,
        task_id: &str,
        exit_reason: ExitReason,
        metrics: TaskCompletionMetrics,
    ) -> Result<(TaskRow, TaskReceipt)> {
        let mut row = self.require_task(task_id)?;
        let cur_state = TaskState::parse(&row.state)?;
        if cur_state == TaskState::Terminal {
            let receipt: TaskReceipt = row
                .receipt_json
                .as_deref()
                .map(serde_json::from_str)
                .transpose()?
                .ok_or_else(|| anyhow::anyhow!("terminal task `{task_id}` missing receipt"))?;
            return Ok((row, receipt));
        }

        let now_ms = utc_ms() as i64;
        let duration_ms = (now_ms - row.created_at_ms).max(0) as u64;
        let head_rev = metrics.head_rev.or_else(|| row.head_rev.clone());
        let executor_kind = ExecutorKind::parse(&row.executor_kind)?;
        let receipt = TaskReceipt {
            task_id: row.id.clone(),
            executor: row.executor.clone(),
            executor_kind,
            duration_ms,
            tokens: metrics.tokens_in.saturating_add(metrics.tokens_out),
            tokens_in: metrics.tokens_in,
            tokens_out: metrics.tokens_out,
            cost_usd: metrics.cost_usd,
            wh: metrics.wh,
            base_rev: row.base_rev.clone(),
            head_rev: head_rev.clone(),
            exit_reason,
            human_intervened: row.human_intervened,
            completed_at_ms: now_ms,
            error: metrics.error,
        };

        row.state = TaskState::Terminal.as_str().to_string();
        row.exit_reason = Some(exit_reason.as_str().to_string());
        row.head_rev = head_rev;
        row.receipt_json = Some(serde_json::to_string(&receipt)?);
        row.updated_at_ms = now_ms;
        self.db.update_task(&row)?;

        // Release execution permit and terminal process lease (human_takeover / observer leases
        // stay intact so sandbox cleanup waits until operator detaches!).
        self.permits.release(task_id);
        if let Some(tid) = row.terminal_id.as_deref() {
            let _ = self.db.release_task_lease(task_id, LEASE_KIND_TERMINAL, tid);
        }

        Ok((row, receipt))
    }

    /// Update open Kanban stage and/or namespaced metadata WITHOUT altering physical `TaskState`
    /// or killing any running process.
    pub fn update_stage_and_meta(
        &self,
        task_id: &str,
        stage: Option<String>,
        meta_patch: Option<Value>,
    ) -> Result<TaskRow> {
        let mut row = self.require_task(task_id)?;
        if let Some(s) = stage {
            row.stage = Some(s);
        }
        if let Some(patch) = meta_patch {
            let mut existing: Value =
                serde_json::from_str(&row.meta_json).unwrap_or_else(|_| json!({}));
            if let (Some(dst), Some(src)) = (existing.as_object_mut(), patch.as_object()) {
                for (k, v) in src {
                    dst.insert(k.clone(), v.clone());
                }
                row.meta_json = serde_json::to_string(&existing)?;
            } else {
                row.meta_json = serde_json::to_string(&patch)?;
            }
        }
        row.updated_at_ms = utc_ms() as i64;
        self.db.update_task(&row)?;
        Ok(row)
    }

    /// Mark that a human operator took over this task's PTY:
    /// - Pins a persistent `human_takeover` lease in `task_leases` (blocking sandbox purge!)
    /// - Suspends TTL (`deadline_ms = None`, recording `ttl_suspended = true` in `meta_json`)
    /// - Sets `human_intervened = true` permanently (so GRPO groups exclude taken-over attempts!)
    pub fn mark_human_takeover(&self, task_id: &str, holder: &str) -> Result<TaskRow> {
        if holder.trim().is_empty() {
            bail!("human takeover holder must not be empty");
        }
        let mut row = self.require_task(task_id)?;
        row.human_intervened = true;
        row.deadline_ms = None;

        let mut meta: Value = serde_json::from_str(&row.meta_json).unwrap_or_else(|_| json!({}));
        if let Some(obj) = meta.as_object_mut() {
            obj.insert("ttl_suspended".into(), Value::Bool(true));
            obj.insert("takeover_holder".into(), Value::String(holder.to_string()));
        }
        row.meta_json = serde_json::to_string(&meta)?;
        row.updated_at_ms = utc_ms() as i64;
        self.db.update_task(&row)?;
        self.db
            .acquire_task_lease(task_id, LEASE_KIND_HUMAN_TAKEOVER, holder)?;
        Ok(row)
    }

    /// Release the `human_takeover` lease when the operator detaches, while permanently
    /// preserving `human_intervened = true`.
    pub fn release_human_takeover(&self, task_id: &str, holder: &str) -> Result<bool> {
        self.db
            .release_task_lease(task_id, LEASE_KIND_HUMAN_TAKEOVER, holder)
    }

    /// Expire non-terminal tasks whose `deadline_ms <= now_ms`.
    /// Tasks with suspended TTL (`deadline_ms == None`) or an active `human_takeover` lease are
    /// never expired.
    pub fn expire_overdue_tasks(&self, now_ms: i64) -> Result<Vec<String>> {
        let mut expired_ids = Vec::new();
        for task in self.db.list_non_terminal_tasks()? {
            let Some(deadline) = task.deadline_ms else {
                continue;
            };
            if deadline > now_ms {
                continue;
            }
            let leases = self.db.list_task_leases(&task.id)?;
            if leases.iter().any(|l| l.lease_kind == LEASE_KIND_HUMAN_TAKEOVER) {
                continue;
            }
            let _ = self.complete_task(
                &task.id,
                ExitReason::Expired,
                TaskCompletionMetrics {
                    error: Some(format!("task exceeded deadline {deadline}")),
                    ..Default::default()
                },
            )?;
            expired_ids.push(task.id);
        }
        Ok(expired_ids)
    }

    /// Boot reconciliation: re-adopts live `hc` terminals matching `alex_job_id` (or
    /// `alex_task_id` / `terminal_id`) instead of failing in-flight tasks on daemon restart!
    pub fn reconcile_on_boot(
        &self,
        live_terminals: &[LiveTerminalInfo],
    ) -> Result<BootReconcileReport> {
        let mut report = BootReconcileReport::default();
        let non_terminal = self.db.list_non_terminal_tasks()?;

        // First pass: reconcile Running / Queued tasks against live terminals.
        let mut waiting_tasks = Vec::new();
        for mut task in non_terminal {
            let state = TaskState::parse(&task.state)?;
            if state == TaskState::Waiting {
                waiting_tasks.push(task);
                continue;
            }

            let matched = find_matching_terminal(&task, live_terminals);
            match matched {
                Some(term) if term.running => {
                    // Re-adopt live terminal! Never fail or duplicate.
                    task.state = TaskState::Running.as_str().to_string();
                    task.terminal_id = Some(term.terminal_id.clone());
                    task.updated_at_ms = utc_ms() as i64;
                    self.db.update_task(&task)?;
                    self.db
                        .acquire_task_lease(&task.id, LEASE_KIND_TERMINAL, &term.terminal_id)?;
                    report.readopted_task_ids.push(task.id);
                }
                Some(term) => {
                    // Terminal finished while daemon was restarting: emit deterministic receipt.
                    let reason = if term.exit_code == Some(0) {
                        ExitReason::Ok
                    } else {
                        ExitReason::Failed
                    };
                    let err = if reason == ExitReason::Failed {
                        Some(format!(
                            "terminal `{}` exited with code {:?}",
                            term.terminal_id, term.exit_code
                        ))
                    } else {
                        None
                    };
                    let _ = self.complete_task(
                        &task.id,
                        reason,
                        TaskCompletionMetrics {
                            error: err,
                            ..Default::default()
                        },
                    )?;
                    report.completed_task_ids.push(task.id);
                }
                None => match state {
                    TaskState::Queued => {
                        report.queued_preserved_ids.push(task.id);
                    }
                    TaskState::Running => {
                        let _ = self.complete_task(
                            &task.id,
                            ExitReason::Lost,
                            TaskCompletionMetrics {
                                error: Some(
                                    "process lost across daemon restart with no live terminal"
                                        .into(),
                                ),
                                ..Default::default()
                            },
                        )?;
                        report.lost_task_ids.push(task.id);
                    }
                    TaskState::Waiting | TaskState::Terminal => {}
                },
            }
        }

        // Second pass: Waiting parents remain Waiting so re-adopted/queued children can complete.
        for task in waiting_tasks {
            report.waiting_preserved_ids.push(task.id);
        }

        Ok(report)
    }

    fn require_task(&self, task_id: &str) -> Result<TaskRow> {
        self.db
            .get_task(task_id)?
            .ok_or_else(|| anyhow::anyhow!("task `{task_id}` not found"))
    }
}

fn find_matching_terminal<'a>(
    task: &TaskRow,
    live_terminals: &'a [LiveTerminalInfo],
) -> Option<&'a LiveTerminalInfo> {
    live_terminals.iter().find(|t| {
        t.labels.get("alex_job_id").map(String::as_str) == Some(task.id.as_str())
            || t.labels.get("alex_task_id").map(String::as_str) == Some(task.id.as_str())
            || task
                .terminal_id
                .as_deref()
                .is_some_and(|tid| tid == t.terminal_id)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::Duration;

    fn temp_alex_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "alex-task-engine-test-{label}-{}-{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn waiting_releases_permit_preventing_nested_semaphore_deadlock() {
        let dir = temp_alex_dir("nested-permit");
        let (db, _auth) = StateDb::open_at_alex_dir(&dir).unwrap();
        // Concurrency = 1! If parent kept its permit while Waiting, child would deadlock forever.
        let engine = TaskEngine::new(
            db,
            ExecutorRegistry::with_defaults(),
            TaskLimits {
                max_concurrent_running: 1,
                default_ttl_ms: Some(60_000),
            },
        );

        let parent = engine
            .spawn(SpawnTaskRequest {
                id: Some("task-parent".into()),
                parent_task_id: None,
                idempotency_key: Some("root-wf".into()),
                executor: "js".into(),
                isolation: IsolationMode::Shared,
                workspace: WorkspaceTarget::Identity,
                stage: Some("orchestrating".into()),
                meta: json!({}),
                ttl_ms: None,
                base_rev: None,
            })
            .unwrap()
            .task;

        // Parent acquires the ONLY execution permit.
        engine.start_running(&parent.id, None).await.unwrap();
        assert_eq!(engine.permits().available_permits(), 0);
        assert!(engine.permits().is_holding(&parent.id));

        // Parent spawns child and enters Waiting -> permit MUST be released immediately!
        let child = engine
            .spawn(SpawnTaskRequest {
                id: Some("task-child".into()),
                parent_task_id: Some(parent.id.clone()),
                idempotency_key: Some("attempt-1".into()),
                executor: "claude".into(),
                isolation: IsolationMode::Sandbox,
                workspace: WorkspaceTarget::Scratch,
                stage: Some("coding".into()),
                meta: json!({}),
                ttl_ms: None,
                base_rev: None,
            })
            .unwrap()
            .task;

        engine.enter_waiting(&parent.id).unwrap();
        assert_eq!(
            engine.permits().available_permits(),
            1,
            "transitioning to Waiting must release execution permit"
        );
        assert!(!engine.permits().is_holding(&parent.id));

        // Child acquires the single permit with a strict timeout proving zero deadlock!
        tokio::time::timeout(
            Duration::from_secs(2),
            engine.start_running(&child.id, Some("term-c1")),
        )
        .await
        .expect("child must acquire permit without deadlocking")
        .unwrap();
        assert_eq!(engine.permits().available_permits(), 0);

        // Child finishes -> deterministic receipt + permit released -> parent resumes & completes!
        let (_child_done, child_receipt) = engine
            .complete_task(
                &child.id,
                ExitReason::Ok,
                TaskCompletionMetrics {
                    tokens_in: 500,
                    tokens_out: 200,
                    cost_usd: 0.012,
                    wh: 0.004,
                    head_rev: Some("rev-child-1".into()),
                    error: None,
                },
            )
            .unwrap();
        assert_eq!(child_receipt.tokens, 700);
        assert_eq!(child_receipt.exit_reason, ExitReason::Ok);
        assert_eq!(engine.permits().available_permits(), 1);

        tokio::time::timeout(
            Duration::from_secs(2),
            engine.start_running(&parent.id, None),
        )
        .await
        .expect("parent must re-acquire permit after child completes")
        .unwrap();
        let (_parent_done, parent_receipt) = engine
            .complete_task(&parent.id, ExitReason::Ok, TaskCompletionMetrics::default())
            .unwrap();
        assert_eq!(parent_receipt.exit_reason, ExitReason::Ok);
        assert_eq!(engine.permits().available_permits(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unique_parent_idempotency_key_reattaches_across_restarts_and_enforces_monotonic_isolation() {
        let dir = temp_alex_dir("idempotent");
        let (db, _auth) = StateDb::open_at_alex_dir(&dir).unwrap();
        let engine = TaskEngine::new(db.clone(), ExecutorRegistry::with_defaults(), TaskLimits::default());

        let parent = engine
            .spawn(SpawnTaskRequest {
                id: Some("task-wf".into()),
                parent_task_id: None,
                idempotency_key: Some("bakeoff-run-1".into()),
                executor: "js".into(),
                isolation: IsolationMode::Sandbox,
                workspace: WorkspaceTarget::Identity,
                stage: None,
                meta: json!({}),
                ttl_ms: None,
                base_rev: Some("base123".into()),
            })
            .unwrap();
        assert!(!parent.reattached);

        // Child cannot weaken parent's Sandbox isolation to Shared.
        let weaken_err = engine.spawn(SpawnTaskRequest {
            id: None,
            parent_task_id: Some(parent.task.id.clone()),
            idempotency_key: Some("weaker".into()),
            executor: "process".into(),
            isolation: IsolationMode::Shared,
            workspace: WorkspaceTarget::Scratch,
            stage: None,
            meta: json!({}),
            ttl_ms: None,
            base_rev: None,
        });
        assert!(weaken_err.is_err());

        // Spawn child with key "slot-a".
        let first = engine
            .spawn(SpawnTaskRequest {
                id: None,
                parent_task_id: Some(parent.task.id.clone()),
                idempotency_key: Some("slot-a".into()),
                executor: "claude".into(),
                isolation: IsolationMode::Sandbox,
                workspace: WorkspaceTarget::Identity,
                stage: Some("column:todo".into()),
                meta: json!({ "attempt": 1 }),
                ttl_ms: None,
                base_rev: Some("base123".into()),
            })
            .unwrap();
        assert!(!first.reattached);

        // Simulate daemon restart by reopening state.db and spawning the same (parent, key).
        let (db2, _auth2) = StateDb::open_at_alex_dir(&dir).unwrap();
        let engine2 = TaskEngine::new(db2.clone(), ExecutorRegistry::with_defaults(), TaskLimits::default());
        let second = engine2
            .spawn(SpawnTaskRequest {
                id: None,
                parent_task_id: Some(parent.task.id.clone()),
                idempotency_key: Some("slot-a".into()),
                executor: "claude".into(),
                isolation: IsolationMode::Sandbox,
                workspace: WorkspaceTarget::Identity,
                stage: Some("column:todo".into()),
                meta: json!({}),
                ttl_ms: None,
                base_rev: Some("base123".into()),
            })
            .unwrap();
        assert!(second.reattached, "must re-attach to existing child on restart");
        assert_eq!(second.task.id, first.task.id);
        assert_eq!(db2.list_child_tasks(&parent.task.id).unwrap().len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn human_takeover_pins_lease_suspends_ttl_and_persists_flag_in_receipt() {
        let dir = temp_alex_dir("takeover");
        let (db, _auth) = StateDb::open_at_alex_dir(&dir).unwrap();
        let engine = TaskEngine::new(db.clone(), ExecutorRegistry::with_defaults(), TaskLimits::default());

        let spawned = engine
            .spawn(SpawnTaskRequest {
                id: Some("task-pty-1".into()),
                parent_task_id: None,
                idempotency_key: None,
                executor: "codex".into(),
                isolation: IsolationMode::Sandbox,
                workspace: WorkspaceTarget::Scratch,
                stage: Some("running".into()),
                meta: json!({}),
                ttl_ms: Some(1000),
                base_rev: None,
            })
            .unwrap();
        assert!(spawned.task.deadline_ms.is_some());

        engine
            .start_running(&spawned.task.id, Some("hc-term-99"))
            .await
            .unwrap();

        // Moving Kanban stage does NOT alter physical state.
        let moved = engine
            .update_stage_and_meta(
                &spawned.task.id,
                Some("kanban:review".into()),
                Some(json!({ "kanban.priority": "high" })),
            )
            .unwrap();
        assert_eq!(moved.state, "running");
        assert_eq!(moved.stage.as_deref(), Some("kanban:review"));

        // Human takes over PTY!
        let taken = engine
            .mark_human_takeover(&spawned.task.id, "felipe@web")
            .unwrap();
        assert!(taken.human_intervened);
        assert!(taken.deadline_ms.is_none(), "TTL must be suspended on human takeover");
        let leases = db.list_task_leases(&spawned.task.id).unwrap();
        assert!(
            leases
                .iter()
                .any(|l| l.lease_kind == LEASE_KIND_HUMAN_TAKEOVER && l.holder == "felipe@web")
        );

        // Overdue expiration sweep far in the future must NOT expire a taken-over task.
        let expired = engine.expire_overdue_tasks(i64::MAX / 2).unwrap();
        assert!(expired.is_empty());

        // Completing task preserves `human_intervened = true` in deterministic receipt, AND keeps
        // the `human_takeover` lease pinned until operator explicitly detaches!
        let (_done, receipt) = engine
            .complete_task(&spawned.task.id, ExitReason::Ok, TaskCompletionMetrics::default())
            .unwrap();
        assert!(receipt.human_intervened);
        assert!(
            db.list_task_leases(&spawned.task.id)
                .unwrap()
                .iter()
                .any(|l| l.lease_kind == LEASE_KIND_HUMAN_TAKEOVER),
            "human_takeover lease must remain pinned until operator detaches"
        );

        assert!(
            engine
                .release_human_takeover(&spawned.task.id, "felipe@web")
                .unwrap()
        );
        assert_eq!(db.count_task_leases(&spawned.task.id).unwrap(), 0);
        // `human_intervened` remains permanently true on the DB row.
        assert!(db.get_task(&spawned.task.id).unwrap().unwrap().human_intervened);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn boot_reconciliation_readopts_live_hc_terminals_by_alex_job_id_label() {
        let dir = temp_alex_dir("reconcile");
        let (db, _auth) = StateDb::open_at_alex_dir(&dir).unwrap();
        let engine = TaskEngine::new(db.clone(), ExecutorRegistry::with_defaults(), TaskLimits::default());

        let t_live = engine
            .spawn(SpawnTaskRequest {
                id: Some("task-alive".into()),
                parent_task_id: None,
                idempotency_key: None,
                executor: "claude".into(),
                isolation: IsolationMode::Sandbox,
                workspace: WorkspaceTarget::Scratch,
                stage: None,
                meta: json!({}),
                ttl_ms: None,
                base_rev: None,
            })
            .unwrap()
            .task;
        engine.start_running(&t_live.id, None).await.unwrap();

        let t_exited = engine
            .spawn(SpawnTaskRequest {
                id: Some("task-exited-ok".into()),
                parent_task_id: None,
                idempotency_key: None,
                executor: "codex".into(),
                isolation: IsolationMode::Sandbox,
                workspace: WorkspaceTarget::Scratch,
                stage: None,
                meta: json!({}),
                ttl_ms: None,
                base_rev: None,
            })
            .unwrap()
            .task;
        engine.start_running(&t_exited.id, None).await.unwrap();

        let t_lost = engine
            .spawn(SpawnTaskRequest {
                id: Some("task-lost".into()),
                parent_task_id: None,
                idempotency_key: None,
                executor: "process".into(),
                isolation: IsolationMode::Sandbox,
                workspace: WorkspaceTarget::Scratch,
                stage: None,
                meta: json!({}),
                ttl_ms: None,
                base_rev: None,
            })
            .unwrap()
            .task;
        engine.start_running(&t_lost.id, None).await.unwrap();

        // Simulate restart with fresh TaskEngine over same state.db.
        let (db_after, _) = StateDb::open_at_alex_dir(&dir).unwrap();
        let engine_after = TaskEngine::new(
            db_after.clone(),
            ExecutorRegistry::with_defaults(),
            TaskLimits::default(),
        );
        let live_terms = vec![
            LiveTerminalInfo {
                terminal_id: "hc-term-live".into(),
                labels: BTreeMap::from([("alex_job_id".into(), "task-alive".into())]),
                running: true,
                exit_code: None,
            },
            LiveTerminalInfo {
                terminal_id: "hc-term-done".into(),
                labels: BTreeMap::from([("alex_job_id".into(), "task-exited-ok".into())]),
                running: false,
                exit_code: Some(0),
            },
        ];

        let report = engine_after.reconcile_on_boot(&live_terms).unwrap();
        assert_eq!(report.readopted_task_ids, vec!["task-alive".to_string()]);
        assert_eq!(report.completed_task_ids, vec!["task-exited-ok".to_string()]);
        assert_eq!(report.lost_task_ids, vec!["task-lost".to_string()]);

        let alive_row = db_after.get_task("task-alive").unwrap().unwrap();
        assert_eq!(alive_row.state, "running");
        assert_eq!(alive_row.terminal_id.as_deref(), Some("hc-term-live"));
        assert!(
            db_after
                .list_task_leases("task-alive")
                .unwrap()
                .iter()
                .any(|l| l.lease_kind == LEASE_KIND_TERMINAL && l.holder == "hc-term-live")
        );

        let ok_row = db_after.get_task("task-exited-ok").unwrap().unwrap();
        assert_eq!(ok_row.state, "terminal");
        assert_eq!(ok_row.exit_reason.as_deref(), Some("ok"));
        assert!(ok_row.receipt_json.is_some());

        let lost_row = db_after.get_task("task-lost").unwrap().unwrap();
        assert_eq!(lost_row.state, "terminal");
        assert_eq!(lost_row.exit_reason.as_deref(), Some("lost"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn data_driven_executor_registry_loads_custom_specs_and_renders_argv() {
        let dir = temp_alex_dir("exec-reg");
        let exec_dir = dir.join("repo/executors");
        fs::create_dir_all(&exec_dir).unwrap();
        let custom = ExecutorSpec {
            name: "my-custom-agent".into(),
            kind: ExecutorKind::Pty,
            argv_template: vec!["my-agent".into(), "--task".into(), "{{prompt}}".into()],
            mode: ExecutorMode::Pty,
            completion_signal: CompletionSignal::Marker {
                token: "__ALEX_DONE__".into(),
            },
            default_env: BTreeMap::from([("AGENT_MODE".into(), "batch".into())]),
            auth_dir_name: Some("my-custom-agent".into()),
            default_ttl_ms: Some(120_000),
            max_concurrency: Some(4),
        };
        fs::write(
            exec_dir.join("my-custom-agent.json"),
            serde_json::to_vec_pretty(&custom).unwrap(),
        )
        .unwrap();

        let mut reg = ExecutorRegistry::with_defaults();
        assert_eq!(reg.load_from_dir(&exec_dir).unwrap(), 1);
        let spec = reg.get("my-custom-agent").unwrap();
        let argv = spec
            .render_argv(&HashMap::from([("prompt".into(), "fix bug 42".into())]))
            .unwrap();
        assert_eq!(argv, vec!["my-agent", "--task", "fix bug 42"]);

        let _ = fs::remove_dir_all(&dir);
    }
}
