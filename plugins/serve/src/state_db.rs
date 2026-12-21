//! Escape Velocity Track 2 — Unified SQLite Metadata Store (`$ALEX_DIR/runtime/state.db`).
//!
//! Architectural invariants:
//! - ONE SQLite metadata DB per `$ALEX_DIR` (zero `ATTACH` 10-DB wall, single-transaction joins).
//! - `PRAGMA auto_vacuum = INCREMENTAL` MUST be set BEFORE creating any table so SQLite
//!   writes the page-pointer map from page 1 and `incremental_vacuum(N)` reclaims pages without
//!   full `VACUUM` stalls.
//! - `PRAGMA journal_mode = WAL`, `PRAGMA foreign_keys = ON`,
//!   `PRAGMA journal_size_limit = 16777216` (16 MiB).
//! - **Zero raw payloads inline:** step observation / tool-result columns store content-addressed
//!   blob references (`sha256:<64hex>`) or bounded inline previews (`<= 4 KiB`), never raw dumps.
//! - **Structurally separate evaluator-only `outcomes` writes:** acting tasks receive an
//!   [`ActingDbView`] with zero outcome-write surface and cannot construct an [`EvaluatorGrant`].
//!   Only the host [`EvaluatorAuthority`] can mint a verified [`EvaluatorGrant`] for
//!   [`EvaluatorWriter::record_outcome`].

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use alex_protocol::utc_ms;
use anyhow::{Context, Result, anyhow, bail};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// 16 MiB WAL journal size cap (`PRAGMA journal_size_limit`).
pub const JOURNAL_SIZE_LIMIT_BYTES: i64 = 16 * 1024 * 1024;
/// Maximum allowed bytes for an inline `*_blob` column reference in `episode_steps` (4 KiB).
pub const MAX_INLINE_STEP_BLOB_BYTES: usize = 4 * 1024;
/// Maximum allowed bytes for a single `plugin_kv` JSON value (1 MiB).
pub const MAX_PLUGIN_KV_VALUE_BYTES: usize = 1024 * 1024;

const SCHEMA_USER_VERSION: i32 = 1;

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS cycles (
    id TEXT PRIMARY KEY,
    state TEXT NOT NULL,
    cadence TEXT NOT NULL,
    opened_at_ms INTEGER NOT NULL,
    sealed_at_ms INTEGER,
    harvested_at_ms INTEGER,
    receipt_json TEXT
);

CREATE INDEX IF NOT EXISTS idx_cycles_state ON cycles(state);

CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    parent_task_id TEXT,
    root_task_id TEXT,
    idempotency_key TEXT,
    executor TEXT NOT NULL,
    executor_kind TEXT NOT NULL,
    isolation TEXT NOT NULL,
    workspace_json TEXT NOT NULL,
    state TEXT NOT NULL,
    exit_reason TEXT,
    stage TEXT,
    meta_json TEXT NOT NULL DEFAULT '{}',
    ttl_ms INTEGER,
    deadline_ms INTEGER,
    terminal_id TEXT,
    base_rev TEXT,
    head_rev TEXT,
    human_intervened INTEGER NOT NULL DEFAULT 0,
    receipt_json TEXT,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(parent_task_id, idempotency_key)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_tasks_root_idempotency
    ON tasks(idempotency_key)
    WHERE parent_task_id IS NULL AND idempotency_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_tasks_parent ON tasks(parent_task_id);
CREATE INDEX IF NOT EXISTS idx_tasks_root ON tasks(root_task_id);
CREATE INDEX IF NOT EXISTS idx_tasks_state ON tasks(state);
CREATE INDEX IF NOT EXISTS idx_tasks_terminal ON tasks(terminal_id);

CREATE TABLE IF NOT EXISTS task_leases (
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    lease_kind TEXT NOT NULL,
    holder TEXT NOT NULL,
    acquired_at_ms INTEGER NOT NULL,
    PRIMARY KEY(task_id, lease_kind, holder)
);

CREATE INDEX IF NOT EXISTS idx_task_leases_task ON task_leases(task_id);

CREATE TABLE IF NOT EXISTS episodes (
    id TEXT PRIMARY KEY,
    cycle_id TEXT NOT NULL,
    task_id TEXT,
    parent_episode_id TEXT,
    session_id TEXT,
    harness_commit_before TEXT,
    harness_commit_after TEXT,
    binary_sha256 TEXT,
    model TEXT,
    checkpoint_gen_id TEXT,
    sampling_json TEXT,
    system_prompt_sha256 TEXT,
    tools_sha256 TEXT,
    attempt_id TEXT,
    seed INTEGER,
    split TEXT NOT NULL,
    provenance TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_episodes_cycle ON episodes(cycle_id);
CREATE INDEX IF NOT EXISTS idx_episodes_task ON episodes(task_id);
CREATE INDEX IF NOT EXISTS idx_episodes_session ON episodes(session_id);
CREATE INDEX IF NOT EXISTS idx_episodes_split ON episodes(split);

CREATE TABLE IF NOT EXISTS episode_steps (
    id TEXT PRIMARY KEY,
    episode_id TEXT NOT NULL REFERENCES episodes(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    obs_before_blob TEXT,
    action_json TEXT,
    tool_result_blob TEXT,
    obs_after_blob TEXT,
    media_hashes_json TEXT,
    latent_model_digest TEXT,
    axmk_row_id INTEGER,
    tokens_in INTEGER NOT NULL DEFAULT 0,
    tokens_out INTEGER NOT NULL DEFAULT 0,
    tokens_cached INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    created_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_episode_steps_ep_seq ON episode_steps(episode_id, seq);

CREATE TABLE IF NOT EXISTS outcomes (
    id TEXT PRIMARY KEY,
    episode_id TEXT NOT NULL REFERENCES episodes(id) ON DELETE CASCADE,
    evaluator_id TEXT NOT NULL,
    evaluator_kind TEXT NOT NULL,
    evaluator_rev TEXT NOT NULL,
    verdict TEXT NOT NULL,
    score REAL,
    reason TEXT,
    created_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_outcomes_episode ON outcomes(episode_id);

CREATE TABLE IF NOT EXISTS plugin_kv (
    plugin_id TEXT NOT NULL,
    key TEXT NOT NULL,
    value_json TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY(plugin_id, key)
);
"#;

/// Runtime SQLite PRAGMA inspection report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqlitePragmaStatus {
    /// 0 = NONE, 1 = FULL, 2 = INCREMENTAL.
    pub auto_vacuum: i64,
    pub journal_mode: String,
    pub foreign_keys: bool,
    pub journal_size_limit: i64,
    pub freelist_count: i64,
    pub page_count: i64,
    pub user_version: i64,
}

/// Result of running `PRAGMA incremental_vacuum`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VacuumReport {
    pub freelist_before: i64,
    pub freelist_after: i64,
    pub reclaimed_pages: i64,
}

/// Row in `cycles`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CycleRow {
    pub id: String,
    pub state: String,
    pub cadence: String,
    pub opened_at_ms: i64,
    pub sealed_at_ms: Option<i64>,
    pub harvested_at_ms: Option<i64>,
    pub receipt_json: Option<String>,
}

/// Row in `tasks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskRow {
    pub id: String,
    pub parent_task_id: Option<String>,
    pub root_task_id: Option<String>,
    pub idempotency_key: Option<String>,
    pub executor: String,
    pub executor_kind: String,
    pub isolation: String,
    pub workspace_json: String,
    pub state: String,
    pub exit_reason: Option<String>,
    pub stage: Option<String>,
    pub meta_json: String,
    pub ttl_ms: Option<i64>,
    pub deadline_ms: Option<i64>,
    pub terminal_id: Option<String>,
    pub base_rev: Option<String>,
    pub head_rev: Option<String>,
    pub human_intervened: bool,
    pub receipt_json: Option<String>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

/// Row in `task_leases`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskLeaseRow {
    pub task_id: String,
    pub lease_kind: String,
    pub holder: String,
    pub acquired_at_ms: i64,
}

/// Row in `episodes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpisodeRow {
    pub id: String,
    pub cycle_id: String,
    pub task_id: Option<String>,
    pub parent_episode_id: Option<String>,
    pub session_id: Option<String>,
    pub harness_commit_before: Option<String>,
    pub harness_commit_after: Option<String>,
    pub binary_sha256: Option<String>,
    pub model: Option<String>,
    pub checkpoint_gen_id: Option<String>,
    pub sampling_json: Option<String>,
    pub system_prompt_sha256: Option<String>,
    pub tools_sha256: Option<String>,
    pub attempt_id: Option<String>,
    pub seed: Option<i64>,
    pub split: String,
    pub provenance: String,
    pub status: String,
    pub created_at_ms: i64,
}

/// Row in `episode_steps`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpisodeStepRow {
    pub id: String,
    pub episode_id: String,
    pub seq: i64,
    pub obs_before_blob: Option<String>,
    pub action_json: Option<String>,
    pub tool_result_blob: Option<String>,
    pub obs_after_blob: Option<String>,
    pub media_hashes_json: Option<String>,
    pub latent_model_digest: Option<String>,
    pub axmk_row_id: Option<i64>,
    pub tokens_in: i64,
    pub tokens_out: i64,
    pub tokens_cached: i64,
    pub duration_ms: i64,
    pub created_at_ms: i64,
}

/// Evaluator kind permitted to record an outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvaluatorKind {
    Code,
    Decision,
    LlmJudge,
}

impl EvaluatorKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Code => "code",
            Self::Decision => "decision",
            Self::LlmJudge => "llm_judge",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim() {
            "code" => Ok(Self::Code),
            "decision" => Ok(Self::Decision),
            "llm_judge" => Ok(Self::LlmJudge),
            other => bail!("unknown evaluator_kind `{other}` (expected: code, decision, llm_judge)"),
        }
    }
}

/// Outcome verdict written exclusively by evaluators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeVerdict {
    Pass,
    Fail,
    Inconclusive,
}

impl OutcomeVerdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Inconclusive => "inconclusive",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim() {
            "pass" => Ok(Self::Pass),
            "fail" => Ok(Self::Fail),
            "inconclusive" => Ok(Self::Inconclusive),
            other => bail!("unknown outcome verdict `{other}` (expected: pass, fail, inconclusive)"),
        }
    }
}

/// Row in `outcomes`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutcomeRow {
    pub id: String,
    pub episode_id: String,
    pub evaluator_id: String,
    pub evaluator_kind: String,
    pub evaluator_rev: String,
    pub verdict: String,
    pub score: Option<f64>,
    pub reason: Option<String>,
    pub created_at_ms: i64,
}

/// Request to record an evaluator-signed outcome.
#[derive(Debug, Clone)]
pub struct RecordOutcomeRequest {
    pub id: Option<String>,
    pub episode_id: String,
    pub verdict: OutcomeVerdict,
    pub score: Option<f64>,
    pub reason: Option<String>,
}

/// Row in `plugin_kv`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginKvRow {
    pub plugin_id: String,
    pub key: String,
    pub value_json: String,
    pub updated_at_ms: i64,
}

/// Unforgeable host-minted capability grant required to write to `outcomes`.
///
/// Intentionally does NOT implement `Deserialize` or `Default`, and keeps all fields private
/// so neither an acting task nor untrusted JSON can construct or forge a grant.
#[derive(Clone)]
pub struct EvaluatorGrant {
    authority_token: [u8; 32],
    evaluator_id: String,
    evaluator_kind: EvaluatorKind,
    evaluator_rev: String,
    expires_at_ms: Option<i64>,
    allowed_episode_id: Option<String>,
}

impl fmt::Debug for EvaluatorGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EvaluatorGrant")
            .field("evaluator_id", &self.evaluator_id)
            .field("evaluator_kind", &self.evaluator_kind)
            .field("evaluator_rev", &self.evaluator_rev)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("allowed_episode_id", &self.allowed_episode_id)
            .finish_non_exhaustive()
    }
}

impl EvaluatorGrant {
    pub fn evaluator_id(&self) -> &str {
        &self.evaluator_id
    }

    pub fn evaluator_kind(&self) -> EvaluatorKind {
        self.evaluator_kind
    }

    pub fn evaluator_rev(&self) -> &str {
        &self.evaluator_rev
    }
}

/// Host-only authority that mints [`EvaluatorGrant`] tokens bound to a specific [`StateDb`].
/// Never passed into acting tasks, QuickJS workflows, or sandboxed child executors.
#[derive(Clone)]
pub struct EvaluatorAuthority {
    authority_token: [u8; 32],
}

impl EvaluatorAuthority {
    fn new_random() -> Self {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let mut token = [0u8; 32];
        token[..16].copy_from_slice(a.as_bytes());
        token[16..].copy_from_slice(b.as_bytes());
        Self {
            authority_token: token,
        }
    }

    /// Issue a scoped evaluator grant. Rejects blank evaluator metadata fail-closed.
    pub fn issue_grant(
        &self,
        evaluator_id: impl Into<String>,
        evaluator_kind: EvaluatorKind,
        evaluator_rev: impl Into<String>,
        expires_at_ms: Option<i64>,
        allowed_episode_id: Option<String>,
    ) -> Result<EvaluatorGrant> {
        let evaluator_id = evaluator_id.into();
        let evaluator_rev = evaluator_rev.into();
        if evaluator_id.trim().is_empty() {
            bail!("evaluator_id must not be empty");
        }
        if evaluator_rev.trim().is_empty() {
            bail!("evaluator_rev must not be empty");
        }
        Ok(EvaluatorGrant {
            authority_token: self.authority_token,
            evaluator_id,
            evaluator_kind,
            evaluator_rev,
            expires_at_ms,
            allowed_episode_id,
        })
    }
}

/// Structurally separate writer handle for the `outcomes` table.
///
/// Only the host evaluation harness holds an [`EvaluatorWriter`] + [`EvaluatorAuthority`].
/// Acting tasks receive [`ActingDbView`] which has NO outcome-writing API at all.
#[derive(Clone)]
pub struct EvaluatorWriter {
    db: StateDb,
}

impl EvaluatorWriter {
    /// Record an immutable outcome row after validating the caller's [`EvaluatorGrant`].
    ///
    /// Fails closed if:
    /// - the grant was not minted by this DB's [`EvaluatorAuthority`],
    /// - the grant is expired,
    /// - the grant is pinned to a different `episode_id`,
    /// - the episode does not exist, or
    /// - `grant.evaluator_id` equals the episode's own acting `task_id` (self-grading forbidden).
    pub fn record_outcome(
        &self,
        grant: &EvaluatorGrant,
        req: &RecordOutcomeRequest,
    ) -> Result<OutcomeRow> {
        if !ct_eq_32(&grant.authority_token, &self.db.authority_token) {
            bail!("unauthorized evaluator grant: authority token mismatch");
        }
        let now_ms = utc_ms() as i64;
        if let Some(exp) = grant.expires_at_ms
            && now_ms > exp
        {
            bail!("unauthorized evaluator grant: grant expired at {exp}");
        }
        if let Some(allowed_ep) = &grant.allowed_episode_id
            && allowed_ep != &req.episode_id
        {
            bail!(
                "unauthorized evaluator grant: scoped to episode `{allowed_ep}`, not `{}`",
                req.episode_id
            );
        }

        let conn = self.db.lock_conn()?;
        let episode_task_id: Option<Option<String>> = conn
            .query_row(
                "SELECT task_id FROM episodes WHERE id = ?1",
                params![req.episode_id],
                |row| row.get(0),
            )
            .optional()
            .context("failed to look up episode for outcome")?;

        let Some(ep_task_id) = episode_task_id else {
            bail!("cannot record outcome: episode `{}` not found", req.episode_id);
        };

        if let Some(tid) = ep_task_id.as_deref()
            && tid == grant.evaluator_id
        {
            bail!(
                "self-grading forbidden: acting task `{tid}` cannot record outcomes for its own episode"
            );
        }

        let id = req
            .id
            .clone()
            .unwrap_or_else(|| format!("out-{}", Uuid::new_v4().simple()));
        let row = OutcomeRow {
            id: id.clone(),
            episode_id: req.episode_id.clone(),
            evaluator_id: grant.evaluator_id.clone(),
            evaluator_kind: grant.evaluator_kind.as_str().to_string(),
            evaluator_rev: grant.evaluator_rev.clone(),
            verdict: req.verdict.as_str().to_string(),
            score: req.score,
            reason: req.reason.clone(),
            created_at_ms: now_ms,
        };

        conn.execute(
            "INSERT INTO outcomes (
                id, episode_id, evaluator_id, evaluator_kind, evaluator_rev,
                verdict, score, reason, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                row.id,
                row.episode_id,
                row.evaluator_id,
                row.evaluator_kind,
                row.evaluator_rev,
                row.verdict,
                row.score,
                row.reason,
                row.created_at_ms,
            ],
        )
        .context("failed to insert outcome row")?;

        Ok(row)
    }
}

/// Narrow acting-task view over [`StateDb`] that exposes scoped `plugin_kv` and read-only
/// inspection, while structurally omitting any `outcomes` write method at compile time.
#[derive(Clone)]
pub struct ActingDbView {
    db: StateDb,
}

impl ActingDbView {
    pub fn kv_get(&self, plugin_id: &str, key: &str) -> Result<Option<PluginKvRow>> {
        self.db.kv_get(plugin_id, key)
    }

    pub fn kv_set(&self, plugin_id: &str, key: &str, value_json: &str) -> Result<PluginKvRow> {
        self.db.kv_set(plugin_id, key, value_json)
    }

    pub fn kv_delete(&self, plugin_id: &str, key: &str) -> Result<bool> {
        self.db.kv_delete(plugin_id, key)
    }

    pub fn kv_list(
        &self,
        plugin_id: &str,
        prefix: Option<&str>,
        limit: usize,
    ) -> Result<Vec<PluginKvRow>> {
        self.db.kv_list(plugin_id, prefix, limit)
    }

    pub fn get_task(&self, task_id: &str) -> Result<Option<TaskRow>> {
        self.db.get_task(task_id)
    }
}

/// Thread-safe handle to `$ALEX_DIR/runtime/state.db`.
#[derive(Clone)]
pub struct StateDb {
    path: PathBuf,
    conn: Arc<Mutex<Connection>>,
    authority_token: [u8; 32],
}

impl fmt::Debug for StateDb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StateDb")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl StateDb {
    /// Open or initialize `$ALEX_DIR/runtime/state.db` and return `(db, evaluator_authority)`.
    pub fn open_at_alex_dir(alex_dir: &Path) -> Result<(Self, EvaluatorAuthority)> {
        let db_path = alex_dir.join("runtime").join("state.db");
        Self::open(&db_path)
    }

    /// Open or initialize SQLite metadata DB at `db_path` and return `(db, evaluator_authority)`.
    ///
    /// Sets `PRAGMA auto_vacuum = INCREMENTAL` BEFORE creating any tables, then enables WAL,
    /// foreign keys, and the 16 MiB `journal_size_limit`.
    pub fn open(db_path: &Path) -> Result<(Self, EvaluatorAuthority)> {
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).with_context(|| {
                format!("failed to create state.db parent directory {}", parent.display())
            })?;
        }

        let conn = Connection::open(db_path)
            .with_context(|| format!("failed to open SQLite state.db at {}", db_path.display()))?;

        configure_and_migrate(&conn)?;

        let authority = EvaluatorAuthority::new_random();
        let db = Self {
            path: db_path.to_path_buf(),
            conn: Arc::new(Mutex::new(conn)),
            authority_token: authority.authority_token,
        };
        Ok((db, authority))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Create an [`EvaluatorWriter`] bound to this DB (still requires a valid [`EvaluatorGrant`]
    /// from the matching [`EvaluatorAuthority`] on every write).
    pub fn evaluator_writer(&self) -> EvaluatorWriter {
        EvaluatorWriter { db: self.clone() }
    }

    /// Return a narrow [`ActingDbView`] safe to pass into acting tasks/plugins.
    pub fn acting_view(&self) -> ActingDbView {
        ActingDbView { db: self.clone() }
    }

    pub(crate) fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| anyhow!("state.db connection mutex poisoned"))
    }

    /// Query active SQLite PRAGMA settings for health checks & tests.
    pub fn pragma_status(&self) -> Result<SqlitePragmaStatus> {
        let conn = self.lock_conn()?;
        let auto_vacuum: i64 = conn.query_row("PRAGMA auto_vacuum;", [], |r| r.get(0))?;
        let journal_mode: String = conn.query_row("PRAGMA journal_mode;", [], |r| r.get(0))?;
        let foreign_keys: i64 = conn.query_row("PRAGMA foreign_keys;", [], |r| r.get(0))?;
        let journal_size_limit: i64 =
            conn.query_row("PRAGMA journal_size_limit;", [], |r| r.get(0))?;
        let freelist_count: i64 = conn.query_row("PRAGMA freelist_count;", [], |r| r.get(0))?;
        let page_count: i64 = conn.query_row("PRAGMA page_count;", [], |r| r.get(0))?;
        let user_version: i64 = conn.query_row("PRAGMA user_version;", [], |r| r.get(0))?;
        Ok(SqlitePragmaStatus {
            auto_vacuum,
            journal_mode: journal_mode.to_ascii_lowercase(),
            foreign_keys: foreign_keys != 0,
            journal_size_limit,
            freelist_count,
            page_count,
            user_version,
        })
    }

    /// Run `PRAGMA incremental_vacuum(pages)` (or unbounded if `pages` is `None`) to reclaim
    /// freelist pages incrementally without blocking concurrent readers.
    pub fn run_incremental_vacuum(&self, pages: Option<u32>) -> Result<VacuumReport> {
        let conn = self.lock_conn()?;
        let freelist_before: i64 = conn.query_row("PRAGMA freelist_count;", [], |r| r.get(0))?;
        match pages {
            Some(n) => {
                conn.execute_batch(&format!("PRAGMA incremental_vacuum({n});"))
                    .context("incremental_vacuum(N) failed")?;
            }
            None => {
                conn.execute_batch("PRAGMA incremental_vacuum;")
                    .context("incremental_vacuum failed")?;
            }
        }
        let freelist_after: i64 = conn.query_row("PRAGMA freelist_count;", [], |r| r.get(0))?;
        Ok(VacuumReport {
            freelist_before,
            freelist_after,
            reclaimed_pages: (freelist_before - freelist_after).max(0),
        })
    }

    // ── cycles ───────────────────────────────────────────────────────────────

    pub fn insert_cycle(&self, row: &CycleRow) -> Result<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO cycles (
                id, state, cadence, opened_at_ms, sealed_at_ms, harvested_at_ms, receipt_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                row.id,
                row.state,
                row.cadence,
                row.opened_at_ms,
                row.sealed_at_ms,
                row.harvested_at_ms,
                row.receipt_json,
            ],
        )
        .context("failed to insert cycle row")?;
        Ok(())
    }

    pub fn get_cycle(&self, cycle_id: &str) -> Result<Option<CycleRow>> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT id, state, cadence, opened_at_ms, sealed_at_ms, harvested_at_ms, receipt_json
             FROM cycles WHERE id = ?1",
            params![cycle_id],
            row_to_cycle,
        )
        .optional()
        .context("failed to query cycle row")
    }

    pub fn update_cycle(&self, row: &CycleRow) -> Result<bool> {
        let conn = self.lock_conn()?;
        let changed = conn
            .execute(
                "UPDATE cycles
                 SET state = ?2, cadence = ?3, opened_at_ms = ?4, sealed_at_ms = ?5,
                     harvested_at_ms = ?6, receipt_json = ?7
                 WHERE id = ?1",
                params![
                    row.id,
                    row.state,
                    row.cadence,
                    row.opened_at_ms,
                    row.sealed_at_ms,
                    row.harvested_at_ms,
                    row.receipt_json,
                ],
            )
            .context("failed to update cycle row")?;
        Ok(changed > 0)
    }

    pub fn list_cycles(&self, state_filter: Option<&str>) -> Result<Vec<CycleRow>> {
        let conn = self.lock_conn()?;
        let mut out = Vec::new();
        if let Some(st) = state_filter {
            let mut stmt = conn.prepare(
                "SELECT id, state, cadence, opened_at_ms, sealed_at_ms, harvested_at_ms, receipt_json
                 FROM cycles WHERE state = ?1 ORDER BY opened_at_ms ASC, id ASC",
            )?;
            let rows = stmt.query_map(params![st], row_to_cycle)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, state, cadence, opened_at_ms, sealed_at_ms, harvested_at_ms, receipt_json
                 FROM cycles ORDER BY opened_at_ms ASC, id ASC",
            )?;
            let rows = stmt.query_map([], row_to_cycle)?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }

    // ── tasks & task_leases ──────────────────────────────────────────────────

    pub fn insert_task(&self, row: &TaskRow) -> Result<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO tasks (
                id, parent_task_id, root_task_id, idempotency_key, executor, executor_kind,
                isolation, workspace_json, state, exit_reason, stage, meta_json, ttl_ms,
                deadline_ms, terminal_id, base_rev, head_rev, human_intervened, receipt_json,
                created_at_ms, updated_at_ms
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, ?9, ?10, ?11, ?12, ?13,
                ?14, ?15, ?16, ?17, ?18, ?19,
                ?20, ?21
             )",
            params![
                row.id,
                row.parent_task_id,
                row.root_task_id,
                row.idempotency_key,
                row.executor,
                row.executor_kind,
                row.isolation,
                row.workspace_json,
                row.state,
                row.exit_reason,
                row.stage,
                row.meta_json,
                row.ttl_ms,
                row.deadline_ms,
                row.terminal_id,
                row.base_rev,
                row.head_rev,
                i64::from(row.human_intervened),
                row.receipt_json,
                row.created_at_ms,
                row.updated_at_ms,
            ],
        )
        .context("failed to insert task row")?;
        Ok(())
    }

    /// Atomically insert a task or return the existing row matching `(parent_task_id, idempotency_key)`.
    /// Returns `(task, inserted_new)`.
    pub fn insert_task_idempotent(&self, row: &TaskRow) -> Result<(TaskRow, bool)> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction().context("failed to begin task transaction")?;

        if let Some(key) = row.idempotency_key.as_deref() {
            let existing: Option<TaskRow> = match row.parent_task_id.as_deref() {
                Some(parent) => tx
                    .query_row(
                        "SELECT id, parent_task_id, root_task_id, idempotency_key, executor, executor_kind,
                                isolation, workspace_json, state, exit_reason, stage, meta_json, ttl_ms,
                                deadline_ms, terminal_id, base_rev, head_rev, human_intervened, receipt_json,
                                created_at_ms, updated_at_ms
                         FROM tasks WHERE parent_task_id = ?1 AND idempotency_key = ?2",
                        params![parent, key],
                        row_to_task,
                    )
                    .optional()?,
                None => tx
                    .query_row(
                        "SELECT id, parent_task_id, root_task_id, idempotency_key, executor, executor_kind,
                                isolation, workspace_json, state, exit_reason, stage, meta_json, ttl_ms,
                                deadline_ms, terminal_id, base_rev, head_rev, human_intervened, receipt_json,
                                created_at_ms, updated_at_ms
                         FROM tasks WHERE parent_task_id IS NULL AND idempotency_key = ?1",
                        params![key],
                        row_to_task,
                    )
                    .optional()?,
            };
            if let Some(found) = existing {
                tx.commit()?;
                return Ok((found, false));
            }
        }

        tx.execute(
            "INSERT INTO tasks (
                id, parent_task_id, root_task_id, idempotency_key, executor, executor_kind,
                isolation, workspace_json, state, exit_reason, stage, meta_json, ttl_ms,
                deadline_ms, terminal_id, base_rev, head_rev, human_intervened, receipt_json,
                created_at_ms, updated_at_ms
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, ?9, ?10, ?11, ?12, ?13,
                ?14, ?15, ?16, ?17, ?18, ?19,
                ?20, ?21
             )",
            params![
                row.id,
                row.parent_task_id,
                row.root_task_id,
                row.idempotency_key,
                row.executor,
                row.executor_kind,
                row.isolation,
                row.workspace_json,
                row.state,
                row.exit_reason,
                row.stage,
                row.meta_json,
                row.ttl_ms,
                row.deadline_ms,
                row.terminal_id,
                row.base_rev,
                row.head_rev,
                i64::from(row.human_intervened),
                row.receipt_json,
                row.created_at_ms,
                row.updated_at_ms,
            ],
        )
        .context("failed to insert idempotent task row")?;
        tx.commit()?;
        Ok((row.clone(), true))
    }

    pub fn get_task(&self, task_id: &str) -> Result<Option<TaskRow>> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT id, parent_task_id, root_task_id, idempotency_key, executor, executor_kind,
                    isolation, workspace_json, state, exit_reason, stage, meta_json, ttl_ms,
                    deadline_ms, terminal_id, base_rev, head_rev, human_intervened, receipt_json,
                    created_at_ms, updated_at_ms
             FROM tasks WHERE id = ?1",
            params![task_id],
            row_to_task,
        )
        .optional()
        .context("failed to query task row")
    }

    pub fn update_task(&self, row: &TaskRow) -> Result<bool> {
        let conn = self.lock_conn()?;
        let changed = conn
            .execute(
                "UPDATE tasks SET
                    state = ?2, exit_reason = ?3, stage = ?4, meta_json = ?5,
                    ttl_ms = ?6, deadline_ms = ?7, terminal_id = ?8, base_rev = ?9,
                    head_rev = ?10, human_intervened = ?11, receipt_json = ?12, updated_at_ms = ?13
                 WHERE id = ?1",
                params![
                    row.id,
                    row.state,
                    row.exit_reason,
                    row.stage,
                    row.meta_json,
                    row.ttl_ms,
                    row.deadline_ms,
                    row.terminal_id,
                    row.base_rev,
                    row.head_rev,
                    i64::from(row.human_intervened),
                    row.receipt_json,
                    row.updated_at_ms,
                ],
            )
            .context("failed to update task row")?;
        Ok(changed > 0)
    }

    pub fn list_tasks(&self, state_filter: Option<&str>) -> Result<Vec<TaskRow>> {
        let conn = self.lock_conn()?;
        let mut out = Vec::new();
        if let Some(st) = state_filter {
            let mut stmt = conn.prepare(
                "SELECT id, parent_task_id, root_task_id, idempotency_key, executor, executor_kind,
                        isolation, workspace_json, state, exit_reason, stage, meta_json, ttl_ms,
                        deadline_ms, terminal_id, base_rev, head_rev, human_intervened, receipt_json,
                        created_at_ms, updated_at_ms
                 FROM tasks WHERE state = ?1 ORDER BY created_at_ms ASC, id ASC",
            )?;
            let rows = stmt.query_map(params![st], row_to_task)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, parent_task_id, root_task_id, idempotency_key, executor, executor_kind,
                        isolation, workspace_json, state, exit_reason, stage, meta_json, ttl_ms,
                        deadline_ms, terminal_id, base_rev, head_rev, human_intervened, receipt_json,
                        created_at_ms, updated_at_ms
                 FROM tasks ORDER BY created_at_ms ASC, id ASC",
            )?;
            let rows = stmt.query_map([], row_to_task)?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }

    pub fn list_child_tasks(&self, parent_task_id: &str) -> Result<Vec<TaskRow>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, parent_task_id, root_task_id, idempotency_key, executor, executor_kind,
                    isolation, workspace_json, state, exit_reason, stage, meta_json, ttl_ms,
                    deadline_ms, terminal_id, base_rev, head_rev, human_intervened, receipt_json,
                    created_at_ms, updated_at_ms
             FROM tasks WHERE parent_task_id = ?1 ORDER BY created_at_ms ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![parent_task_id], row_to_task)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn list_non_terminal_tasks(&self) -> Result<Vec<TaskRow>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, parent_task_id, root_task_id, idempotency_key, executor, executor_kind,
                    isolation, workspace_json, state, exit_reason, stage, meta_json, ttl_ms,
                    deadline_ms, terminal_id, base_rev, head_rev, human_intervened, receipt_json,
                    created_at_ms, updated_at_ms
             FROM tasks WHERE state != 'terminal' ORDER BY created_at_ms ASC, id ASC",
        )?;
        let rows = stmt.query_map([], row_to_task)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn acquire_task_lease(
        &self,
        task_id: &str,
        lease_kind: &str,
        holder: &str,
    ) -> Result<TaskLeaseRow> {
        let now_ms = utc_ms() as i64;
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO task_leases (task_id, lease_kind, holder, acquired_at_ms)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(task_id, lease_kind, holder) DO UPDATE SET acquired_at_ms = excluded.acquired_at_ms",
            params![task_id, lease_kind, holder, now_ms],
        )
        .context("failed to acquire task lease")?;
        Ok(TaskLeaseRow {
            task_id: task_id.to_string(),
            lease_kind: lease_kind.to_string(),
            holder: holder.to_string(),
            acquired_at_ms: now_ms,
        })
    }

    pub fn release_task_lease(
        &self,
        task_id: &str,
        lease_kind: &str,
        holder: &str,
    ) -> Result<bool> {
        let conn = self.lock_conn()?;
        let deleted = conn
            .execute(
                "DELETE FROM task_leases WHERE task_id = ?1 AND lease_kind = ?2 AND holder = ?3",
                params![task_id, lease_kind, holder],
            )
            .context("failed to release task lease")?;
        Ok(deleted > 0)
    }

    pub fn list_task_leases(&self, task_id: &str) -> Result<Vec<TaskLeaseRow>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT task_id, lease_kind, holder, acquired_at_ms
             FROM task_leases WHERE task_id = ?1 ORDER BY acquired_at_ms ASC",
        )?;
        let rows = stmt.query_map(params![task_id], |r| {
            Ok(TaskLeaseRow {
                task_id: r.get(0)?,
                lease_kind: r.get(1)?,
                holder: r.get(2)?,
                acquired_at_ms: r.get(3)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn count_task_leases(&self, task_id: &str) -> Result<usize> {
        let conn = self.lock_conn()?;
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM task_leases WHERE task_id = ?1",
            params![task_id],
            |r| r.get(0),
        )?;
        Ok(count.max(0) as usize)
    }

    // ── episodes & episode_steps ─────────────────────────────────────────────

    pub fn insert_episode(&self, row: &EpisodeRow) -> Result<()> {
        if row.split.trim().is_empty() {
            bail!("episode split must not be empty");
        }
        if row.provenance.trim().is_empty() {
            bail!("episode provenance must not be empty");
        }
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO episodes (
                id, cycle_id, task_id, parent_episode_id, session_id,
                harness_commit_before, harness_commit_after, binary_sha256, model,
                checkpoint_gen_id, sampling_json, system_prompt_sha256, tools_sha256,
                attempt_id, seed, split, provenance, status, created_at_ms
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5,
                ?6, ?7, ?8, ?9,
                ?10, ?11, ?12, ?13,
                ?14, ?15, ?16, ?17, ?18, ?19
             )",
            params![
                row.id,
                row.cycle_id,
                row.task_id,
                row.parent_episode_id,
                row.session_id,
                row.harness_commit_before,
                row.harness_commit_after,
                row.binary_sha256,
                row.model,
                row.checkpoint_gen_id,
                row.sampling_json,
                row.system_prompt_sha256,
                row.tools_sha256,
                row.attempt_id,
                row.seed,
                row.split,
                row.provenance,
                row.status,
                row.created_at_ms,
            ],
        )
        .context("failed to insert episode row")?;
        Ok(())
    }

    pub fn update_episode_status(
        &self,
        episode_id: &str,
        status: &str,
        harness_commit_after: Option<&str>,
    ) -> Result<bool> {
        let conn = self.lock_conn()?;
        let changed = conn
            .execute(
                "UPDATE episodes SET status = ?2, harness_commit_after = COALESCE(?3, harness_commit_after) WHERE id = ?1",
                params![episode_id, status, harness_commit_after],
            )
            .context("failed to update episode status")?;
        Ok(changed > 0)
    }

    pub fn get_episode(&self, episode_id: &str) -> Result<Option<EpisodeRow>> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT id, cycle_id, task_id, parent_episode_id, session_id,
                    harness_commit_before, harness_commit_after, binary_sha256, model,
                    checkpoint_gen_id, sampling_json, system_prompt_sha256, tools_sha256,
                    attempt_id, seed, split, provenance, status, created_at_ms
             FROM episodes WHERE id = ?1",
            params![episode_id],
            row_to_episode,
        )
        .optional()
        .context("failed to query episode row")
    }

    pub fn list_episodes_by_cycle(&self, cycle_id: &str) -> Result<Vec<EpisodeRow>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, cycle_id, task_id, parent_episode_id, session_id,
                    harness_commit_before, harness_commit_after, binary_sha256, model,
                    checkpoint_gen_id, sampling_json, system_prompt_sha256, tools_sha256,
                    attempt_id, seed, split, provenance, status, created_at_ms
             FROM episodes WHERE cycle_id = ?1 ORDER BY created_at_ms ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![cycle_id], row_to_episode)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn list_all_episodes(&self) -> Result<Vec<EpisodeRow>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, cycle_id, task_id, parent_episode_id, session_id,
                    harness_commit_before, harness_commit_after, binary_sha256, model,
                    checkpoint_gen_id, sampling_json, system_prompt_sha256, tools_sha256,
                    attempt_id, seed, split, provenance, status, created_at_ms
             FROM episodes ORDER BY created_at_ms ASC, id ASC",
        )?;
        let rows = stmt.query_map([], row_to_episode)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Insert one step into `episode_steps`. Enforces the zero-raw-payloads-inline invariant:
    /// blob reference fields must be `<= 4 KiB` (pointing to content-addressed cycle blobs).
    pub fn insert_episode_step(&self, row: &EpisodeStepRow) -> Result<()> {
        validate_blob_ref_column("obs_before_blob", row.obs_before_blob.as_deref())?;
        validate_blob_ref_column("tool_result_blob", row.tool_result_blob.as_deref())?;
        validate_blob_ref_column("obs_after_blob", row.obs_after_blob.as_deref())?;
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO episode_steps (
                id, episode_id, seq, obs_before_blob, action_json, tool_result_blob,
                obs_after_blob, media_hashes_json, latent_model_digest, axmk_row_id,
                tokens_in, tokens_out, tokens_cached, duration_ms, created_at_ms
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, ?9, ?10,
                ?11, ?12, ?13, ?14, ?15
             )",
            params![
                row.id,
                row.episode_id,
                row.seq,
                row.obs_before_blob,
                row.action_json,
                row.tool_result_blob,
                row.obs_after_blob,
                row.media_hashes_json,
                row.latent_model_digest,
                row.axmk_row_id,
                row.tokens_in,
                row.tokens_out,
                row.tokens_cached,
                row.duration_ms,
                row.created_at_ms,
            ],
        )
        .context("failed to insert episode_step row")?;
        Ok(())
    }

    pub fn list_episode_steps(&self, episode_id: &str) -> Result<Vec<EpisodeStepRow>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, episode_id, seq, obs_before_blob, action_json, tool_result_blob,
                    obs_after_blob, media_hashes_json, latent_model_digest, axmk_row_id,
                    tokens_in, tokens_out, tokens_cached, duration_ms, created_at_ms
             FROM episode_steps WHERE episode_id = ?1 ORDER BY seq ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![episode_id], |r| {
            Ok(EpisodeStepRow {
                id: r.get(0)?,
                episode_id: r.get(1)?,
                seq: r.get(2)?,
                obs_before_blob: r.get(3)?,
                action_json: r.get(4)?,
                tool_result_blob: r.get(5)?,
                obs_after_blob: r.get(6)?,
                media_hashes_json: r.get(7)?,
                latent_model_digest: r.get(8)?,
                axmk_row_id: r.get(9)?,
                tokens_in: r.get(10)?,
                tokens_out: r.get(11)?,
                tokens_cached: r.get(12)?,
                duration_ms: r.get(13)?,
                created_at_ms: r.get(14)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    // ── outcomes (read-only on StateDb; writes strictly via EvaluatorWriter) ─

    pub fn list_outcomes_for_episode(&self, episode_id: &str) -> Result<Vec<OutcomeRow>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, episode_id, evaluator_id, evaluator_kind, evaluator_rev,
                    verdict, score, reason, created_at_ms
             FROM outcomes WHERE episode_id = ?1 ORDER BY created_at_ms ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![episode_id], |r| {
            Ok(OutcomeRow {
                id: r.get(0)?,
                episode_id: r.get(1)?,
                evaluator_id: r.get(2)?,
                evaluator_kind: r.get(3)?,
                evaluator_rev: r.get(4)?,
                verdict: r.get(5)?,
                score: r.get(6)?,
                reason: r.get(7)?,
                created_at_ms: r.get(8)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    // ── plugin_kv (scoped persistent KV for Track 3 `ctx.kv`) ────────────────

    pub fn kv_set(&self, plugin_id: &str, key: &str, value_json: &str) -> Result<PluginKvRow> {
        validate_kv_ident("plugin_id", plugin_id)?;
        validate_kv_ident("key", key)?;
        if value_json.len() > MAX_PLUGIN_KV_VALUE_BYTES {
            bail!(
                "plugin_kv value exceeds {MAX_PLUGIN_KV_VALUE_BYTES} bytes (store heavy payloads in cycle blobs instead)"
            );
        }
        let _: serde_json::Value =
            serde_json::from_str(value_json).context("plugin_kv value_json must be valid JSON")?;
        let now_ms = utc_ms() as i64;
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO plugin_kv (plugin_id, key, value_json, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(plugin_id, key) DO UPDATE SET
                 value_json = excluded.value_json,
                 updated_at_ms = excluded.updated_at_ms",
            params![plugin_id, key, value_json, now_ms],
        )
        .context("failed to upsert plugin_kv row")?;
        Ok(PluginKvRow {
            plugin_id: plugin_id.to_string(),
            key: key.to_string(),
            value_json: value_json.to_string(),
            updated_at_ms: now_ms,
        })
    }

    pub fn kv_get(&self, plugin_id: &str, key: &str) -> Result<Option<PluginKvRow>> {
        validate_kv_ident("plugin_id", plugin_id)?;
        validate_kv_ident("key", key)?;
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT plugin_id, key, value_json, updated_at_ms
             FROM plugin_kv WHERE plugin_id = ?1 AND key = ?2",
            params![plugin_id, key],
            |r| {
                Ok(PluginKvRow {
                    plugin_id: r.get(0)?,
                    key: r.get(1)?,
                    value_json: r.get(2)?,
                    updated_at_ms: r.get(3)?,
                })
            },
        )
        .optional()
        .context("failed to query plugin_kv row")
    }

    pub fn kv_delete(&self, plugin_id: &str, key: &str) -> Result<bool> {
        validate_kv_ident("plugin_id", plugin_id)?;
        validate_kv_ident("key", key)?;
        let conn = self.lock_conn()?;
        let deleted = conn
            .execute(
                "DELETE FROM plugin_kv WHERE plugin_id = ?1 AND key = ?2",
                params![plugin_id, key],
            )
            .context("failed to delete plugin_kv row")?;
        Ok(deleted > 0)
    }

    pub fn kv_list(
        &self,
        plugin_id: &str,
        prefix: Option<&str>,
        limit: usize,
    ) -> Result<Vec<PluginKvRow>> {
        validate_kv_ident("plugin_id", plugin_id)?;
        let limit = limit.clamp(1, 1000) as i64;
        let conn = self.lock_conn()?;
        let mut out = Vec::new();
        if let Some(pfx) = prefix.filter(|s| !s.is_empty()) {
            let escaped = pfx
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            let like = format!("{escaped}%");
            let mut stmt = conn.prepare(
                "SELECT plugin_id, key, value_json, updated_at_ms
                 FROM plugin_kv
                 WHERE plugin_id = ?1 AND key LIKE ?2 ESCAPE '\\'
                 ORDER BY key ASC
                 LIMIT ?3",
            )?;
            let rows = stmt.query_map(params![plugin_id, like, limit], |r| {
                Ok(PluginKvRow {
                    plugin_id: r.get(0)?,
                    key: r.get(1)?,
                    value_json: r.get(2)?,
                    updated_at_ms: r.get(3)?,
                })
            })?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT plugin_id, key, value_json, updated_at_ms
                 FROM plugin_kv
                 WHERE plugin_id = ?1
                 ORDER BY key ASC
                 LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![plugin_id, limit], |r| {
                Ok(PluginKvRow {
                    plugin_id: r.get(0)?,
                    key: r.get(1)?,
                    value_json: r.get(2)?,
                    updated_at_ms: r.get(3)?,
                })
            })?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }
}

fn configure_and_migrate(conn: &Connection) -> Result<()> {
    // CRITICAL: `PRAGMA auto_vacuum = INCREMENTAL` MUST run BEFORE creating any tables so
    // SQLite allocates pointer-map pages in the initial database header.
    conn.execute_batch(&format!(
        "PRAGMA auto_vacuum = INCREMENTAL;
         PRAGMA journal_mode = WAL;
         PRAGMA foreign_keys = ON;
         PRAGMA journal_size_limit = {JOURNAL_SIZE_LIMIT_BYTES};
         PRAGMA synchronous = NORMAL;
         PRAGMA busy_timeout = 5000;"
    ))
    .context("failed to apply SQLite PRAGMAs on state.db")?;

    conn.execute_batch(SCHEMA_SQL)
        .context("failed to apply state.db schema")?;

    let current_ver: i32 = conn.query_row("PRAGMA user_version;", [], |r| r.get(0))?;
    if current_ver < SCHEMA_USER_VERSION {
        conn.execute_batch(&format!("PRAGMA user_version = {SCHEMA_USER_VERSION};"))?;
    }
    Ok(())
}

fn validate_blob_ref_column(col: &str, val: Option<&str>) -> Result<()> {
    if let Some(s) = val
        && s.len() > MAX_INLINE_STEP_BLOB_BYTES
    {
        bail!(
            "{col} exceeds {MAX_INLINE_STEP_BLOB_BYTES} bytes ({} bytes): raw payloads must be stored in cycle blobs, not inline in state.db",
            s.len()
        );
    }
    Ok(())
}

fn validate_kv_ident(label: &str, raw: &str) -> Result<()> {
    if raw.trim().is_empty() || raw.len() > 256 {
        bail!("{label} must be 1..=256 bytes");
    }
    Ok(())
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn row_to_cycle(r: &rusqlite::Row<'_>) -> rusqlite::Result<CycleRow> {
    Ok(CycleRow {
        id: r.get(0)?,
        state: r.get(1)?,
        cadence: r.get(2)?,
        opened_at_ms: r.get(3)?,
        sealed_at_ms: r.get(4)?,
        harvested_at_ms: r.get(5)?,
        receipt_json: r.get(6)?,
    })
}

fn row_to_task(r: &rusqlite::Row<'_>) -> rusqlite::Result<TaskRow> {
    let hi: i64 = r.get(17)?;
    Ok(TaskRow {
        id: r.get(0)?,
        parent_task_id: r.get(1)?,
        root_task_id: r.get(2)?,
        idempotency_key: r.get(3)?,
        executor: r.get(4)?,
        executor_kind: r.get(5)?,
        isolation: r.get(6)?,
        workspace_json: r.get(7)?,
        state: r.get(8)?,
        exit_reason: r.get(9)?,
        stage: r.get(10)?,
        meta_json: r.get(11)?,
        ttl_ms: r.get(12)?,
        deadline_ms: r.get(13)?,
        terminal_id: r.get(14)?,
        base_rev: r.get(15)?,
        head_rev: r.get(16)?,
        human_intervened: hi != 0,
        receipt_json: r.get(18)?,
        created_at_ms: r.get(19)?,
        updated_at_ms: r.get(20)?,
    })
}

fn row_to_episode(r: &rusqlite::Row<'_>) -> rusqlite::Result<EpisodeRow> {
    Ok(EpisodeRow {
        id: r.get(0)?,
        cycle_id: r.get(1)?,
        task_id: r.get(2)?,
        parent_episode_id: r.get(3)?,
        session_id: r.get(4)?,
        harness_commit_before: r.get(5)?,
        harness_commit_after: r.get(6)?,
        binary_sha256: r.get(7)?,
        model: r.get(8)?,
        checkpoint_gen_id: r.get(9)?,
        sampling_json: r.get(10)?,
        system_prompt_sha256: r.get(11)?,
        tools_sha256: r.get(12)?,
        attempt_id: r.get(13)?,
        seed: r.get(14)?,
        split: r.get(15)?,
        provenance: r.get(16)?,
        status: r.get(17)?,
        created_at_ms: r.get(18)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_alex_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "alex-state-db-test-{label}-{}-{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn sqlite_wal_incremental_auto_vacuum_and_pragmas_are_enforced() {
        let dir = temp_alex_dir("pragmas");
        let (db, _auth) = StateDb::open_at_alex_dir(&dir).unwrap();
        assert_eq!(db.path(), dir.join("runtime/state.db"));

        let status = db.pragma_status().unwrap();
        assert_eq!(status.auto_vacuum, 2, "auto_vacuum must be INCREMENTAL (2)");
        assert_eq!(status.journal_mode, "wal", "journal_mode must be WAL");
        assert!(status.foreign_keys, "foreign_keys must be ON");
        assert_eq!(status.journal_size_limit, JOURNAL_SIZE_LIMIT_BYTES);
        assert_eq!(status.user_version, i64::from(SCHEMA_USER_VERSION));

        // Populate & delete rows to generate freelist pages, then verify incremental_vacuum reclaims them.
        for i in 0..120 {
            let big_val = serde_json::json!({ "pad": "x".repeat(4000), "idx": i }).to_string();
            db.kv_set("bench_plugin", &format!("k{i:04}"), &big_val)
                .unwrap();
        }
        for i in 0..120 {
            assert!(db.kv_delete("bench_plugin", &format!("k{i:04}")).unwrap());
        }
        let report = db.run_incremental_vacuum(Some(64)).unwrap();
        assert!(
            report.freelist_before > 0,
            "expected non-zero freelist pages after bulk delete"
        );
        assert!(
            report.reclaimed_pages > 0,
            "incremental_vacuum must reclaim pages (before={}, after={})",
            report.freelist_before,
            report.freelist_after
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn evaluator_only_outcomes_enforced_and_self_grading_rejected() {
        let dir = temp_alex_dir("outcomes");
        let (db, auth) = StateDb::open_at_alex_dir(&dir).unwrap();
        let (_other_db, foreign_auth) = StateDb::open(&dir.join("runtime/other.db")).unwrap();

        let ep = EpisodeRow {
            id: "ep-001".into(),
            cycle_id: "cyc-001".into(),
            task_id: Some("task-actor-1".into()),
            parent_episode_id: None,
            session_id: Some("sess-1".into()),
            harness_commit_before: Some("abc123".into()),
            harness_commit_after: None,
            binary_sha256: Some("deadbeef".into()),
            model: Some("qwen4".into()),
            checkpoint_gen_id: None,
            sampling_json: None,
            system_prompt_sha256: None,
            tools_sha256: None,
            attempt_id: Some("att-1".into()),
            seed: Some(42),
            split: "train".into(),
            provenance: "benchmark".into(),
            status: "completed".into(),
            created_at_ms: utc_ms() as i64,
        };
        db.insert_episode(&ep).unwrap();

        let writer = db.evaluator_writer();

        // 1. Foreign authority grant is rejected.
        let forged_grant = foreign_auth
            .issue_grant("eval-foreign", EvaluatorKind::Code, "rev-1", None, None)
            .unwrap();
        let err = writer
            .record_outcome(
                &forged_grant,
                &RecordOutcomeRequest {
                    id: None,
                    episode_id: "ep-001".into(),
                    verdict: OutcomeVerdict::Pass,
                    score: Some(1.0),
                    reason: None,
                },
            )
            .unwrap_err();
        assert!(err.to_string().contains("authority token mismatch"));

        // 2. Self-grading (evaluator_id == episode.task_id) is rejected.
        let self_grant = auth
            .issue_grant("task-actor-1", EvaluatorKind::LlmJudge, "rev-1", None, None)
            .unwrap();
        let err = writer
            .record_outcome(
                &self_grant,
                &RecordOutcomeRequest {
                    id: None,
                    episode_id: "ep-001".into(),
                    verdict: OutcomeVerdict::Pass,
                    score: Some(1.0),
                    reason: Some("i passed myself!".into()),
                },
            )
            .unwrap_err();
        assert!(err.to_string().contains("self-grading forbidden"));

        // 3. Expired grant is rejected.
        let expired_grant = auth
            .issue_grant("oracle-1", EvaluatorKind::Code, "rev-1", Some(1), None)
            .unwrap();
        let err = writer
            .record_outcome(
                &expired_grant,
                &RecordOutcomeRequest {
                    id: None,
                    episode_id: "ep-001".into(),
                    verdict: OutcomeVerdict::Pass,
                    score: Some(1.0),
                    reason: None,
                },
            )
            .unwrap_err();
        assert!(err.to_string().contains("expired"));

        // 4. Legitimate independent evaluator grant succeeds.
        let valid_grant = auth
            .issue_grant(
                "oracle-pytest",
                EvaluatorKind::Code,
                "sha256:oracle-v1",
                None,
                Some("ep-001".into()),
            )
            .unwrap();
        let outcome = writer
            .record_outcome(
                &valid_grant,
                &RecordOutcomeRequest {
                    id: None,
                    episode_id: "ep-001".into(),
                    verdict: OutcomeVerdict::Pass,
                    score: Some(0.95),
                    reason: Some("all 12 unit tests green".into()),
                },
            )
            .unwrap();
        assert_eq!(outcome.verdict, "pass");
        assert_eq!(outcome.evaluator_kind, "code");

        let stored = db.list_outcomes_for_episode("ep-001").unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].evaluator_id, "oracle-pytest");

        // 5. Rejects oversized inline raw payload in episode_steps.
        let oversized = EpisodeStepRow {
            id: "step-oversized".into(),
            episode_id: "ep-001".into(),
            seq: 0,
            obs_before_blob: Some("A".repeat(MAX_INLINE_STEP_BLOB_BYTES + 1)),
            action_json: None,
            tool_result_blob: None,
            obs_after_blob: None,
            media_hashes_json: None,
            latent_model_digest: None,
            axmk_row_id: None,
            tokens_in: 10,
            tokens_out: 5,
            tokens_cached: 0,
            duration_ms: 12,
            created_at_ms: utc_ms() as i64,
        };
        assert!(db.insert_episode_step(&oversized).is_err());

        // 6. ActingDbView scopes plugin_kv without exposing outcome writes.
        let actor = db.acting_view();
        actor
            .kv_set("plugin.boletim", "draft:1", r#"{"status":"ready"}"#)
            .unwrap();
        actor
            .kv_set("plugin.other", "draft:1", r#"{"status":"isolated"}"#)
            .unwrap();
        let got = actor.kv_get("plugin.boletim", "draft:1").unwrap().unwrap();
        assert_eq!(got.value_json, r#"{"status":"ready"}"#);
        assert_eq!(actor.kv_list("plugin.boletim", Some("draft:"), 50).unwrap().len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }
}
