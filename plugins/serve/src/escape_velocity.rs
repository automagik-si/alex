//! Escape Velocity runtime façade wiring `StateDb`, `CycleStore`, `TaskEngine`,
//! `PluginHost`, `PluginIngress`, `TsxHost` (`live-tsx`), `InspectTokenStore`,
//! and the multiplexed `/_alex/events` SSE topic bus.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use alex_protocol::utc_ms;
use alex_tools_js::host_abi::{
    ArcaRequestSpec, ArcaResponseData, BoxFuture, JsHostBridge, KvEntry, OnParentExit,
    PluginCallContext, TaskCancelResult, TaskExitReason, TaskListFilter, TaskPhysicalState,
    TaskReceipt as JsTaskReceipt, TaskRecord, TaskRunResult, TaskSpawnRequest,
};
use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::broadcast;

use crate::cycles::CycleStore;
use crate::flight_recorder::FlightRecorder;
use crate::identity_repo::{AlexVolumeLayout, IdentityRepo};
use crate::inspection::{InspectTokenStore, InspectionContext};
use crate::jobs::JobStore;
use crate::plugin_host::{PluginCompositionReport, PluginHost, ReloadOutcome};
use crate::plugin_ingress::PluginIngress;
use crate::sandbox_isolation::{IsolationMode, WorkspaceTarget};
use crate::state_db::{ActingDbView, EvaluatorAuthority, StateDb, TaskRow};
use crate::task_engine::{
    ExecutorRegistry, ExitReason, SpawnTaskRequest, TaskCompletionMetrics, TaskEngine, TaskLimits,
    TaskState,
};
#[cfg(feature = "live-tsx")]
use crate::tsx_host::{TsxHost, TsxHostConfig};

/// Event types registered explicitly as named `EventSource` listeners in `apps/web/src/lib/eventStream.ts`.
const KNOWN_SSE_EVENT_TYPES: &[&str] = &[
    "repo.changed",
    "task.created",
    "task.updated",
    "task.completed",
    "session.updated",
    "settings.updated",
];

/// Single multiplexed event published on the `/_alex/events` topic bus.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopicEvent {
    pub seq: u64,
    pub topic: String,
    pub ts_utc_ms: u64,
    pub payload: Value,
}

impl TopicEvent {
    /// Format as an SSE frame compatible with both `EventSource` named listeners and `onmessage`.
    pub fn to_sse_frame(&self) -> String {
        let data = serde_json::to_string(&json!({
            "topic": self.topic,
            "seq": self.seq,
            "ts": self.ts_utc_ms,
            "payload": self.payload,
        }))
        .unwrap_or_else(|_| "{}".to_string());
        if KNOWN_SSE_EVENT_TYPES.contains(&self.topic.as_str()) {
            format!("id: {}\nevent: {}\ndata: {}\n\n", self.seq, self.topic, data)
        } else {
            format!("id: {}\ndata: {}\n\n", self.seq, data)
        }
    }
}

/// Match a topic filter pattern (`*`, exact `repo.changed`, or dotted wildcard `task.*`).
pub fn match_topic_pattern(pattern: &str, topic: &str) -> bool {
    let pat = pattern.trim();
    if pat.is_empty() {
        return false;
    }
    if pat == "*" || pat == topic {
        return true;
    }
    if let Some(prefix_without_star) = pat.strip_suffix(".*") {
        return topic
            .strip_prefix(prefix_without_star)
            .is_some_and(|rest| rest.starts_with('.'));
    }
    false
}

/// Parse `?topics=repo.changed,task.*` from a raw query string (defaults to `["*"]`).
pub fn parse_topic_filters(raw_query: Option<&str>) -> Vec<String> {
    let Some(query) = raw_query else {
        return vec!["*".to_string()];
    };
    let mut out = Vec::new();
    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        if k == "topics" || k == "topic" {
            for item in v.split(',') {
                let decoded = item.replace("%2A", "*").replace("%2a", "*");
                let trimmed = decoded.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.to_string());
                }
            }
        }
    }
    if out.is_empty() {
        out.push("*".to_string());
    }
    out
}

/// Returns `true` if `topic` matches at least one pattern in `filters`.
pub fn matches_any_topic(filters: &[String], topic: &str) -> bool {
    filters.iter().any(|pat| match_topic_pattern(pat, topic))
}

fn emit_topic_event(
    tx: &broadcast::Sender<TopicEvent>,
    seq_counter: &AtomicU64,
    topic: impl Into<String>,
    payload: Value,
) -> TopicEvent {
    let ev = TopicEvent {
        seq: seq_counter.fetch_add(1, Ordering::Relaxed),
        topic: topic.into(),
        ts_utc_ms: utc_ms(),
        payload,
    };
    let _ = tx.send(ev.clone());
    ev
}

/// Production [`JsHostBridge`] wiring QuickJS plugin handlers & workflows to:
/// - `StateDb` `plugin_kv` (through narrow [`ActingDbView`] — zero `outcomes` write surface!)
/// - `TaskEngine` (unified SQLite fractal task spawning/tracking/cancellation)
/// - `IdentityRepo` (committed `HEAD`-pinned read-only `ctx.repo.read(path)`)
/// - Multiplexed `/_alex/events` topic bus (`ctx.events.emit(topic, payload)`).
pub struct ServeJsHostBridge {
    acting_db: ActingDbView,
    task_engine: Arc<TaskEngine>,
    identity_repo: Arc<IdentityRepo>,
    events_tx: broadcast::Sender<TopicEvent>,
    event_seq: Arc<AtomicU64>,
}

impl ServeJsHostBridge {
    pub fn new(
        acting_db: ActingDbView,
        task_engine: Arc<TaskEngine>,
        identity_repo: Arc<IdentityRepo>,
        events_tx: broadcast::Sender<TopicEvent>,
        event_seq: Arc<AtomicU64>,
    ) -> Self {
        Self {
            acting_db,
            task_engine,
            identity_repo,
            events_tx,
            event_seq,
        }
    }
}

fn task_state_to_js(raw: &str) -> TaskPhysicalState {
    match raw {
        "queued" => TaskPhysicalState::Queued,
        "waiting" => TaskPhysicalState::Waiting,
        "running" => TaskPhysicalState::Running,
        _ => TaskPhysicalState::Terminal,
    }
}

fn exit_reason_to_js(raw: Option<&str>) -> Option<TaskExitReason> {
    match raw {
        Some("ok") => Some(TaskExitReason::Ok),
        Some("failed") => Some(TaskExitReason::Failed),
        Some("cancelled") => Some(TaskExitReason::Cancelled),
        Some("expired") => Some(TaskExitReason::Expired),
        Some("lost") => Some(TaskExitReason::Lost),
        _ => None,
    }
}

fn task_row_to_js_receipt(row: &TaskRow) -> JsTaskReceipt {
    let exit = exit_reason_to_js(row.exit_reason.as_deref()).unwrap_or(TaskExitReason::Ok);
    let started = row.created_at_ms.max(0) as u64;
    let finished = row.updated_at_ms.max(0) as u64;
    let duration = finished.saturating_sub(started);
    let receipt_val = row
        .receipt_json
        .as_deref()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .unwrap_or(Value::Null);
    let error = receipt_val
        .get("error")
        .and_then(Value::as_str)
        .map(String::from);
    JsTaskReceipt {
        id: row.id.clone(),
        key: row.idempotency_key.clone(),
        executor: row.executor.clone(),
        isolation: row.isolation.clone(),
        workspace: row.workspace_json.clone(),
        exit,
        started_at_ms: started,
        finished_at_ms: finished,
        duration_ms: duration,
        output: receipt_val,
        error,
        commit_before: row.base_rev.clone(),
        commit_after: row.head_rev.clone(),
        human_intervened: row.human_intervened,
    }
}

fn task_row_to_js_record(row: &TaskRow) -> TaskRecord {
    let state = task_state_to_js(&row.state);
    let exit = exit_reason_to_js(row.exit_reason.as_deref());
    let receipt = if state == TaskPhysicalState::Terminal {
        Some(task_row_to_js_receipt(row))
    } else {
        None
    };
    let metadata = serde_json::from_str::<Value>(&row.meta_json).unwrap_or_else(|_| json!({}));
    TaskRecord {
        id: row.id.clone(),
        parent_task_id: row.parent_task_id.clone(),
        key: row.idempotency_key.clone(),
        executor: row.executor.clone(),
        isolation: row.isolation.clone(),
        workspace: row.workspace_json.clone(),
        on_parent_exit: OnParentExit::Cancel,
        state,
        exit,
        receipt,
        metadata,
    }
}

fn parse_workspace_target(raw: Option<&str>) -> WorkspaceTarget {
    match raw.map(str::trim) {
        Some("identity") => WorkspaceTarget::Identity,
        Some(p) if !p.is_empty() && p != "scratch" => WorkspaceTarget::Project {
            path: p.into(),
            base_rev: None,
        },
        _ => WorkspaceTarget::Scratch,
    }
}

impl JsHostBridge for ServeJsHostBridge {
    fn task_spawn<'a>(
        &'a self,
        caller: &'a PluginCallContext,
        req: TaskSpawnRequest,
    ) -> BoxFuture<'a, Result<TaskRunResult>> {
        Box::pin(async move {
            let executor = req.executor.unwrap_or_else(|| "js".to_string());
            let isolation = match req.isolation.as_deref() {
                Some(raw) if !raw.trim().is_empty() => IsolationMode::parse(raw)?,
                _ => IsolationMode::Sandbox,
            };
            let workspace = parse_workspace_target(req.workspace.as_deref());
            let meta = json!({
                "plugin_id": caller.plugin_id,
                "template": req.template,
                "input": req.input,
                "on_parent_exit": req.on_parent_exit,
            });
            let spawn_outcome = self.task_engine.spawn(SpawnTaskRequest {
                id: None,
                parent_task_id: caller.parent_task_id.clone(),
                idempotency_key: req.key.clone(),
                executor,
                isolation,
                workspace,
                stage: None,
                meta,
                ttl_ms: None,
                base_rev: caller.revision.clone(),
            })?;
            let row = spawn_outcome.task;
            emit_topic_event(
                &self.events_tx,
                &self.event_seq,
                "task.created",
                json!({
                    "id": row.id,
                    "executor": row.executor,
                    "state": row.state,
                    "reattached": spawn_outcome.reattached,
                    "plugin_id": caller.plugin_id,
                }),
            );
            let receipt = task_row_to_js_receipt(&row);
            Ok(TaskRunResult {
                id: row.id,
                exit: receipt.exit,
                receipt,
            })
        })
    }

    fn task_wait<'a>(
        &'a self,
        _caller: &'a PluginCallContext,
        task_id: String,
    ) -> BoxFuture<'a, Result<TaskRunResult>> {
        Box::pin(async move {
            let Some(row) = self.acting_db.get_task(&task_id)? else {
                bail!("task `{task_id}` not found");
            };
            let receipt = task_row_to_js_receipt(&row);
            Ok(TaskRunResult {
                id: row.id,
                exit: receipt.exit,
                receipt,
            })
        })
    }

    fn task_get<'a>(
        &'a self,
        _caller: &'a PluginCallContext,
        task_id: String,
    ) -> BoxFuture<'a, Result<Option<TaskRecord>>> {
        Box::pin(async move {
            let row = self.acting_db.get_task(&task_id)?;
            Ok(row.as_ref().map(task_row_to_js_record))
        })
    }

    fn task_list<'a>(
        &'a self,
        _caller: &'a PluginCallContext,
        filter: TaskListFilter,
    ) -> BoxFuture<'a, Result<Vec<TaskRecord>>> {
        Box::pin(async move {
            let state_str = filter.state.map(|s| match s {
                TaskPhysicalState::Queued => "queued",
                TaskPhysicalState::Waiting => "waiting",
                TaskPhysicalState::Running => "running",
                TaskPhysicalState::Terminal => "terminal",
            });
            let rows = self.task_engine.db().list_tasks(state_str)?;
            let mut out: Vec<TaskRecord> = rows
                .into_iter()
                .filter(|r| {
                    if let Some(ref parent) = filter.parent_task_id
                        && r.parent_task_id.as_deref() != Some(parent.as_str())
                    {
                        return false;
                    }
                    if let Some(ref prefix) = filter.key_prefix
                        && !r
                            .idempotency_key
                            .as_deref()
                            .is_some_and(|k| k.starts_with(prefix.as_str()))
                    {
                        return false;
                    }
                    if let Some(ref exec) = filter.executor
                        && r.executor != *exec
                    {
                        return false;
                    }
                    true
                })
                .map(|r| task_row_to_js_record(&r))
                .collect();
            if let Some(limit) = filter.limit {
                out.truncate(limit);
            }
            Ok(out)
        })
    }

    fn task_cancel<'a>(
        &'a self,
        _caller: &'a PluginCallContext,
        task_id: String,
    ) -> BoxFuture<'a, Result<TaskCancelResult>> {
        Box::pin(async move {
            let Some(existing) = self.acting_db.get_task(&task_id)? else {
                bail!("task `{task_id}` not found");
            };
            let was_terminal = TaskState::parse(&existing.state)
                .map(|s| s == TaskState::Terminal)
                .unwrap_or(false);
            if was_terminal {
                return Ok(TaskCancelResult {
                    id: task_id,
                    cancelled: false,
                    state: TaskPhysicalState::Terminal,
                });
            }
            let (updated, _) = self.task_engine.complete_task(
                &task_id,
                ExitReason::Cancelled,
                TaskCompletionMetrics::default(),
            )?;
            emit_topic_event(
                &self.events_tx,
                &self.event_seq,
                "task.completed",
                json!({
                    "id": updated.id,
                    "state": updated.state,
                    "exit_reason": updated.exit_reason,
                }),
            );
            Ok(TaskCancelResult {
                id: updated.id,
                cancelled: true,
                state: TaskPhysicalState::Terminal,
            })
        })
    }

    fn kv_get<'a>(
        &'a self,
        plugin_id: &'a str,
        key: String,
    ) -> BoxFuture<'a, Result<Option<Value>>> {
        Box::pin(async move {
            let Some(row) = self.acting_db.kv_get(plugin_id, &key)? else {
                return Ok(None);
            };
            let parsed: Value = serde_json::from_str(&row.value_json)
                .with_context(|| format!("invalid JSON stored for plugin_kv {plugin_id}/{key}"))?;
            Ok(Some(parsed))
        })
    }

    fn kv_set<'a>(
        &'a self,
        plugin_id: &'a str,
        key: String,
        value: Value,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let encoded = serde_json::to_string(&value)
                .context("serializing plugin_kv value to JSON")?;
            let _ = self.acting_db.kv_set(plugin_id, &key, &encoded)?;
            Ok(())
        })
    }

    fn kv_delete<'a>(&'a self, plugin_id: &'a str, key: String) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move { self.acting_db.kv_delete(plugin_id, &key) })
    }

    fn kv_list<'a>(
        &'a self,
        plugin_id: &'a str,
        prefix: Option<String>,
    ) -> BoxFuture<'a, Result<Vec<KvEntry>>> {
        Box::pin(async move {
            let rows = self.acting_db.kv_list(plugin_id, prefix.as_deref(), 500)?;
            let mut entries = Vec::with_capacity(rows.len());
            for row in rows {
                let value =
                    serde_json::from_str::<Value>(&row.value_json).unwrap_or(Value::Null);
                entries.push(KvEntry {
                    key: row.key,
                    value,
                });
            }
            Ok(entries)
        })
    }

    fn events_emit<'a>(
        &'a self,
        plugin_id: &'a str,
        topic: String,
        payload: Value,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            emit_topic_event(
                &self.events_tx,
                &self.event_seq,
                topic,
                json!({
                    "plugin_id": plugin_id,
                    "data": payload,
                }),
            );
            Ok(())
        })
    }

    fn repo_read<'a>(
        &'a self,
        _caller: &'a PluginCallContext,
        rel_path: String,
    ) -> BoxFuture<'a, Result<String>> {
        Box::pin(async move {
            let bytes = self
                .identity_repo
                .read_committed_file(&rel_path)
                .await
                .map_err(|e| anyhow!("{e}"))?
                .ok_or_else(|| anyhow!("repo file `{rel_path}` not found in committed HEAD"))?;
            String::from_utf8(bytes)
                .with_context(|| format!("repo file `{rel_path}` is not valid UTF-8"))
        })
    }

    fn arca_request<'a>(
        &'a self,
        _caller: &'a PluginCallContext,
        req: ArcaRequestSpec,
    ) -> BoxFuture<'a, Result<ArcaResponseData>> {
        Box::pin(async move {
            bail!(
                "ARCA_UNAVAILABLE: host Arca bridge is not available for {} {}",
                req.method,
                req.path
            )
        })
    }
}

/// Structured result of [`EscapeVelocityRuntime::reload_from_repo`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReloadSummary {
    pub ok: bool,
    pub promoted: bool,
    pub active_generation_id: u64,
    pub active_graph_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub good_rev: Option<String>,
    #[serde(default)]
    pub ui_graph_revs: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ui_diagnostics: Vec<Value>,
    pub report: PluginCompositionReport,
}

/// Unified Escape Velocity runtime façade attached to `Daemon`.
pub struct EscapeVelocityRuntime {
    layout: AlexVolumeLayout,
    identity_repo: Arc<IdentityRepo>,
    state_db: StateDb,
    evaluator_authority: EvaluatorAuthority,
    cycle_store: Arc<CycleStore>,
    task_engine: Arc<TaskEngine>,
    plugin_host: Arc<PluginHost>,
    plugin_ingress: Arc<PluginIngress>,
    #[cfg(feature = "live-tsx")]
    tsx_host: Arc<TsxHost>,
    inspect_tokens: Arc<InspectTokenStore>,
    events_tx: broadcast::Sender<TopicEvent>,
    event_seq: Arc<AtomicU64>,
}

impl EscapeVelocityRuntime {
    /// Initialize Escape Velocity subsystems under `identity_repo.layout()`.
    /// Gracefully tolerates fresh/empty `$ALEX_DIR` directories.
    pub fn open(identity_repo: Arc<IdentityRepo>) -> Result<Self> {
        let layout = identity_repo.layout().clone();
        let _ = layout.ensure_dirs();

        let (state_db, evaluator_authority) = StateDb::open(&layout.state_db_path())
            .with_context(|| {
                format!(
                    "opening Escape Velocity state.db at {}",
                    layout.state_db_path().display()
                )
            })?;

        let cycle_store = Arc::new(
            CycleStore::new(&layout.root, state_db.clone())
                .context("initializing Escape Velocity CycleStore")?,
        );
        let _ = cycle_store.sweep_trash_on_boot();

        let mut registry = ExecutorRegistry::with_defaults();
        let custom_executors_dir = layout.repo_dir.join("executors");
        if custom_executors_dir.is_dir() {
            let _ = registry.load_from_dir(&custom_executors_dir);
        }
        let task_engine = Arc::new(TaskEngine::new(
            state_db.clone(),
            registry,
            TaskLimits::default(),
        ));

        let (events_tx, _) = broadcast::channel::<TopicEvent>(1024);
        let event_seq = Arc::new(AtomicU64::new(1));

        let plugin_host = Arc::new(PluginHost::new(layout.root.clone()));
        let _ = plugin_host.reload();

        let bridge = Arc::new(ServeJsHostBridge::new(
            state_db.acting_view(),
            Arc::clone(&task_engine),
            Arc::clone(&identity_repo),
            events_tx.clone(),
            Arc::clone(&event_seq),
        ));
        let plugin_ingress = Arc::new(PluginIngress::new(Arc::clone(&plugin_host), bridge));

        #[cfg(feature = "live-tsx")]
        let tsx_host = {
            let mut cfg = TsxHostConfig::new(layout.plugins_dir());
            cfg.pages_root = Some(layout.pages_dir());
            Arc::new(TsxHost::new(cfg))
        };

        let inspect_tokens = Arc::new(InspectTokenStore::new());

        Ok(Self {
            layout,
            identity_repo,
            state_db,
            evaluator_authority,
            cycle_store,
            task_engine,
            plugin_host,
            plugin_ingress,
            #[cfg(feature = "live-tsx")]
            tsx_host,
            inspect_tokens,
            events_tx,
            event_seq,
        })
    }

    pub fn layout(&self) -> &AlexVolumeLayout {
        &self.layout
    }

    pub fn state_db(&self) -> &StateDb {
        &self.state_db
    }

    /// Host-only authority for minting [`crate::state_db::EvaluatorGrant`]s.
    /// Never exposed to acting tasks or QuickJS plugins.
    pub fn evaluator_authority(&self) -> &EvaluatorAuthority {
        &self.evaluator_authority
    }

    pub fn cycle_store(&self) -> &Arc<CycleStore> {
        &self.cycle_store
    }

    pub fn task_engine(&self) -> &Arc<TaskEngine> {
        &self.task_engine
    }

    pub fn plugin_host(&self) -> &Arc<PluginHost> {
        &self.plugin_host
    }

    pub fn plugin_ingress(&self) -> &Arc<PluginIngress> {
        &self.plugin_ingress
    }

    #[cfg(feature = "live-tsx")]
    pub fn tsx_host(&self) -> &Arc<TsxHost> {
        &self.tsx_host
    }

    pub fn inspect_tokens(&self) -> &Arc<InspectTokenStore> {
        &self.inspect_tokens
    }

    pub fn events_tx(&self) -> &broadcast::Sender<TopicEvent> {
        &self.events_tx
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<TopicEvent> {
        self.events_tx.subscribe()
    }

    pub fn emit_event(&self, topic: impl Into<String>, payload: Value) -> TopicEvent {
        emit_topic_event(&self.events_tx, &self.event_seq, topic, payload)
    }

    /// Compute current `graph_rev` per plugin that has a `ui/` directory.
    pub fn compute_ui_graph_revs(&self) -> BTreeMap<String, String> {
        #[allow(unused_mut)]
        let mut revs = BTreeMap::new();
        #[cfg(feature = "live-tsx")]
        {
            let active = self.plugin_host.active_generation();
            for plugin_id in active.plugins.keys() {
                if let Ok(rev) = self.tsx_host.compute_graph_rev(plugin_id) {
                    revs.insert(plugin_id.clone(), rev);
                }
            }
            if let Ok(entries) = std::fs::read_dir(self.layout.plugins_dir()) {
                for entry in entries.flatten() {
                    if !entry.path().is_dir() {
                        continue;
                    }
                    let Some(name) = entry.file_name().to_str().map(String::from) else {
                        continue;
                    };
                    if revs.contains_key(&name) {
                        continue;
                    }
                    if let Ok(rev) = self.tsx_host.compute_graph_rev(&name) {
                        revs.insert(name, rev);
                    }
                }
            }
        }
        revs
    }

    /// Refresh `PluginHost` (atomic generation swap preserving last-good on error!),
    /// refresh `TsxHost` graph cache (validating UI modules fail-loud so broken TSX never
    /// promotes over a good generation), and emit `repo.changed` on `/_alex/events`.
    pub async fn reload_from_repo(&self) -> ReloadSummary {
        #[cfg(feature = "live-tsx")]
        {
            self.tsx_host.clear_cache();
        }

        let outcome = self.plugin_host.reload();
        #[allow(unused_mut)]
        let mut promoted = matches!(outcome, ReloadOutcome::Promoted { .. });
        #[allow(unused_mut)]
        let mut report = match outcome {
            ReloadOutcome::Promoted { generation } => generation.report.clone(),
            ReloadOutcome::Rejected { report, .. } => report,
        };

        #[allow(unused_mut)]
        let mut ui_diagnostics: Vec<Value> = Vec::new();
        #[allow(unused_mut)]
        let mut ui_graph_revs = BTreeMap::new();

        #[cfg(feature = "live-tsx")]
        {
            let candidate_active = self.plugin_host.active_generation();
            for (plugin_id, loaded) in &candidate_active.plugins {
                let ui_dir = self.layout.plugins_dir().join(plugin_id).join("ui");
                if !ui_dir.is_dir() && loaded.manifest.ui.is_empty() {
                    continue;
                }
                match self.tsx_host.compute_graph_rev(plugin_id) {
                    Ok(rev) => {
                        ui_graph_revs.insert(plugin_id.clone(), rev.clone());
                        if let Err(diag) = self.tsx_host.build_manifest(plugin_id, &rev) {
                            ui_diagnostics.push(
                                serde_json::to_value(&*diag).unwrap_or_else(|_| {
                                    json!({
                                        "code": diag.code,
                                        "message": diag.message,
                                        "file": diag.file,
                                    })
                                }),
                            );
                        }
                    }
                    Err(diag) => {
                        ui_diagnostics.push(serde_json::to_value(&*diag).unwrap_or_else(|_| {
                            json!({
                                "code": diag.code,
                                "message": diag.message,
                                "file": diag.file,
                            })
                        }));
                    }
                }
            }

            // If UI validation failed after PluginHost promoted a candidate generation,
            // atomically roll PluginHost back to its previous known-good generation!
            if !ui_diagnostics.is_empty() && promoted {
                if let Ok(restored) = self.plugin_host.rollback() {
                    report = restored.report.clone();
                }
                promoted = false;
            }
        }

        let active = self.plugin_host.active_generation();
        let head_sha = self
            .identity_repo
            .snapshot()
            .await
            .ok()
            .and_then(|s| s.head_sha);
        let good_rev = self.identity_repo.good_rev().await.ok().flatten();
        let ok = promoted && ui_diagnostics.is_empty();

        let summary = ReloadSummary {
            ok,
            promoted,
            active_generation_id: active.generation_id,
            active_graph_hash: active.graph_hash.clone(),
            head_sha: head_sha.clone(),
            good_rev: good_rev.clone(),
            ui_graph_revs: ui_graph_revs.clone(),
            ui_diagnostics: ui_diagnostics.clone(),
            report,
        };

        self.emit_event(
            "repo.changed",
            json!({
                "ok": ok,
                "promoted": promoted,
                "activeGenerationId": active.generation_id,
                "activeGraphHash": active.graph_hash,
                "headSha": head_sha,
                "goodRev": good_rev,
                "uiGraphRevs": ui_graph_revs,
                "plugins": active.activation_order,
            }),
        );

        summary
    }

    /// Build the `/_alex/plugins/status` JSON payload combining [`PluginCompositionReport`]
    /// with active generation metadata and `TsxHost` `uiGraphRevs`.
    pub fn status_json(&self) -> Value {
        let active = self.plugin_host.active_generation();
        let report = self.plugin_host.status_report();
        let ui_graph_revs = self.compute_ui_graph_revs();

        let mut val = serde_json::to_value(&report).unwrap_or_else(|_| json!({}));
        if let Some(obj) = val.as_object_mut() {
            obj.insert(
                "activeGenerationId".to_string(),
                json!(active.generation_id),
            );
            obj.insert(
                "activeGraphHash".to_string(),
                json!(active.graph_hash),
            );
            obj.insert("uiGraphRevs".to_string(), json!(ui_graph_revs));
        }
        val
    }

    /// Construct a live [`InspectionContext`] backed by `IdentityRepo`, `StateDb`, `CycleStore`,
    /// `FlightRecorder`, `JobStore`, and `PluginHost`.
    pub fn build_inspection_context(
        &self,
        instance_id: &str,
        session_id: &str,
        model: &str,
        flight_recorder: Arc<FlightRecorder>,
        jobs: Arc<JobStore>,
    ) -> InspectionContext {
        let mut ctx = InspectionContext::new(
            instance_id,
            session_id,
            model,
            self.layout.clone(),
            Arc::clone(&self.inspect_tokens),
        );
        ctx.flight_recorder = Some(flight_recorder);
        ctx.jobs = Some(jobs);
        ctx.state_db = Some(self.state_db.clone());
        ctx.cycle_store = Some(Arc::clone(&self.cycle_store));
        ctx.plugin_status = self.status_json();
        ctx
    }
}
