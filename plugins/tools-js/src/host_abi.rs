//! Merged QuickJS-NG (`rquickjs 0.15`) runtime and frozen versioned host ABI (`alex.js.abi.v1`).
//!
//! Unifies `plugins/tools-js` (tools + HTTP handlers) and `plugins/workflow` (workflows + loops)
//! into ONE hardened QuickJS runtime with:
//! - Frozen versioned `ctx` (`ctx.abi === "alex.js.abi.v1"`):
//!   * `ctx.task.spawn(opts)` — ALWAYS resolves to `{ id, exit, receipt }` (only rejects on
//!     engine/capability errors, never silently returns `null`)
//!   * `ctx.task.wait(id)`, `ctx.task.get(id)`, `ctx.task.list(filter)`, `ctx.task.cancel(id)`
//!   * `ctx.kv.get(key)`, `ctx.kv.set(key, val)`, `ctx.kv.delete(key)`, `ctx.kv.list(prefix?)`
//!     (strictly namespaced to the calling `plugin_id`)
//!   * `ctx.events.emit(topic, payload)`
//!   * `ctx.repo.read(path)` (revision-pinned read confined to `repo/`)
//!   * `ctx.arca.request(method, path, body?)` (strictly capability-gated AND disabled outside Arca)
//!   * `ctx.http(req)` + `ctx.secret(name)` + `ctx.fail(code, message)` + frozen `ctx.session`
//!     (with ambient env-secret fallback disabled for editable `repo/` plugins!)
//! - Separate JS CPU execution budget (interrupt-handler tick metering that aborts `while(true){}`
//!   spin-loops promptly) vs. wall-clock workflow TTL (allowing workflows to legitimately await
//!   multi-hour child tasks without burning JS CPU ticks!).
//! - Compatibility shim supporting BOTH modern `export default async function(args, ctx)` AND
//!   legacy top-level workflow scripts using `agent()` / `parallel()` / `pipeline()` / `phase()` / `log()`.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use rquickjs::function::Async;
use rquickjs::promise::Promise;
use rquickjs::{AsyncContext, AsyncRuntime, CatchResultExt, Function};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::contract::{HostSessionContext, ToolMeta, prepare_merged_js_source};
use crate::runtime::ToolExecutionOutcome;
use crate::transport::{HttpRequestSpec, HttpTransport};

/// Frozen version identifier exposed as `ctx.abi`.
pub const ALEX_JS_ABI_V1: &str = "alex.js.abi.v1";

pub const DEFAULT_MERGED_MEMORY_LIMIT_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MERGED_STACK_LIMIT_BYTES: usize = 2 * 1024 * 1024;
/// Default active QuickJS interrupt ticks before aborting a runaway JS CPU loop.
pub const DEFAULT_MAX_JS_CPU_TICKS: u64 = 5_000;
/// Default wall-clock TTL for a single invocation (workflows may raise this to hours).
pub const DEFAULT_WALL_TTL_SECS: u64 = 300;
pub const MAX_KV_KEY_BYTES: usize = 256;
pub const MAX_EVENT_TOPIC_BYTES: usize = 128;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Child task disposition when its parent task exits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnParentExit {
    #[default]
    Cancel,
    Detach,
}

/// Terminal exit reason of a unified `Task`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskExitReason {
    Ok,
    Failed,
    Cancelled,
    Expired,
    Lost,
}

/// Physical execution state of a unified `Task`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskPhysicalState {
    Queued,
    Waiting,
    Running,
    Terminal,
}

/// Options accepted by `ctx.task.spawn(opts)`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskSpawnRequest {
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub executor: Option<String>,
    #[serde(default)]
    pub isolation: Option<String>,
    #[serde(default)]
    pub workspace: Option<String>,
    #[serde(default)]
    pub template: Option<String>,
    #[serde(default)]
    pub input: Value,
    #[serde(default, alias = "on_parent_exit")]
    pub on_parent_exit: OnParentExit,
}

/// Deterministic zero-LLM engine receipt returned for every finished `Task`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskReceipt {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    pub executor: String,
    pub isolation: String,
    pub workspace: String,
    pub exit: TaskExitReason,
    pub started_at_ms: u64,
    pub finished_at_ms: u64,
    pub duration_ms: u64,
    #[serde(default)]
    pub output: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_before: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_after: Option<String>,
    #[serde(default)]
    pub human_intervened: bool,
}

/// Typed result ALWAYS returned by `ctx.task.spawn(opts)` and `ctx.task.wait(id)`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskRunResult {
    pub id: String,
    pub exit: TaskExitReason,
    pub receipt: TaskReceipt,
}

/// Full task record returned by `ctx.task.get(id)` and `ctx.task.list(filter)`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskRecord {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    pub executor: String,
    pub isolation: String,
    pub workspace: String,
    pub on_parent_exit: OnParentExit,
    pub state: TaskPhysicalState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<TaskExitReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<TaskReceipt>,
    #[serde(default)]
    pub metadata: Value,
}

/// Optional filter accepted by `ctx.task.list(filter)`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskListFilter {
    #[serde(default)]
    pub state: Option<TaskPhysicalState>,
    #[serde(default, alias = "parent_task_id")]
    pub parent_task_id: Option<String>,
    #[serde(default, alias = "key_prefix")]
    pub key_prefix: Option<String>,
    #[serde(default)]
    pub executor: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

/// Result returned by `ctx.task.cancel(id)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskCancelResult {
    pub id: String,
    pub cancelled: bool,
    pub state: TaskPhysicalState,
}

/// Entry returned by `ctx.kv.list(prefix)`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KvEntry {
    pub key: String,
    pub value: Value,
}

/// Capability-gated request passed to `ctx.arca.request(method, path, body)`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArcaRequestSpec {
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub body: Option<Value>,
}

/// Response returned from `ctx.arca.request(...)`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArcaResponseData {
    pub ok: bool,
    pub status: u16,
    #[serde(default)]
    pub body: Value,
    #[serde(default)]
    pub text: String,
}

/// Authoritative host-supplied caller identity passed to [`JsHostBridge`] methods.
/// JS can NEVER forge `plugin_id`, `parent_task_id`, `revision`, or `session`.
#[derive(Debug, Clone, Default)]
pub struct PluginCallContext {
    pub plugin_id: String,
    pub parent_task_id: Option<String>,
    pub revision: Option<String>,
    pub session: HostSessionContext,
}

/// Host callback trait implemented by `alex-serve` (and [`MockJsHostBridge`] for unit tests).
pub trait JsHostBridge: Send + Sync {
    fn task_spawn<'a>(
        &'a self,
        caller: &'a PluginCallContext,
        req: TaskSpawnRequest,
    ) -> BoxFuture<'a, Result<TaskRunResult>>;

    fn task_wait<'a>(
        &'a self,
        caller: &'a PluginCallContext,
        task_id: String,
    ) -> BoxFuture<'a, Result<TaskRunResult>>;

    fn task_get<'a>(
        &'a self,
        caller: &'a PluginCallContext,
        task_id: String,
    ) -> BoxFuture<'a, Result<Option<TaskRecord>>>;

    fn task_list<'a>(
        &'a self,
        caller: &'a PluginCallContext,
        filter: TaskListFilter,
    ) -> BoxFuture<'a, Result<Vec<TaskRecord>>>;

    fn task_cancel<'a>(
        &'a self,
        caller: &'a PluginCallContext,
        task_id: String,
    ) -> BoxFuture<'a, Result<TaskCancelResult>>;

    fn kv_get<'a>(
        &'a self,
        plugin_id: &'a str,
        key: String,
    ) -> BoxFuture<'a, Result<Option<Value>>>;

    fn kv_set<'a>(
        &'a self,
        plugin_id: &'a str,
        key: String,
        value: Value,
    ) -> BoxFuture<'a, Result<()>>;

    fn kv_delete<'a>(&'a self, plugin_id: &'a str, key: String) -> BoxFuture<'a, Result<bool>>;

    fn kv_list<'a>(
        &'a self,
        plugin_id: &'a str,
        prefix: Option<String>,
    ) -> BoxFuture<'a, Result<Vec<KvEntry>>>;

    fn events_emit<'a>(
        &'a self,
        plugin_id: &'a str,
        topic: String,
        payload: Value,
    ) -> BoxFuture<'a, Result<()>>;

    fn repo_read<'a>(
        &'a self,
        caller: &'a PluginCallContext,
        rel_path: String,
    ) -> BoxFuture<'a, Result<String>>;

    fn arca_request<'a>(
        &'a self,
        caller: &'a PluginCallContext,
        req: ArcaRequestSpec,
    ) -> BoxFuture<'a, Result<ArcaResponseData>>;
}

/// Separate resource budgets: active JS CPU ticks vs. wall-clock workflow TTL.
#[derive(Debug, Clone)]
pub struct JsExecutionBudget {
    /// Maximum QuickJS interrupt ticks while JS bytecode is actively executing.
    /// Parking on an async host Promise (`await ctx.task.spawn(...)`) consumes 0 ticks!
    pub max_cpu_ticks: u64,
    /// Hard wall-clock workflow TTL (can be hours for long-running orchestrations).
    pub wall_ttl: Duration,
    /// QuickJS heap limit in bytes.
    pub memory_limit_bytes: usize,
    /// QuickJS stack limit in bytes.
    pub stack_limit_bytes: usize,
}

impl Default for JsExecutionBudget {
    fn default() -> Self {
        Self {
            max_cpu_ticks: DEFAULT_MAX_JS_CPU_TICKS,
            wall_ttl: Duration::from_secs(DEFAULT_WALL_TTL_SECS),
            memory_limit_bytes: DEFAULT_MERGED_MEMORY_LIMIT_BYTES,
            stack_limit_bytes: DEFAULT_MERGED_STACK_LIMIT_BYTES,
        }
    }
}

/// Execution configuration for a merged QuickJS invocation.
#[derive(Debug, Clone)]
pub struct JsExecutionConfig {
    /// Authoritative plugin identifier (scopes `ctx.kv` and `ctx.events`).
    pub plugin_id: String,
    /// Optional parent task ID (used for `(parent_task_id, key)` idempotency).
    pub parent_task_id: Option<String>,
    /// Optional pinned `repo/` git revision for `ctx.repo.read(path)`.
    pub revision: Option<String>,
    /// Host-injected authenticated session identity (never overridable by JS args).
    pub session: HostSessionContext,
    /// Host-approved capability grants (strictly sourced outside writable `repo/`).
    pub granted_capabilities: BTreeSet<String>,
    /// True ONLY when running inside a verified Arca microVM/runtime.
    pub arca_available: bool,
    /// When `true` (default for editable `repo/` plugins), ambient environment-secret
    /// fallback is disabled and `ctx.secret`/`ctx.http` require explicit host-issued grants.
    pub editable_repo_plugin: bool,
    /// Separate JS CPU tick budget and wall-clock workflow TTL.
    pub budget: JsExecutionBudget,
    /// Optional HTTP egress metadata for `ctx.http(...)`.
    pub http_meta: Option<ToolMeta>,
}

impl JsExecutionConfig {
    pub fn for_plugin(plugin_id: impl Into<String>) -> Self {
        let mut grants = BTreeSet::new();
        grants.insert("kv".to_string());
        grants.insert("events.emit".to_string());
        Self {
            plugin_id: plugin_id.into(),
            parent_task_id: None,
            revision: None,
            session: HostSessionContext::default(),
            granted_capabilities: grants,
            arca_available: false,
            editable_repo_plugin: true,
            budget: JsExecutionBudget::default(),
            http_meta: None,
        }
    }

    pub fn has_capability(&self, cap: &str) -> bool {
        self.granted_capabilities.contains(cap)
    }

    /// Compute the effective [`ToolMeta`] for `ctx.http`, enforcing explicit host-issued
    /// grants (`secret:<NAME>`, `http.write`) when executing an editable `repo/` plugin.
    pub fn effective_http_meta(&self) -> Option<ToolMeta> {
        let mut meta = self.http_meta.clone()?;
        if self.editable_repo_plugin {
            meta.secrets
                .retain(|s| self.granted_capabilities.contains(&format!("secret:{s}")));
            if meta.http_write && !self.granted_capabilities.contains("http.write") {
                meta.http_write = false;
            }
            if meta.allow_pii_unscrub
                && !self.granted_capabilities.contains("allow_pii_unscrub")
            {
                meta.allow_pii_unscrub = false;
            }
        }
        Some(meta)
    }
}

/// Detected script entrypoint mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JsScriptMode {
    ModernExportDefault,
    LegacyWorkflow,
}

/// Structured execution result returned by [`execute_merged_js`].
#[derive(Debug, Clone)]
pub struct JsExecutionReport {
    pub outcome: ToolExecutionOutcome,
    pub cpu_ticks_used: u64,
    pub mode: JsScriptMode,
}

/// Validate a plugin KV key fail-closed.
pub fn validate_kv_key(key: &str) -> Result<String> {
    let trimmed = key.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_KV_KEY_BYTES
        || trimmed.bytes().any(|b| b == 0 || b.is_ascii_control())
    {
        bail!("invalid kv key (must be 1..={MAX_KV_KEY_BYTES} non-control bytes)");
    }
    Ok(trimmed.to_string())
}

/// Validate an event topic fail-closed.
pub fn validate_event_topic(topic: &str) -> Result<String> {
    let trimmed = topic.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_EVENT_TOPIC_BYTES
        || !trimmed.bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'.' | b'_' | b'-' | b':')
        })
    {
        bail!(
            "invalid event topic `{topic}` (must be 1..={MAX_EVENT_TOPIC_BYTES} chars of [a-z0-9._:-])"
        );
    }
    Ok(trimmed.to_string())
}

/// Validate a relative path for `ctx.repo.read(path)` so it cannot escape `repo/`
/// or read `runtime/` or `.git/`.
pub fn validate_repo_rel_path(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.contains('\0')
        || trimmed.contains('\\')
    {
        bail!("REPO_READ_DENIED: invalid repo path `{raw}`");
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            bail!("REPO_READ_DENIED: path traversal or empty segment in `{raw}`");
        }
        parts.push(seg);
    }
    if matches!(parts.first().copied(), Some(".git") | Some("runtime")) {
        bail!("REPO_READ_DENIED: forbidden path root in `{raw}`");
    }
    Ok(parts.join("/"))
}

const MERGED_ABI_PRELUDE_JS: &str = r#"
function __deepFreeze(obj) {
  if (obj && typeof obj === 'object' && !Object.isFrozen(obj)) {
    Object.freeze(obj);
    for (const k of Object.keys(obj)) {
      __deepFreeze(obj[k]);
    }
  }
  return obj;
}

class __AlexToolFail extends Error {
  constructor(code, message) {
    super(String(message ?? ''));
    this.name = '__AlexToolFail';
    this.code = String(code ?? 'TOOL_FAILED');
    this.toolMessage = String(message ?? '');
  }
}

function __cleanSessionString(val) {
  if (typeof val !== 'string') return undefined;
  const trimmed = val.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function __unwrapBridge(raw, defaultCode) {
  const env = JSON.parse(raw);
  if (!env || !env.ok) {
    throw new __AlexToolFail(
      (env && env.code) || defaultCode || 'HOST_BRIDGE_ERROR',
      (env && env.message) || 'host bridge call failed'
    );
  }
  return env.data;
}

function __makeMergedCtx(abiVersion, pluginId, allowedSecrets, rawHostCtx) {
  const secretSet = new Set(Array.isArray(allowedSecrets) ? allowedSecrets : []);
  const hostObj = rawHostCtx && typeof rawHostCtx === 'object' && !Array.isArray(rawHostCtx) ? rawHostCtx : {};
  const sessionId = __cleanSessionString(hostObj.sessionId);
  const principal = __cleanSessionString(hostObj.principal);
  const channel = __cleanSessionString(hostObj.channel);
  const sessionPhone = __cleanSessionString(hostObj.sessionPhone);
  const session = Object.freeze({
    id: sessionId,
    principal,
    channel,
    phone: sessionPhone,
  });

  const task = Object.freeze({
    async spawn(opts) {
      if (opts !== undefined && (opts === null || typeof opts !== 'object' || Array.isArray(opts))) {
        throw new __AlexToolFail('INVALID_TASK_OPTIONS', 'ctx.task.spawn expects an options object');
      }
      const normalized = opts ? opts : {};
      if (normalized.onParentExit !== undefined && normalized.onParentExit !== 'cancel' && normalized.onParentExit !== 'detach') {
        throw new __AlexToolFail('INVALID_TASK_OPTIONS', "onParentExit must be 'cancel' or 'detach'");
      }
      const raw = await __host_task_spawn(JSON.stringify(normalized));
      const data = __unwrapBridge(raw, 'TASK_SPAWN_ERROR');
      if (!data || typeof data !== 'object' || typeof data.id !== 'string' || typeof data.exit !== 'string' || !data.receipt) {
        throw new __AlexToolFail('TASK_ENGINE_INVARIANT', 'host returned malformed TaskRunResult');
      }
      return __deepFreeze(data);
    },
    async wait(id) {
      const taskId = String(id ?? '').trim();
      if (!taskId) {
        throw new __AlexToolFail('INVALID_TASK_ID', 'ctx.task.wait requires a non-empty task id');
      }
      const raw = await __host_task_wait(taskId);
      return __deepFreeze(__unwrapBridge(raw, 'TASK_WAIT_ERROR'));
    },
    async get(id) {
      const taskId = String(id ?? '').trim();
      if (!taskId) {
        throw new __AlexToolFail('INVALID_TASK_ID', 'ctx.task.get requires a non-empty task id');
      }
      const raw = await __host_task_get(taskId);
      const data = __unwrapBridge(raw, 'TASK_GET_ERROR');
      return data === null ? null : __deepFreeze(data);
    },
    async list(filter) {
      const payload = filter && typeof filter === 'object' ? filter : {};
      const raw = await __host_task_list(JSON.stringify(payload));
      return __deepFreeze(__unwrapBridge(raw, 'TASK_LIST_ERROR'));
    },
    async cancel(id) {
      const taskId = String(id ?? '').trim();
      if (!taskId) {
        throw new __AlexToolFail('INVALID_TASK_ID', 'ctx.task.cancel requires a non-empty task id');
      }
      const raw = await __host_task_cancel(taskId);
      return __deepFreeze(__unwrapBridge(raw, 'TASK_CANCEL_ERROR'));
    },
  });

  const kv = Object.freeze({
    async get(key) {
      const raw = await __host_kv_get(String(key ?? ''));
      const data = __unwrapBridge(raw, 'KV_GET_ERROR');
      return data === undefined ? null : data;
    },
    async set(key, val) {
      const payload = JSON.stringify({ key: String(key ?? ''), value: val === undefined ? null : val });
      const raw = await __host_kv_set(payload);
      return __deepFreeze(__unwrapBridge(raw, 'KV_SET_ERROR'));
    },
    async delete(key) {
      const raw = await __host_kv_delete(String(key ?? ''));
      return __deepFreeze(__unwrapBridge(raw, 'KV_DELETE_ERROR'));
    },
    async list(prefix) {
      const p = prefix === undefined || prefix === null ? '' : String(prefix);
      const raw = await __host_kv_list(p);
      return __deepFreeze(__unwrapBridge(raw, 'KV_LIST_ERROR'));
    },
  });

  const events = Object.freeze({
    async emit(topic, payload) {
      const raw = await __host_events_emit(JSON.stringify({
        topic: String(topic ?? ''),
        payload: payload === undefined ? null : payload,
      }));
      return __deepFreeze(__unwrapBridge(raw, 'EVENTS_EMIT_ERROR'));
    },
  });

  const repo = Object.freeze({
    async read(path) {
      const raw = await __host_repo_read(String(path ?? ''));
      return __unwrapBridge(raw, 'REPO_READ_ERROR');
    },
  });

  const arca = Object.freeze({
    async request(method, path, body) {
      const raw = await __host_arca_request(JSON.stringify({
        method: String(method ?? 'GET'),
        path: String(path ?? ''),
        body: body === undefined ? null : body,
      }));
      return __deepFreeze(__unwrapBridge(raw, 'ARCA_REQUEST_ERROR'));
    },
  });

  return Object.freeze({
    abi: abiVersion,
    pluginId,
    sessionPhone,
    session,
    task,
    kv,
    events,
    repo,
    arca,
    secret(name) {
      const key = String(name ?? '').trim();
      if (!secretSet.has(key)) {
        throw new __AlexToolFail('CAPABILITY_DENIED', `secret "${key}" is not declared or host-granted`);
      }
      return `{{secret:${key}}}`;
    },
    fail(code, message) {
      throw new __AlexToolFail(code, message);
    },
    async http(req) {
      if (!req || typeof req !== 'object') {
        throw new __AlexToolFail('INVALID_HTTP_REQUEST', 'ctx.http expects an options object');
      }
      const headers = {};
      if (req.headers && typeof req.headers === 'object') {
        for (const [k, v] of Object.entries(req.headers)) {
          if (v !== undefined && v !== null) {
            headers[String(k)] = String(v);
          }
        }
      }
      const payload = JSON.stringify({
        method: req.method ? String(req.method) : 'GET',
        url: req.url ? String(req.url) : '',
        headers,
        body: req.body === undefined ? null : req.body,
        timeoutMs: typeof req.timeoutMs === 'number' ? req.timeoutMs : null,
      });
      const raw = await __host_http_json(payload);
      const env = JSON.parse(raw);
      if (!env.ok) {
        throw new __AlexToolFail(env.code || 'HTTP_TRANSPORT_ERROR', env.message || 'HTTP request failed');
      }
      return Object.freeze(env.response);
    },
  });
}

function __makeLegacyShims(ctxObj) {
  async function agent(prompt, opts) {
    const o = opts && typeof opts === 'object' ? opts : {};
    const res = await ctxObj.task.spawn({
      key: typeof o.key === 'string' ? o.key : undefined,
      executor: typeof o.executor === 'string' ? o.executor : 'llm',
      isolation: typeof o.isolation === 'string' ? o.isolation : 'shared',
      workspace: typeof o.workspace === 'string' ? o.workspace : 'identity',
      template: typeof o.template === 'string' ? o.template : undefined,
      input: Object.assign({ prompt: String(prompt ?? '') }, o),
      onParentExit: o.onParentExit === 'detach' ? 'detach' : 'cancel',
    });
    if (res.exit !== 'ok') {
      return null;
    }
    return res.receipt ? res.receipt.output : null;
  }

  async function parallel(items, opts) {
    if (!Array.isArray(items)) return [];
    const runOne = async (fn) => {
      try {
        return typeof fn === 'function' ? await fn() : await fn;
      } catch {
        return null;
      }
    };
    if (opts && typeof opts === 'object' && opts.waitAny) {
      if (items.length === 0) return null;
      return await Promise.race(items.map((fn, index) => runOne(fn).then((value) => ({ index, value }))));
    }
    const maxConc = opts && typeof opts === 'object' && Number.isInteger(opts.maxConcurrency) && opts.maxConcurrency > 0
      ? opts.maxConcurrency
      : items.length || 1;
    if (maxConc >= items.length) {
      return await Promise.all(items.map(runOne));
    }
    const results = new Array(items.length);
    let cursor = 0;
    const worker = async () => {
      while (cursor < items.length) {
        const idx = cursor++;
        results[idx] = await runOne(items[idx]);
      }
    };
    await Promise.all(Array.from({ length: Math.min(maxConc, items.length) }, worker));
    return results;
  }

  async function pipeline(steps, initial) {
    let acc = initial;
    if (!Array.isArray(steps)) return acc;
    for (const step of steps) {
      if (typeof step === 'function') {
        acc = await step(acc);
      }
    }
    return acc;
  }

  function phase(name) {
    // Fire-and-forget compatible with legacy sync phase(name) signature.
    ctxObj.events.emit('workflow.phase', { phase: String(name ?? '') }).catch(() => {});
  }

  function log(msg) {
    ctxObj.events.emit('workflow.log', { message: String(msg ?? '') }).catch(() => {});
  }

  return { agent, parallel, pipeline, phase, log };
}
"#;

fn bridge_ok<T: Serialize>(data: &T) -> String {
    serde_json::to_string(&json!({ "ok": true, "data": data })).unwrap_or_default()
}

fn bridge_err(code: &str, message: impl Into<String>) -> String {
    serde_json::to_string(&json!({
        "ok": false,
        "code": code,
        "message": message.into(),
    }))
    .unwrap_or_default()
}

/// Execute either a modern `export default async function(args, ctx)` module OR a legacy
/// top-level workflow script (`agent`, `parallel`, `pipeline`, `phase`, `log`) inside ONE
/// isolated QuickJS-NG sandbox with frozen `alex.js.abi.v1` host bindings.
pub async fn execute_merged_js(
    source: &str,
    args: Value,
    config: &JsExecutionConfig,
    bridge: Arc<dyn JsHostBridge>,
    http_transport: Option<Arc<dyn HttpTransport>>,
) -> Result<JsExecutionReport> {
    let (runnable, is_modern) = prepare_merged_js_source(source);
    let mode = if is_modern {
        JsScriptMode::ModernExportDefault
    } else {
        JsScriptMode::LegacyWorkflow
    };

    let args_json = serde_json::to_string(&args).context("serializing JS args")?;
    let host_ctx_json = serde_json::to_string(&config.session.normalized())
        .context("serializing host session context")?;
    let effective_http_meta = config.effective_http_meta();
    let allowed_secrets = effective_http_meta
        .as_ref()
        .map(|m| m.secrets.clone())
        .unwrap_or_default();
    let secrets_json =
        serde_json::to_string(&allowed_secrets).context("serializing allowed secrets")?;

    let caller = Arc::new(PluginCallContext {
        plugin_id: config.plugin_id.clone(),
        parent_task_id: config.parent_task_id.clone(),
        revision: config.revision.clone(),
        session: config.session.normalized(),
    });
    let grants = Arc::new(config.granted_capabilities.clone());
    let arca_available = config.arca_available;
    let budget = config.budget.clone();
    let plugin_id_for_js = config.plugin_id.clone();

    let cpu_ticks = Arc::new(AtomicU64::new(0));
    let cpu_ticks_outer = Arc::clone(&cpu_ticks);
    let cpu_exceeded = Arc::new(AtomicBool::new(false));
    let cpu_ticks_cb = Arc::clone(&cpu_ticks);
    let cpu_exceeded_cb = Arc::clone(&cpu_exceeded);
    let max_cpu_ticks = budget.max_cpu_ticks.max(1);

    let exec_fut = async move {
        let rt = AsyncRuntime::new().context("initializing QuickJS-NG AsyncRuntime")?;
        rt.set_memory_limit(budget.memory_limit_bytes).await;
        rt.set_max_stack_size(budget.stack_limit_bytes).await;
        // Meter ONLY active JS bytecode execution ticks (0 ticks consumed while awaiting Rust futures!).
        rt.set_interrupt_handler(Some(Box::new(move || {
            let used = cpu_ticks_cb.fetch_add(1, Ordering::Relaxed) + 1;
            if used > max_cpu_ticks {
                cpu_exceeded_cb.store(true, Ordering::SeqCst);
                true
            } else {
                false
            }
        })))
        .await;

        let ctx = AsyncContext::full(&rt)
            .await
            .context("initializing QuickJS-NG AsyncContext")?;

        let raw_envelope: Result<String> = match ctx
            .async_with(async |ctx| {
                let globals = ctx.globals();

                // 1. ctx.task.spawn
                {
                    let br = Arc::clone(&bridge);
                    let cl = Arc::clone(&caller);
                    let gr = Arc::clone(&grants);
                    globals
                        .set(
                            "__host_task_spawn",
                            rquickjs::function::Func::from(Async(move |payload_json: String| {
                                let br = Arc::clone(&br);
                                let cl = Arc::clone(&cl);
                                let gr = Arc::clone(&gr);
                                async move {
                                    if !gr.contains("task.spawn") {
                                        return bridge_err(
                                            "CAPABILITY_DENIED",
                                            format!(
                                                "plugin `{}` lacks host grant `task.spawn`",
                                                cl.plugin_id
                                            ),
                                        );
                                    }
                                    let req: TaskSpawnRequest =
                                        match serde_json::from_str(&payload_json) {
                                            Ok(r) => r,
                                            Err(e) => {
                                                return bridge_err(
                                                    "INVALID_TASK_OPTIONS",
                                                    format!("malformed ctx.task.spawn opts: {e}"),
                                                );
                                            }
                                        };
                                    match br.task_spawn(&cl, req).await {
                                        Ok(res) => bridge_ok(&res),
                                        Err(e) => {
                                            bridge_err("TASK_ENGINE_ERROR", format!("{e:#}"))
                                        }
                                    }
                                }
                            })),
                        )
                        .catch(&ctx)
                        .map_err(|e| anyhow!("binding __host_task_spawn: {e}"))?;
                }

                // 2. ctx.task.wait
                {
                    let br = Arc::clone(&bridge);
                    let cl = Arc::clone(&caller);
                    let gr = Arc::clone(&grants);
                    globals
                        .set(
                            "__host_task_wait",
                            rquickjs::function::Func::from(Async(move |task_id: String| {
                                let br = Arc::clone(&br);
                                let cl = Arc::clone(&cl);
                                let gr = Arc::clone(&gr);
                                async move {
                                    if !gr.contains("task.spawn") && !gr.contains("task.read") {
                                        return bridge_err(
                                            "CAPABILITY_DENIED",
                                            format!(
                                                "plugin `{}` lacks host grant `task.spawn` or `task.read`",
                                                cl.plugin_id
                                            ),
                                        );
                                    }
                                    match br.task_wait(&cl, task_id).await {
                                        Ok(res) => bridge_ok(&res),
                                        Err(e) => {
                                            bridge_err("TASK_ENGINE_ERROR", format!("{e:#}"))
                                        }
                                    }
                                }
                            })),
                        )
                        .catch(&ctx)
                        .map_err(|e| anyhow!("binding __host_task_wait: {e}"))?;
                }

                // 3. ctx.task.get
                {
                    let br = Arc::clone(&bridge);
                    let cl = Arc::clone(&caller);
                    let gr = Arc::clone(&grants);
                    globals
                        .set(
                            "__host_task_get",
                            rquickjs::function::Func::from(Async(move |task_id: String| {
                                let br = Arc::clone(&br);
                                let cl = Arc::clone(&cl);
                                let gr = Arc::clone(&gr);
                                async move {
                                    if !gr.contains("task.spawn") && !gr.contains("task.read") {
                                        return bridge_err(
                                            "CAPABILITY_DENIED",
                                            format!(
                                                "plugin `{}` lacks host grant `task.spawn` or `task.read`",
                                                cl.plugin_id
                                            ),
                                        );
                                    }
                                    match br.task_get(&cl, task_id).await {
                                        Ok(res) => bridge_ok(&res),
                                        Err(e) => {
                                            bridge_err("TASK_ENGINE_ERROR", format!("{e:#}"))
                                        }
                                    }
                                }
                            })),
                        )
                        .catch(&ctx)
                        .map_err(|e| anyhow!("binding __host_task_get: {e}"))?;
                }

                // 4. ctx.task.list
                {
                    let br = Arc::clone(&bridge);
                    let cl = Arc::clone(&caller);
                    let gr = Arc::clone(&grants);
                    globals
                        .set(
                            "__host_task_list",
                            rquickjs::function::Func::from(Async(move |filter_json: String| {
                                let br = Arc::clone(&br);
                                let cl = Arc::clone(&cl);
                                let gr = Arc::clone(&gr);
                                async move {
                                    if !gr.contains("task.spawn") && !gr.contains("task.read") {
                                        return bridge_err(
                                            "CAPABILITY_DENIED",
                                            format!(
                                                "plugin `{}` lacks host grant `task.spawn` or `task.read`",
                                                cl.plugin_id
                                            ),
                                        );
                                    }
                                    let filter: TaskListFilter =
                                        match serde_json::from_str(&filter_json) {
                                            Ok(f) => f,
                                            Err(e) => {
                                                return bridge_err(
                                                    "INVALID_TASK_FILTER",
                                                    format!("malformed ctx.task.list filter: {e}"),
                                                );
                                            }
                                        };
                                    match br.task_list(&cl, filter).await {
                                        Ok(list) => bridge_ok(&list),
                                        Err(e) => {
                                            bridge_err("TASK_ENGINE_ERROR", format!("{e:#}"))
                                        }
                                    }
                                }
                            })),
                        )
                        .catch(&ctx)
                        .map_err(|e| anyhow!("binding __host_task_list: {e}"))?;
                }

                // 5. ctx.task.cancel
                {
                    let br = Arc::clone(&bridge);
                    let cl = Arc::clone(&caller);
                    let gr = Arc::clone(&grants);
                    globals
                        .set(
                            "__host_task_cancel",
                            rquickjs::function::Func::from(Async(move |task_id: String| {
                                let br = Arc::clone(&br);
                                let cl = Arc::clone(&cl);
                                let gr = Arc::clone(&gr);
                                async move {
                                    if !gr.contains("task.spawn") && !gr.contains("task.cancel") {
                                        return bridge_err(
                                            "CAPABILITY_DENIED",
                                            format!(
                                                "plugin `{}` lacks host grant `task.spawn` or `task.cancel`",
                                                cl.plugin_id
                                            ),
                                        );
                                    }
                                    match br.task_cancel(&cl, task_id).await {
                                        Ok(res) => bridge_ok(&res),
                                        Err(e) => {
                                            bridge_err("TASK_ENGINE_ERROR", format!("{e:#}"))
                                        }
                                    }
                                }
                            })),
                        )
                        .catch(&ctx)
                        .map_err(|e| anyhow!("binding __host_task_cancel: {e}"))?;
                }

                // 6. ctx.kv.{get,set,delete,list} — strictly scoped to `caller.plugin_id`
                {
                    let br = Arc::clone(&bridge);
                    let cl = Arc::clone(&caller);
                    let gr = Arc::clone(&grants);
                    globals
                        .set(
                            "__host_kv_get",
                            rquickjs::function::Func::from(Async(move |key: String| {
                                let br = Arc::clone(&br);
                                let cl = Arc::clone(&cl);
                                let gr = Arc::clone(&gr);
                                async move {
                                    if !gr.contains("kv") {
                                        return bridge_err(
                                            "CAPABILITY_DENIED",
                                            format!("plugin `{}` lacks grant `kv`", cl.plugin_id),
                                        );
                                    }
                                    let clean_key = match validate_kv_key(&key) {
                                        Ok(k) => k,
                                        Err(e) => {
                                            return bridge_err("INVALID_KV_KEY", format!("{e:#}"));
                                        }
                                    };
                                    match br.kv_get(&cl.plugin_id, clean_key).await {
                                        Ok(val) => bridge_ok(&val),
                                        Err(e) => bridge_err("KV_ERROR", format!("{e:#}")),
                                    }
                                }
                            })),
                        )
                        .catch(&ctx)
                        .map_err(|e| anyhow!("binding __host_kv_get: {e}"))?;
                }
                {
                    let br = Arc::clone(&bridge);
                    let cl = Arc::clone(&caller);
                    let gr = Arc::clone(&grants);
                    globals
                        .set(
                            "__host_kv_set",
                            rquickjs::function::Func::from(Async(move |payload_json: String| {
                                let br = Arc::clone(&br);
                                let cl = Arc::clone(&cl);
                                let gr = Arc::clone(&gr);
                                async move {
                                    if !gr.contains("kv") {
                                        return bridge_err(
                                            "CAPABILITY_DENIED",
                                            format!("plugin `{}` lacks grant `kv`", cl.plugin_id),
                                        );
                                    }
                                    let parsed: Value = match serde_json::from_str(&payload_json) {
                                        Ok(v) => v,
                                        Err(e) => {
                                            return bridge_err(
                                                "INVALID_KV_PAYLOAD",
                                                format!("{e}"),
                                            );
                                        }
                                    };
                                    let raw_key = parsed
                                        .get("key")
                                        .and_then(Value::as_str)
                                        .unwrap_or_default();
                                    let clean_key = match validate_kv_key(raw_key) {
                                        Ok(k) => k,
                                        Err(e) => {
                                            return bridge_err("INVALID_KV_KEY", format!("{e:#}"));
                                        }
                                    };
                                    let val = parsed.get("value").cloned().unwrap_or(Value::Null);
                                    match br.kv_set(&cl.plugin_id, clean_key, val).await {
                                        Ok(()) => bridge_ok(&json!({ "ok": true })),
                                        Err(e) => bridge_err("KV_ERROR", format!("{e:#}")),
                                    }
                                }
                            })),
                        )
                        .catch(&ctx)
                        .map_err(|e| anyhow!("binding __host_kv_set: {e}"))?;
                }
                {
                    let br = Arc::clone(&bridge);
                    let cl = Arc::clone(&caller);
                    let gr = Arc::clone(&grants);
                    globals
                        .set(
                            "__host_kv_delete",
                            rquickjs::function::Func::from(Async(move |key: String| {
                                let br = Arc::clone(&br);
                                let cl = Arc::clone(&cl);
                                let gr = Arc::clone(&gr);
                                async move {
                                    if !gr.contains("kv") {
                                        return bridge_err(
                                            "CAPABILITY_DENIED",
                                            format!("plugin `{}` lacks grant `kv`", cl.plugin_id),
                                        );
                                    }
                                    let clean_key = match validate_kv_key(&key) {
                                        Ok(k) => k,
                                        Err(e) => {
                                            return bridge_err("INVALID_KV_KEY", format!("{e:#}"));
                                        }
                                    };
                                    match br.kv_delete(&cl.plugin_id, clean_key).await {
                                        Ok(deleted) => bridge_ok(&json!({ "deleted": deleted })),
                                        Err(e) => bridge_err("KV_ERROR", format!("{e:#}")),
                                    }
                                }
                            })),
                        )
                        .catch(&ctx)
                        .map_err(|e| anyhow!("binding __host_kv_delete: {e}"))?;
                }
                {
                    let br = Arc::clone(&bridge);
                    let cl = Arc::clone(&caller);
                    let gr = Arc::clone(&grants);
                    globals
                        .set(
                            "__host_kv_list",
                            rquickjs::function::Func::from(Async(move |prefix: String| {
                                let br = Arc::clone(&br);
                                let cl = Arc::clone(&cl);
                                let gr = Arc::clone(&gr);
                                async move {
                                    if !gr.contains("kv") {
                                        return bridge_err(
                                            "CAPABILITY_DENIED",
                                            format!("plugin `{}` lacks grant `kv`", cl.plugin_id),
                                        );
                                    }
                                    let opt_prefix = if prefix.trim().is_empty() {
                                        None
                                    } else {
                                        Some(prefix.trim().to_string())
                                    };
                                    match br.kv_list(&cl.plugin_id, opt_prefix).await {
                                        Ok(entries) => bridge_ok(&entries),
                                        Err(e) => bridge_err("KV_ERROR", format!("{e:#}")),
                                    }
                                }
                            })),
                        )
                        .catch(&ctx)
                        .map_err(|e| anyhow!("binding __host_kv_list: {e}"))?;
                }

                // 7. ctx.events.emit
                {
                    let br = Arc::clone(&bridge);
                    let cl = Arc::clone(&caller);
                    let gr = Arc::clone(&grants);
                    globals
                        .set(
                            "__host_events_emit",
                            rquickjs::function::Func::from(Async(move |payload_json: String| {
                                let br = Arc::clone(&br);
                                let cl = Arc::clone(&cl);
                                let gr = Arc::clone(&gr);
                                async move {
                                    if !gr.contains("events.emit") {
                                        return bridge_err(
                                            "CAPABILITY_DENIED",
                                            format!(
                                                "plugin `{}` lacks grant `events.emit`",
                                                cl.plugin_id
                                            ),
                                        );
                                    }
                                    let parsed: Value = match serde_json::from_str(&payload_json) {
                                        Ok(v) => v,
                                        Err(e) => {
                                            return bridge_err(
                                                "INVALID_EVENT_PAYLOAD",
                                                format!("{e}"),
                                            );
                                        }
                                    };
                                    let raw_topic = parsed
                                        .get("topic")
                                        .and_then(Value::as_str)
                                        .unwrap_or_default();
                                    let topic = match validate_event_topic(raw_topic) {
                                        Ok(t) => t,
                                        Err(e) => {
                                            return bridge_err(
                                                "INVALID_EVENT_TOPIC",
                                                format!("{e:#}"),
                                            );
                                        }
                                    };
                                    let payload =
                                        parsed.get("payload").cloned().unwrap_or(Value::Null);
                                    match br.events_emit(&cl.plugin_id, topic.clone(), payload).await
                                    {
                                        Ok(()) => bridge_ok(&json!({ "emitted": true, "topic": topic })),
                                        Err(e) => bridge_err("EVENTS_ERROR", format!("{e:#}")),
                                    }
                                }
                            })),
                        )
                        .catch(&ctx)
                        .map_err(|e| anyhow!("binding __host_events_emit: {e}"))?;
                }

                // 8. ctx.repo.read
                {
                    let br = Arc::clone(&bridge);
                    let cl = Arc::clone(&caller);
                    let gr = Arc::clone(&grants);
                    globals
                        .set(
                            "__host_repo_read",
                            rquickjs::function::Func::from(Async(move |rel_path: String| {
                                let br = Arc::clone(&br);
                                let cl = Arc::clone(&cl);
                                let gr = Arc::clone(&gr);
                                async move {
                                    if !gr.contains("repo.read") {
                                        return bridge_err(
                                            "CAPABILITY_DENIED",
                                            format!(
                                                "plugin `{}` lacks host grant `repo.read`",
                                                cl.plugin_id
                                            ),
                                        );
                                    }
                                    let safe_path = match validate_repo_rel_path(&rel_path) {
                                        Ok(p) => p,
                                        Err(e) => {
                                            return bridge_err(
                                                "REPO_READ_DENIED",
                                                format!("{e:#}"),
                                            );
                                        }
                                    };
                                    match br.repo_read(&cl, safe_path).await {
                                        Ok(contents) => bridge_ok(&contents),
                                        Err(e) => bridge_err("REPO_READ_ERROR", format!("{e:#}")),
                                    }
                                }
                            })),
                        )
                        .catch(&ctx)
                        .map_err(|e| anyhow!("binding __host_repo_read: {e}"))?;
                }

                // 9. ctx.arca.request — strictly capability-gated AND disabled outside Arca
                {
                    let br = Arc::clone(&bridge);
                    let cl = Arc::clone(&caller);
                    let gr = Arc::clone(&grants);
                    globals
                        .set(
                            "__host_arca_request",
                            rquickjs::function::Func::from(Async(move |payload_json: String| {
                                let br = Arc::clone(&br);
                                let cl = Arc::clone(&cl);
                                let gr = Arc::clone(&gr);
                                async move {
                                    if !arca_available {
                                        return bridge_err(
                                            "ARCA_UNAVAILABLE",
                                            "ctx.arca.request is disabled outside an Arca environment",
                                        );
                                    }
                                    if !gr.contains("arca.request") {
                                        return bridge_err(
                                            "CAPABILITY_DENIED",
                                            format!(
                                                "plugin `{}` lacks host grant `arca.request`",
                                                cl.plugin_id
                                            ),
                                        );
                                    }
                                    let req: ArcaRequestSpec =
                                        match serde_json::from_str(&payload_json) {
                                            Ok(r) => r,
                                            Err(e) => {
                                                return bridge_err(
                                                    "INVALID_ARCA_REQUEST",
                                                    format!("malformed ctx.arca.request: {e}"),
                                                );
                                            }
                                        };
                                    if !req.path.starts_with('/') || req.path.contains("..") {
                                        return bridge_err(
                                            "INVALID_ARCA_REQUEST",
                                            "ctx.arca.request path must start with `/` and contain no `..`",
                                        );
                                    }
                                    match br.arca_request(&cl, req).await {
                                        Ok(resp) => bridge_ok(&resp),
                                        Err(e) => bridge_err("ARCA_ERROR", format!("{e:#}")),
                                    }
                                }
                            })),
                        )
                        .catch(&ctx)
                        .map_err(|e| anyhow!("binding __host_arca_request: {e}"))?;
                }

                // 10. ctx.http (preserved egress guard + blind secret injection)
                {
                    let tr_opt = http_transport.clone();
                    let meta_opt = effective_http_meta.clone();
                    let cl = Arc::clone(&caller);
                    globals
                        .set(
                            "__host_http_json",
                            rquickjs::function::Func::from(Async(move |payload_json: String| {
                                let tr_opt = tr_opt.clone();
                                let meta_opt = meta_opt.clone();
                                let cl = Arc::clone(&cl);
                                async move {
                                    let (Some(tr), Some(meta)) = (tr_opt, meta_opt) else {
                                        return serde_json::to_string(&json!({
                                            "ok": false,
                                            "code": "CAPABILITY_DENIED",
                                            "message": format!("plugin `{}` has no HTTP egress capability configured", cl.plugin_id),
                                        }))
                                        .unwrap_or_default();
                                    };
                                    let spec: HttpRequestSpec =
                                        match serde_json::from_str(&payload_json) {
                                            Ok(s) => s,
                                            Err(e) => {
                                                return serde_json::to_string(&json!({
                                                    "ok": false,
                                                    "code": "INVALID_HTTP_REQUEST",
                                                    "message": format!("malformed ctx.http request: {e}"),
                                                }))
                                                .unwrap_or_default();
                                            }
                                        };
                                    match tr.execute(&spec, &meta).await {
                                        Ok(resp) => serde_json::to_string(&json!({
                                            "ok": true,
                                            "response": resp,
                                        }))
                                        .unwrap_or_default(),
                                        Err(err) => {
                                            let msg = format!("{err:#}");
                                            let code = if msg.contains("SHADOW_NETWORK_WRITE_BLOCKED")
                                            {
                                                "SHADOW_NETWORK_WRITE_BLOCKED"
                                            } else if msg.contains("capability violation") {
                                                "CAPABILITY_VIOLATION"
                                            } else if msg.contains("egress denied") {
                                                "EGRESS_DENIED"
                                            } else {
                                                "HTTP_TRANSPORT_ERROR"
                                            };
                                            serde_json::to_string(&json!({
                                                "ok": false,
                                                "code": code,
                                                "message": msg,
                                            }))
                                            .unwrap_or_default()
                                        }
                                    }
                                }
                            })),
                        )
                        .catch(&ctx)
                        .map_err(|e| anyhow!("binding __host_http_json: {e}"))?;
                }

                ctx.eval::<(), _>(MERGED_ABI_PRELUDE_JS)
                    .catch(&ctx)
                    .map_err(|e| anyhow!("evaluating merged ABI prelude: {e}"))?;

                ctx.eval::<(), _>("try { delete globalThis.eval; } catch {}")
                    .catch(&ctx)
                    .map_err(|e| anyhow!("hardening QuickJS globals: {e}"))?;

                let factory_source = if is_modern {
                    format!(
                        "(function(Function, globalThis, process, require, fetch) {{\n'use strict';\n{runnable}\nreturn __tool_default;\n}})"
                    )
                } else {
                    format!(
                        "(function(Function, globalThis, process, require, fetch) {{\n'use strict';\nreturn async function(args, ctx, agent, parallel, pipeline, phase, log) {{\n{runnable}\n}};\n}})"
                    )
                };

                let factory_fn: Function = ctx
                    .eval(factory_source)
                    .catch(&ctx)
                    .map_err(|e| anyhow!("compiling JS module: {e}"))?;

                globals
                    .set("__alex_factory", factory_fn)
                    .catch(&ctx)
                    .map_err(|e| anyhow!("storing __alex_factory: {e}"))?;
                globals
                    .set("__alex_args_json", args_json)
                    .catch(&ctx)
                    .map_err(|e| anyhow!("storing __alex_args_json: {e}"))?;
                globals
                    .set("__alex_secrets_json", secrets_json)
                    .catch(&ctx)
                    .map_err(|e| anyhow!("storing __alex_secrets_json: {e}"))?;
                globals
                    .set("__alex_host_ctx_json", host_ctx_json)
                    .catch(&ctx)
                    .map_err(|e| anyhow!("storing __alex_host_ctx_json: {e}"))?;
                globals
                    .set("__alex_abi_version", ALEX_JS_ABI_V1.to_string())
                    .catch(&ctx)
                    .map_err(|e| anyhow!("storing __alex_abi_version: {e}"))?;
                globals
                    .set("__alex_plugin_id", plugin_id_for_js)
                    .catch(&ctx)
                    .map_err(|e| anyhow!("storing __alex_plugin_id: {e}"))?;
                globals
                    .set("__alex_is_modern", is_modern)
                    .catch(&ctx)
                    .map_err(|e| anyhow!("storing __alex_is_modern: {e}"))?;

                let promise: Promise = ctx
                    .eval(
                        r#"
                        (async () => {
                          try {
                            const runFn = __alex_factory(undefined, undefined, undefined, undefined, undefined);
                            if (typeof runFn !== 'function') {
                              return JSON.stringify({
                                status: 'failed',
                                code: 'INVALID_MODULE_EXPORT',
                                message: 'default export must be an async function(args, ctx)'
                              });
                            }
                            const args = __deepFreeze(JSON.parse(__alex_args_json));
                            const ctxObj = __makeMergedCtx(
                              __alex_abi_version,
                              __alex_plugin_id,
                              JSON.parse(__alex_secrets_json),
                              JSON.parse(__alex_host_ctx_json)
                            );
                            const isModern = Boolean(__alex_is_modern);
                            try {
                              delete globalThis.__alex_factory;
                              delete globalThis.__alex_args_json;
                              delete globalThis.__alex_secrets_json;
                              delete globalThis.__alex_host_ctx_json;
                              delete globalThis.__alex_abi_version;
                              delete globalThis.__alex_plugin_id;
                              delete globalThis.__alex_is_modern;
                            } catch {}
                            let out;
                            if (isModern) {
                              out = await runFn(args, ctxObj);
                            } else {
                              const shims = __makeLegacyShims(ctxObj);
                              out = await runFn(
                                args,
                                ctxObj,
                                shims.agent,
                                shims.parallel,
                                shims.pipeline,
                                shims.phase,
                                shims.log
                              );
                            }
                            return JSON.stringify({
                              status: 'ok',
                              output: out === undefined ? null : out
                            });
                          } catch (err) {
                            if (err && err.name === '__AlexToolFail') {
                              return JSON.stringify({
                                status: 'failed',
                                code: err.code || 'TOOL_FAILED',
                                message: err.toolMessage || err.message || ''
                              });
                            }
                            return JSON.stringify({
                              status: 'failed',
                              code: 'UNHANDLED_JS_EXCEPTION',
                              message: String(err && err.message ? err.message : err)
                            });
                          }
                        })()
                        "#,
                    )
                    .catch(&ctx)
                    .map_err(|e| anyhow!("starting merged JS execution: {e}"))?;

                let json_str: String = promise
                    .into_future()
                    .await
                    .catch(&ctx)
                    .map_err(|e| anyhow!("merged JS promise failed: {e}"))?;
                Ok::<String, anyhow::Error>(json_str)
            })
            .await
        {
            Ok(inner) => inner,
            Err(job_err) => Err(anyhow!("QuickJS async job error: {job_err}")),
        };

        let ticks_used = cpu_ticks.load(Ordering::Relaxed);
        if cpu_exceeded.load(Ordering::SeqCst) {
            return Ok(JsExecutionReport {
                outcome: ToolExecutionOutcome::Failed {
                    code: "JS_CPU_BUDGET_EXCEEDED".into(),
                    message: format!(
                        "JS active CPU budget exceeded ({ticks_used} > {max_cpu_ticks} ticks)"
                    ),
                },
                cpu_ticks_used: ticks_used,
                mode,
            });
        }

        let envelope = raw_envelope?;
        let outcome: ToolExecutionOutcome = serde_json::from_str(&envelope)
            .with_context(|| format!("parsing merged JS execution envelope: {envelope}"))?;
        Ok(JsExecutionReport {
            outcome,
            cpu_ticks_used: ticks_used,
            mode,
        })
    };

    match tokio::time::timeout(budget.wall_ttl, exec_fut).await {
        Ok(res) => res,
        Err(_) => Ok(JsExecutionReport {
            outcome: ToolExecutionOutcome::Failed {
                code: "WORKFLOW_TTL_EXCEEDED".into(),
                message: format!(
                    "plugin `{}` exceeded wall-clock TTL ({}ms)",
                    config.plugin_id,
                    budget.wall_ttl.as_millis()
                ),
            },
            cpu_ticks_used: cpu_ticks_outer.load(Ordering::Relaxed),
            mode,
        }),
    }
}

/// Recorded event emitted via `ctx.events.emit(topic, payload)`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EmittedEvent {
    pub plugin_id: String,
    pub topic: String,
    pub payload: Value,
}

type MockTaskHandler = Arc<
    dyn Fn(PluginCallContext, TaskSpawnRequest, String) -> BoxFuture<'static, Result<TaskRunResult>>
        + Send
        + Sync,
>;

type MockArcaHandler = Arc<
    dyn Fn(PluginCallContext, ArcaRequestSpec) -> BoxFuture<'static, Result<ArcaResponseData>>
        + Send
        + Sync,
>;

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// In-memory [`JsHostBridge`] implementation for fast deterministic unit tests and local
/// plugin ingress harnesses.
///
/// Enforces:
/// - Strict `(plugin_id, key)` KV namespace isolation
/// - `(parent_task_id, key)` spawn idempotency (re-spawning an existing key returns the same task!)
/// - Revision-pinned in-memory `repo/` file reads
/// - Captured events and customizable async task & Arca handlers
pub struct MockJsHostBridge {
    next_task_seq: AtomicU64,
    kv: Mutex<BTreeMap<(String, String), Value>>,
    tasks: Mutex<BTreeMap<String, TaskRecord>>,
    idempotency: Mutex<BTreeMap<(String, String), String>>,
    events: Mutex<Vec<EmittedEvent>>,
    repo_files: Mutex<BTreeMap<String, String>>,
    task_handler: Mutex<Option<MockTaskHandler>>,
    arca_handler: Mutex<Option<MockArcaHandler>>,
}

impl Default for MockJsHostBridge {
    fn default() -> Self {
        Self::new()
    }
}

impl MockJsHostBridge {
    pub fn new() -> Self {
        Self {
            next_task_seq: AtomicU64::new(1),
            kv: Mutex::new(BTreeMap::new()),
            tasks: Mutex::new(BTreeMap::new()),
            idempotency: Mutex::new(BTreeMap::new()),
            events: Mutex::new(Vec::new()),
            repo_files: Mutex::new(BTreeMap::new()),
            task_handler: Mutex::new(None),
            arca_handler: Mutex::new(None),
        }
    }

    pub fn with_repo_file(self, rel_path: impl Into<String>, content: impl Into<String>) -> Self {
        self.repo_files
            .lock()
            .unwrap()
            .insert(rel_path.into(), content.into());
        self
    }

    pub fn set_repo_file(&self, rel_path: impl Into<String>, content: impl Into<String>) {
        self.repo_files
            .lock()
            .unwrap()
            .insert(rel_path.into(), content.into());
    }

    pub fn set_task_handler<F>(&self, handler: F)
    where
        F: Fn(PluginCallContext, TaskSpawnRequest, String) -> BoxFuture<'static, Result<TaskRunResult>>
            + Send
            + Sync
            + 'static,
    {
        *self.task_handler.lock().unwrap() = Some(Arc::new(handler));
    }

    pub fn set_arca_handler<F>(&self, handler: F)
    where
        F: Fn(PluginCallContext, ArcaRequestSpec) -> BoxFuture<'static, Result<ArcaResponseData>>
            + Send
            + Sync
            + 'static,
    {
        *self.arca_handler.lock().unwrap() = Some(Arc::new(handler));
    }

    pub fn emitted_events(&self) -> Vec<EmittedEvent> {
        self.events.lock().unwrap().clone()
    }

    pub fn kv_snapshot(&self, plugin_id: &str) -> BTreeMap<String, Value> {
        self.kv
            .lock()
            .unwrap()
            .iter()
            .filter(|((pid, _), _)| pid == plugin_id)
            .map(|((_, k), v)| (k.clone(), v.clone()))
            .collect()
    }

    pub fn tasks_snapshot(&self) -> Vec<TaskRecord> {
        self.tasks.lock().unwrap().values().cloned().collect()
    }
}

impl JsHostBridge for MockJsHostBridge {
    fn task_spawn<'a>(
        &'a self,
        caller: &'a PluginCallContext,
        req: TaskSpawnRequest,
    ) -> BoxFuture<'a, Result<TaskRunResult>> {
        Box::pin(async move {
            let parent_key = caller
                .parent_task_id
                .clone()
                .unwrap_or_else(|| format!("plugin:{}", caller.plugin_id));
            if let Some(ref idem_key) = req.key {
                let existing_id = self
                    .idempotency
                    .lock()
                    .unwrap()
                    .get(&(parent_key.clone(), idem_key.clone()))
                    .cloned();
                if let Some(id) = existing_id
                    && let Some(rec) = self.tasks.lock().unwrap().get(&id).cloned()
                    && let Some(receipt) = rec.receipt
                {
                    return Ok(TaskRunResult {
                        id: rec.id,
                        exit: receipt.exit,
                        receipt,
                    });
                }
            }

            let seq = self.next_task_seq.fetch_add(1, Ordering::SeqCst);
            let task_id = format!("task-{seq:04}");
            let executor = req.executor.clone().unwrap_or_else(|| "llm".to_string());
            let isolation = req.isolation.clone().unwrap_or_else(|| "shared".to_string());
            let workspace = req
                .workspace
                .clone()
                .unwrap_or_else(|| "identity".to_string());

            let initial_record = TaskRecord {
                id: task_id.clone(),
                parent_task_id: caller.parent_task_id.clone(),
                key: req.key.clone(),
                executor: executor.clone(),
                isolation: isolation.clone(),
                workspace: workspace.clone(),
                on_parent_exit: req.on_parent_exit,
                state: TaskPhysicalState::Running,
                exit: None,
                receipt: None,
                metadata: json!({ "pluginId": caller.plugin_id }),
            };
            self.tasks
                .lock()
                .unwrap()
                .insert(task_id.clone(), initial_record);
            if let Some(ref idem_key) = req.key {
                self.idempotency
                    .lock()
                    .unwrap()
                    .insert((parent_key, idem_key.clone()), task_id.clone());
            }

            let custom = self.task_handler.lock().unwrap().clone();
            let result = if let Some(handler) = custom {
                handler(caller.clone(), req, task_id.clone()).await?
            } else {
                let ts = now_unix_ms();
                let receipt = TaskReceipt {
                    id: task_id.clone(),
                    key: req.key.clone(),
                    executor,
                    isolation,
                    workspace,
                    exit: TaskExitReason::Ok,
                    started_at_ms: ts,
                    finished_at_ms: ts,
                    duration_ms: 0,
                    output: json!({ "echo": req.input }),
                    error: None,
                    commit_before: caller.revision.clone(),
                    commit_after: caller.revision.clone(),
                    human_intervened: false,
                };
                TaskRunResult {
                    id: task_id.clone(),
                    exit: TaskExitReason::Ok,
                    receipt,
                }
            };

            if let Some(rec) = self.tasks.lock().unwrap().get_mut(&task_id) {
                rec.state = TaskPhysicalState::Terminal;
                rec.exit = Some(result.exit);
                rec.receipt = Some(result.receipt.clone());
            }

            Ok(result)
        })
    }

    fn task_wait<'a>(
        &'a self,
        _caller: &'a PluginCallContext,
        task_id: String,
    ) -> BoxFuture<'a, Result<TaskRunResult>> {
        Box::pin(async move {
            let rec = self
                .tasks
                .lock()
                .unwrap()
                .get(&task_id)
                .cloned()
                .ok_or_else(|| anyhow!("task `{task_id}` not found"))?;
            let receipt = rec
                .receipt
                .ok_or_else(|| anyhow!("task `{task_id}` has no terminal receipt yet"))?;
            Ok(TaskRunResult {
                id: rec.id,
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
        Box::pin(async move { Ok(self.tasks.lock().unwrap().get(&task_id).cloned()) })
    }

    fn task_list<'a>(
        &'a self,
        _caller: &'a PluginCallContext,
        filter: TaskListFilter,
    ) -> BoxFuture<'a, Result<Vec<TaskRecord>>> {
        Box::pin(async move {
            let tasks = self.tasks.lock().unwrap();
            let mut out: Vec<TaskRecord> = tasks
                .values()
                .filter(|t| filter.state.is_none_or(|s| t.state == s))
                .filter(|t| {
                    filter
                        .parent_task_id
                        .as_deref()
                        .is_none_or(|p| t.parent_task_id.as_deref() == Some(p))
                })
                .filter(|t| {
                    filter.key_prefix.as_deref().is_none_or(|pfx| {
                        t.key.as_deref().is_some_and(|k| k.starts_with(pfx))
                    })
                })
                .filter(|t| {
                    filter
                        .executor
                        .as_deref()
                        .is_none_or(|ex| t.executor == ex)
                })
                .cloned()
                .collect();
            if let Some(lim) = filter.limit {
                out.truncate(lim);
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
            let mut tasks = self.tasks.lock().unwrap();
            let Some(rec) = tasks.get_mut(&task_id) else {
                bail!("task `{task_id}` not found");
            };
            let cancelled = rec.state != TaskPhysicalState::Terminal;
            if cancelled {
                rec.state = TaskPhysicalState::Terminal;
                rec.exit = Some(TaskExitReason::Cancelled);
            }
            Ok(TaskCancelResult {
                id: task_id,
                cancelled,
                state: rec.state,
            })
        })
    }

    fn kv_get<'a>(
        &'a self,
        plugin_id: &'a str,
        key: String,
    ) -> BoxFuture<'a, Result<Option<Value>>> {
        Box::pin(async move {
            Ok(self
                .kv
                .lock()
                .unwrap()
                .get(&(plugin_id.to_string(), key))
                .cloned())
        })
    }

    fn kv_set<'a>(
        &'a self,
        plugin_id: &'a str,
        key: String,
        value: Value,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            self.kv
                .lock()
                .unwrap()
                .insert((plugin_id.to_string(), key), value);
            Ok(())
        })
    }

    fn kv_delete<'a>(&'a self, plugin_id: &'a str, key: String) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move {
            Ok(self
                .kv
                .lock()
                .unwrap()
                .remove(&(plugin_id.to_string(), key))
                .is_some())
        })
    }

    fn kv_list<'a>(
        &'a self,
        plugin_id: &'a str,
        prefix: Option<String>,
    ) -> BoxFuture<'a, Result<Vec<KvEntry>>> {
        Box::pin(async move {
            let kv = self.kv.lock().unwrap();
            let out = kv
                .iter()
                .filter(|((pid, k), _)| {
                    pid == plugin_id
                        && prefix
                            .as_deref()
                            .is_none_or(|p| k.starts_with(p))
                })
                .map(|((_, k), v)| KvEntry {
                    key: k.clone(),
                    value: v.clone(),
                })
                .collect();
            Ok(out)
        })
    }

    fn events_emit<'a>(
        &'a self,
        plugin_id: &'a str,
        topic: String,
        payload: Value,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            self.events.lock().unwrap().push(EmittedEvent {
                plugin_id: plugin_id.to_string(),
                topic,
                payload,
            });
            Ok(())
        })
    }

    fn repo_read<'a>(
        &'a self,
        _caller: &'a PluginCallContext,
        rel_path: String,
    ) -> BoxFuture<'a, Result<String>> {
        Box::pin(async move {
            self.repo_files
                .lock()
                .unwrap()
                .get(&rel_path)
                .cloned()
                .ok_or_else(|| anyhow!("repo file `{rel_path}` not found"))
        })
    }

    fn arca_request<'a>(
        &'a self,
        caller: &'a PluginCallContext,
        req: ArcaRequestSpec,
    ) -> BoxFuture<'a, Result<ArcaResponseData>> {
        Box::pin(async move {
            let custom = self.arca_handler.lock().unwrap().clone();
            if let Some(handler) = custom {
                handler(caller.clone(), req).await
            } else {
                Ok(ArcaResponseData {
                    ok: true,
                    status: 200,
                    body: json!({ "method": req.method, "path": req.path, "echo": req.body }),
                    text: String::new(),
                })
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    use crate::contract::FixtureEntry;
    use crate::transport::{FixtureTransport, SecretResolver};

    fn full_workflow_config(plugin_id: &str) -> JsExecutionConfig {
        let mut cfg = JsExecutionConfig::for_plugin(plugin_id);
        cfg.granted_capabilities.insert("task.spawn".into());
        cfg.granted_capabilities.insert("repo.read".into());
        cfg
    }

    #[tokio::test]
    async fn promise_all_5_way_bakeoff_fanout_and_idempotent_keys() {
        let bridge = Arc::new(MockJsHostBridge::new().with_repo_file("SOUL.md", "I am Alex."));
        let active_now = Arc::new(AtomicUsize::new(0));
        let max_concurrent = Arc::new(AtomicUsize::new(0));
        let spawn_invocations = Arc::new(AtomicUsize::new(0));

        let active_cb = Arc::clone(&active_now);
        let max_cb = Arc::clone(&max_concurrent);
        let count_cb = Arc::clone(&spawn_invocations);

        bridge.set_task_handler(move |_caller, req, task_id| {
            let active_cb = Arc::clone(&active_cb);
            let max_cb = Arc::clone(&max_cb);
            let count_cb = Arc::clone(&count_cb);
            Box::pin(async move {
                count_cb.fetch_add(1, Ordering::SeqCst);
                let now_in = active_cb.fetch_add(1, Ordering::SeqCst) + 1;
                max_cb.fetch_max(now_in, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(40)).await;
                active_cb.fetch_sub(1, Ordering::SeqCst);

                let attempt = req
                    .input
                    .get("attempt")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let exit = if attempt == 3 {
                    TaskExitReason::Failed
                } else {
                    TaskExitReason::Ok
                };
                let score = if attempt == 4 { 99 } else { attempt * 10 };
                let receipt = TaskReceipt {
                    id: task_id.clone(),
                    key: req.key.clone(),
                    executor: req.executor.unwrap_or_else(|| "pty".into()),
                    isolation: req.isolation.unwrap_or_else(|| "sandbox".into()),
                    workspace: req.workspace.unwrap_or_else(|| "project:demo".into()),
                    exit,
                    started_at_ms: 100,
                    finished_at_ms: 140,
                    duration_ms: 40,
                    output: json!({ "attempt": attempt, "score": score }),
                    error: if exit == TaskExitReason::Failed {
                        Some("unit tests failed".into())
                    } else {
                        None
                    },
                    commit_before: Some("abc123".into()),
                    commit_after: Some(format!("def{attempt}")),
                    human_intervened: false,
                };
                Ok(TaskRunResult {
                    id: task_id,
                    exit,
                    receipt,
                })
            })
        });

        let script = r#"
export const meta = {
  name: "bakeoff",
  description: "5-way parallel bake-off",
};

export default async function run(args, ctx) {
  if (ctx.abi !== 'alex.js.abi.v1') {
    ctx.fail('BAD_ABI', ctx.abi);
  }
  const soul = await ctx.repo.read('SOUL.md');
  const attempts = [1, 2, 3, 4, 5];
  const results = await Promise.all(
    attempts.map((n) =>
      ctx.task.spawn({
        key: `bakeoff-attempt-${n}`,
        executor: 'pty',
        isolation: 'sandbox',
        workspace: 'project:demo',
        input: { attempt: n, goal: args.goal },
        onParentExit: 'cancel',
      })
    )
  );
  // Idempotent replay check: re-spawning attempt 4 with the same key returns the exact same task ID!
  const replay4 = await ctx.task.spawn({
    key: 'bakeoff-attempt-4',
    executor: 'pty',
    isolation: 'sandbox',
    workspace: 'project:demo',
    input: { attempt: 4, goal: args.goal },
  });
  const okResults = results.filter((r) => r.exit === 'ok');
  const failedResults = results.filter((r) => r.exit === 'failed');
  const winner = okResults.sort((a, b) => b.receipt.output.score - a.receipt.output.score)[0];
  await ctx.kv.set('last_winner', { id: winner.id, score: winner.receipt.output.score });
  await ctx.events.emit('bakeoff.completed', { winnerId: winner.id, failedCount: failedResults.length });
  const listed = await ctx.task.list({ keyPrefix: 'bakeoff-attempt-' });
  return {
    abi: ctx.abi,
    soul,
    total: results.length,
    okCount: okResults.length,
    failedCount: failedResults.length,
    winnerId: winner.id,
    winnerScore: winner.receipt.output.score,
    idempotentSameId: replay4.id === winner.id,
    listedCount: listed.length,
  };
}
"#;

        let mut cfg = full_workflow_config("bakeoff");
        cfg.parent_task_id = Some("parent-bakeoff-1".into());
        let report = execute_merged_js(
            script,
            json!({ "goal": "fix parser" }),
            &cfg,
            Arc::clone(&bridge) as Arc<dyn JsHostBridge>,
            None,
        )
        .await
        .unwrap();

        assert_eq!(report.mode, JsScriptMode::ModernExportDefault);
        match report.outcome {
            ToolExecutionOutcome::Ok { output } => {
                assert_eq!(output["abi"], ALEX_JS_ABI_V1);
                assert_eq!(output["soul"], "I am Alex.");
                assert_eq!(output["total"], 5);
                assert_eq!(output["okCount"], 4);
                assert_eq!(output["failedCount"], 1);
                assert_eq!(output["winnerScore"], 99);
                assert_eq!(output["idempotentSameId"], true);
                assert_eq!(output["listedCount"], 5);
            }
            other => panic!("expected Ok outcome, got: {other:?}"),
        }
        assert!(
            max_concurrent.load(Ordering::SeqCst) >= 3,
            "expected true concurrent Promise.all fan-out, max_concurrent={}",
            max_concurrent.load(Ordering::SeqCst)
        );
        assert_eq!(
            spawn_invocations.load(Ordering::SeqCst),
            5,
            "6th call with duplicate key must deduplicate without re-spawning"
        );
        assert_eq!(bridge.emitted_events().len(), 1);
        assert_eq!(bridge.emitted_events()[0].topic, "bakeoff.completed");
        assert!(bridge.kv_snapshot("bakeoff").contains_key("last_winner"));
    }

    #[tokio::test]
    async fn dogfood_fix_loop_retries_until_green_and_persists_state() {
        let bridge = Arc::new(MockJsHostBridge::new());
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_cb = Arc::clone(&attempts);

        bridge.set_task_handler(move |_caller, req, task_id| {
            let attempts_cb = Arc::clone(&attempts_cb);
            Box::pin(async move {
                let n = attempts_cb.fetch_add(1, Ordering::SeqCst) + 1;
                let passed = n >= 3;
                let exit = if passed {
                    TaskExitReason::Ok
                } else {
                    TaskExitReason::Failed
                };
                Ok(TaskRunResult {
                    id: task_id.clone(),
                    exit,
                    receipt: TaskReceipt {
                        id: task_id,
                        key: req.key,
                        executor: req.executor.unwrap_or_else(|| "llm".into()),
                        isolation: "sandbox".into(),
                        workspace: "project:alex".into(),
                        exit,
                        started_at_ms: 1,
                        finished_at_ms: 2,
                        duration_ms: 1,
                        output: json!({ "iteration": n, "testsPassed": passed }),
                        error: if passed {
                            None
                        } else {
                            Some(format!("failing test on iter {n}"))
                        },
                        commit_before: None,
                        commit_after: None,
                        human_intervened: false,
                    },
                })
            })
        });

        let script = r#"
export default async function run(args, ctx) {
  let lastReceipt = null;
  for (let i = 1; i <= args.maxIters; i++) {
    const res = await ctx.task.spawn({
      key: `dogfood-iter-${i}`,
      executor: 'llm',
      isolation: 'sandbox',
      workspace: 'project:alex',
      input: { iter: i, prevError: lastReceipt ? lastReceipt.error : null },
    });
    lastReceipt = res.receipt;
    await ctx.kv.set(`iter:${i}`, { exit: res.exit, error: res.receipt.error });
    if (res.exit === 'ok') {
      await ctx.events.emit('dogfood.green', { iterations: i });
      return { green: true, iterations: i, taskId: res.id };
    }
  }
  return { green: false, iterations: args.maxIters };
}
"#;

        let cfg = full_workflow_config("dogfood");
        let report = execute_merged_js(
            script,
            json!({ "maxIters": 5 }),
            &cfg,
            Arc::clone(&bridge) as Arc<dyn JsHostBridge>,
            None,
        )
        .await
        .unwrap();

        match report.outcome {
            ToolExecutionOutcome::Ok { output } => {
                assert_eq!(output["green"], true);
                assert_eq!(output["iterations"], 3);
            }
            other => panic!("expected green fix loop, got {other:?}"),
        }
        assert_eq!(bridge.kv_snapshot("dogfood").len(), 3);
        assert_eq!(bridge.emitted_events().len(), 1);
    }

    #[tokio::test]
    async fn cpu_budget_aborts_spin_loop_without_killing_long_async_await() {
        let bridge = Arc::new(MockJsHostBridge::new());
        bridge.set_task_handler(|_caller, req, task_id| {
            Box::pin(async move {
                // Sleep 250ms while JS is parked awaiting this child task!
                tokio::time::sleep(Duration::from_millis(250)).await;
                Ok(TaskRunResult {
                    id: task_id.clone(),
                    exit: TaskExitReason::Ok,
                    receipt: TaskReceipt {
                        id: task_id,
                        key: req.key,
                        executor: "pty".into(),
                        isolation: "sandbox".into(),
                        workspace: "scratch".into(),
                        exit: TaskExitReason::Ok,
                        started_at_ms: 0,
                        finished_at_ms: 250,
                        duration_ms: 250,
                        output: json!({ "done": true }),
                        error: None,
                        commit_before: None,
                        commit_after: None,
                        human_intervened: false,
                    },
                })
            })
        });

        // 1. Tight CPU budget (20 ticks) + generous wall TTL (30s):
        //    legitimate async wait (250ms) MUST succeed!
        let mut cfg = full_workflow_config("cpu-test");
        cfg.budget.max_cpu_ticks = 20;
        cfg.budget.wall_ttl = Duration::from_secs(30);

        let async_wait_script = r#"
export default async function run(args, ctx) {
  const res = await ctx.task.spawn({ key: 'slow-child', executor: 'pty' });
  return { waited: true, exit: res.exit, done: res.receipt.output.done };
}
"#;
        let ok_report = execute_merged_js(
            async_wait_script,
            json!({}),
            &cfg,
            Arc::clone(&bridge) as Arc<dyn JsHostBridge>,
            None,
        )
        .await
        .unwrap();
        assert!(
            matches!(ok_report.outcome, ToolExecutionOutcome::Ok { ref output } if output["waited"] == true),
            "legitimate async await must NOT be killed by tight JS CPU budget: {ok_report:?}"
        );

        // 2. Exact same config (20 ticks, 30s wall TTL):
        //    `while (true) {}` MUST abort promptly with JS_CPU_BUDGET_EXCEEDED well before 30s!
        let start = std::time::Instant::now();
        let spin_script = r#"
export default async function run() {
  while (true) {}
}
"#;
        let spin_report = execute_merged_js(
            spin_script,
            json!({}),
            &cfg,
            Arc::clone(&bridge) as Arc<dyn JsHostBridge>,
            None,
        )
        .await
        .unwrap();
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(5),
            "spin loop took too long ({elapsed:?}), should abort promptly via CPU ticks"
        );
        match spin_report.outcome {
            ToolExecutionOutcome::Failed { code, .. } => {
                assert_eq!(code, "JS_CPU_BUDGET_EXCEEDED");
            }
            other => panic!("expected JS_CPU_BUDGET_EXCEEDED, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn capability_enforcement_kv_isolation_arca_gate_and_no_env_secret_fallback() {
        let bridge = Arc::new(MockJsHostBridge::new().with_repo_file("SOUL.md", "secret soul"));

        // 1. Missing `task.spawn` grant fails closed with CAPABILITY_DENIED
        let cfg_no_grants = JsExecutionConfig::for_plugin("untrusted");
        let spawn_res = execute_merged_js(
            "export default async function(a, ctx) { return await ctx.task.spawn({ key: 'x' }); }",
            json!({}),
            &cfg_no_grants,
            Arc::clone(&bridge) as Arc<dyn JsHostBridge>,
            None,
        )
        .await
        .unwrap();
        assert!(matches!(
            spawn_res.outcome,
            ToolExecutionOutcome::Failed { ref code, .. } if code == "CAPABILITY_DENIED"
        ));

        // 2. `ctx.arca.request` outside Arca fails closed with ARCA_UNAVAILABLE even WITH grant!
        let mut cfg_arca_outside = JsExecutionConfig::for_plugin("arca-caller");
        cfg_arca_outside
            .granted_capabilities
            .insert("arca.request".into());
        cfg_arca_outside.arca_available = false;
        let arca_outside = execute_merged_js(
            "export default async function(a, ctx) { return await ctx.arca.request('GET', '/v1/status'); }",
            json!({}),
            &cfg_arca_outside,
            Arc::clone(&bridge) as Arc<dyn JsHostBridge>,
            None,
        )
        .await
        .unwrap();
        assert!(matches!(
            arca_outside.outcome,
            ToolExecutionOutcome::Failed { ref code, .. } if code == "ARCA_UNAVAILABLE"
        ));

        // 3. `ctx.arca.request` inside Arca WITHOUT grant fails closed with CAPABILITY_DENIED!
        let mut cfg_arca_no_grant = JsExecutionConfig::for_plugin("arca-caller");
        cfg_arca_no_grant.arca_available = true;
        let arca_denied = execute_merged_js(
            "export default async function(a, ctx) { return await ctx.arca.request('GET', '/v1/status'); }",
            json!({}),
            &cfg_arca_no_grant,
            Arc::clone(&bridge) as Arc<dyn JsHostBridge>,
            None,
        )
        .await
        .unwrap();
        assert!(matches!(
            arca_denied.outcome,
            ToolExecutionOutcome::Failed { ref code, .. } if code == "CAPABILITY_DENIED"
        ));

        // 4. `ctx.arca.request` inside Arca WITH grant succeeds!
        let mut cfg_arca_ok = JsExecutionConfig::for_plugin("arca-caller");
        cfg_arca_ok.arca_available = true;
        cfg_arca_ok
            .granted_capabilities
            .insert("arca.request".into());
        let arca_ok = execute_merged_js(
            "export default async function(a, ctx) { return await ctx.arca.request('GET', '/v1/status'); }",
            json!({}),
            &cfg_arca_ok,
            Arc::clone(&bridge) as Arc<dyn JsHostBridge>,
            None,
        )
        .await
        .unwrap();
        assert!(matches!(arca_ok.outcome, ToolExecutionOutcome::Ok { .. }));

        // 5. `ctx.kv` namespace isolation: plugin A writes key `item`, plugin B cannot read or list it!
        let cfg_a = JsExecutionConfig::for_plugin("plugin-a");
        let cfg_b = JsExecutionConfig::for_plugin("plugin-b");
        execute_merged_js(
            "export default async function(a, ctx) { await ctx.kv.set('secret_note', { v: 42 }); return true; }",
            json!({}),
            &cfg_a,
            Arc::clone(&bridge) as Arc<dyn JsHostBridge>,
            None,
        )
        .await
        .unwrap();
        let b_read = execute_merged_js(
            "export default async function(a, ctx) { return { got: await ctx.kv.get('secret_note'), list: await ctx.kv.list('') }; }",
            json!({}),
            &cfg_b,
            Arc::clone(&bridge) as Arc<dyn JsHostBridge>,
            None,
        )
        .await
        .unwrap();
        match b_read.outcome {
            ToolExecutionOutcome::Ok { output } => {
                assert!(output["got"].is_null(), "plugin-b must NOT see plugin-a's KV");
                assert_eq!(output["list"].as_array().unwrap().len(), 0);
            }
            other => panic!("unexpected: {other:?}"),
        }

        // 6. `ctx.repo.read` blocks path traversal (`../runtime/state.db` and `runtime/grants.json`)
        let cfg_repo = full_workflow_config("reader");
        for bad_path in ["../runtime/state.db", "runtime/grants.json", ".git/config", "/etc/passwd"] {
            let res = execute_merged_js(
                "export default async function(a, ctx) { return await ctx.repo.read(a.path); }",
                json!({ "path": bad_path }),
                &cfg_repo,
                Arc::clone(&bridge) as Arc<dyn JsHostBridge>,
                None,
            )
            .await
            .unwrap();
            assert!(
                matches!(res.outcome, ToolExecutionOutcome::Failed { ref code, .. } if code == "REPO_READ_DENIED"),
                "path `{bad_path}` must be denied, got {res:?}"
            );
        }

        // 7. Editable repo plugin: ambient env-secret fallback disabled AND ungranted secret rejected!
        let mut cfg_http = JsExecutionConfig::for_plugin("editable-plugin");
        cfg_http.editable_repo_plugin = true;
        cfg_http.http_meta = Some(ToolMeta {
            name: "editable_http".into(),
            description: "test".into(),
            parameters: json!({ "type": "object" }),
            egress_hosts: vec!["api.example.com".into()],
            secrets: vec!["AMBIENT_API_KEY".into()],
            http_write: false,
            allow_pii_unscrub: false,
        });
        let strict_resolver = SecretResolver::strict_no_env(std::path::PathBuf::from(
            "/nonexistent-alex-secrets-dir",
        ));
        assert!(!strict_resolver.allow_env_fallback);
        let tr = Arc::new(FixtureTransport::new(
            vec![FixtureEntry {
                method: "GET".into(),
                url: "https://api.example.com/ping".into(),
                status: 200,
                headers: BTreeMap::new(),
                json: Some(json!({ "ok": true })),
                text: None,
            }],
            strict_resolver,
        ));
        let ungranted_secret = execute_merged_js(
            "export default async function(a, ctx) { return ctx.secret('AMBIENT_API_KEY'); }",
            json!({}),
            &cfg_http,
            Arc::clone(&bridge) as Arc<dyn JsHostBridge>,
            Some(tr as Arc<dyn HttpTransport>),
        )
        .await
        .unwrap();
        assert!(matches!(
            ungranted_secret.outcome,
            ToolExecutionOutcome::Failed { ref code, .. } if code == "CAPABILITY_DENIED"
        ));
    }

    #[tokio::test]
    async fn legacy_top_level_workflow_shim_supports_agent_parallel_pipeline_phase_log() {
        let bridge = Arc::new(MockJsHostBridge::new());
        bridge.set_task_handler(|_caller, req, task_id| {
            Box::pin(async move {
                let prompt = req
                    .input
                    .get("prompt")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                Ok(TaskRunResult {
                    id: task_id.clone(),
                    exit: TaskExitReason::Ok,
                    receipt: TaskReceipt {
                        id: task_id,
                        key: req.key,
                        executor: "llm".into(),
                        isolation: "shared".into(),
                        workspace: "identity".into(),
                        exit: TaskExitReason::Ok,
                        started_at_ms: 1,
                        finished_at_ms: 2,
                        duration_ms: 1,
                        output: json!({ "reply": format!("handled:{prompt}") }),
                        error: None,
                        commit_before: None,
                        commit_after: None,
                        human_intervened: false,
                    },
                })
            })
        });

        let legacy_script = r#"
export const meta = {
  name: "legacy_demo",
  description: "Legacy top-level workflow",
};

phase("fanout");
log("starting legacy workflow");
const parts = await parallel([
  () => agent("alpha"),
  () => agent("beta"),
]);
const finalVal = await pipeline([
  (arr) => arr.map((x) => x.reply),
  (list) => ({ joined: list.join("+"), inputTag: args.tag }),
], parts);
return finalVal;
"#;

        let cfg = full_workflow_config("legacy_demo");
        let report = execute_merged_js(
            legacy_script,
            json!({ "tag": "v1" }),
            &cfg,
            Arc::clone(&bridge) as Arc<dyn JsHostBridge>,
            None,
        )
        .await
        .unwrap();

        assert_eq!(report.mode, JsScriptMode::LegacyWorkflow);
        match report.outcome {
            ToolExecutionOutcome::Ok { output } => {
                assert_eq!(output["joined"], "handled:alpha+handled:beta");
                assert_eq!(output["inputTag"], "v1");
            }
            other => panic!("expected legacy workflow Ok, got: {other:?}"),
        }
        let topics: Vec<String> = bridge
            .emitted_events()
            .into_iter()
            .map(|e| e.topic)
            .collect();
        assert!(topics.contains(&"workflow.phase".to_string()));
        assert!(topics.contains(&"workflow.log".to_string()));
    }
}
