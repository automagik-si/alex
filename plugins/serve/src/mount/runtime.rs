//! Production runtime wiring for `alex.mount.v1` / `alex.organ.rpc.v1`:
//! - [`ToolsJsExecutor`]: live QuickJS-NG (`alex-tools-js`) executor auto-wired in stock `alex-serve`
//! - [`spawn_worker_supervisor`]: generation-pinned periodic `worker.start` / `worker.tick` timer loops
//!   with owned & drained task sets on reload/shutdown
//! - [`StimulusSource`] + [`NatsJetStreamSource`] + [`spawn_stimulus_supervisor`]: durable JetStream
//!   stimulus pull consumer driving `MountRegistry::deliver_stimulus_for_generation` with strict
//!   ACK-after-dedup, explicit `UNSUB`, bounded frame reads, separate ACK socket, full JetStream
//!   status-frame filtering, and short + domain-qualified `$JS.ACK.*` parsing.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::Duration;

use alex_agentd::alex_llm::ToolDef;
use alex_harness::tools::ToolOutcome;
use alex_mount_abi::{
    EgressAuthorizeParams, EgressDecision, HostIdentity, LogicalRequest, LogicalResponse,
    NatsSubjectSpec,
};
use alex_tools_js::contract::{HostSessionContext, ToolMeta};
use alex_tools_js::runtime::{
    DEFAULT_TOOL_TIMEOUT_MS, ReloadReport, ToolExecutionOutcome, ToolRegistry,
    execute_tool_js_with_context,
};
use alex_tools_js::transport::{
    HttpRequestSpec, HttpResponseData, HttpTransport, LiveHttpTransport, SecretResolver,
    ShadowNetworkPolicy, TransportFuture,
};
use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::mount::broker::canonicalize_egress_request;
use crate::mount::registry::{JsToolExecutor, MountRegistry};

const SUPERVISOR_DRAIN_GRACE: Duration = Duration::from_secs(2);

/// Dynamic registry-backed [`HttpTransport`] used by stock `alex-serve`'s [`ToolsJsExecutor`].
///
/// For every JS `ctx.http(...)` call, takes a single [`MountRegistry`] snapshot and:
/// 1. Canonicalizes method/URL/body and enforces `meta.http_write`, `meta.egress_hosts`, and
///    [`ShadowNetworkPolicy::from_env_and_flags`].
/// 2. If an `EgressGuard` mount is active, calls `egress.authorize` BEFORE any local logical
///    dispatch, credential lookup, DNS resolution, or TLS dial (fail-closed on deny/error/timeout).
/// 3. If the destination host matches an active mounted logical destination, routes directly via
///    local `logical.handle` IPC (zero sockets, zero DNS).
/// 4. Otherwise delegates external HTTPS dispatch to `inner` (PQ TLS 1.3 [`LiveHttpTransport`]
///    with `redirects=off`, blind secret resolution, and response scrubbing).
pub struct RegistryDynamicHttpTransport {
    registry: Arc<MountRegistry>,
    shadow_policy: ShadowNetworkPolicy,
    inner: Arc<dyn HttpTransport>,
}

impl RegistryDynamicHttpTransport {
    pub fn new(registry: Arc<MountRegistry>) -> Result<Self> {
        let shadow_policy =
            ShadowNetworkPolicy::from_env_and_flags(registry.is_shadow_mode(), None, None)?;
        let inner: Arc<dyn HttpTransport> = Arc::new(LiveHttpTransport::new_with_options(
            SecretResolver::default(),
            false,
            shadow_policy.clone(),
        )?);
        Ok(Self {
            registry,
            shadow_policy,
            inner,
        })
    }

    pub fn with_inner(
        registry: Arc<MountRegistry>,
        shadow_policy: ShadowNetworkPolicy,
        inner: Arc<dyn HttpTransport>,
    ) -> Self {
        Self {
            registry,
            shadow_policy,
            inner,
        }
    }
}

impl HttpTransport for RegistryDynamicHttpTransport {
    fn execute<'a>(&'a self, req: &'a HttpRequestSpec, meta: &'a ToolMeta) -> TransportFuture<'a> {
        Box::pin(async move {
            let body_bytes = req
                .body
                .as_ref()
                .map(|b| serde_json::to_vec(b).unwrap_or_default());
            let canon =
                canonicalize_egress_request(&req.method, &req.url, body_bytes.as_deref())?;

            let is_read_only = matches!(canon.method.as_str(), "GET" | "HEAD");
            if !is_read_only && !meta.http_write {
                bail!(
                    "capability violation: tool `{}` attempted HTTP `{}` without `httpWrite: true`",
                    meta.name,
                    canon.method
                );
            }
            if !meta
                .egress_hosts
                .iter()
                .any(|h| h.eq_ignore_ascii_case(&canon.host))
            {
                bail!(
                    "EGRESS_DENIED: host `{}` is not in JS tool `{}` allowlist {:?}",
                    canon.host,
                    meta.name,
                    meta.egress_hosts
                );
            }

            let canon_req = HttpRequestSpec {
                method: canon.method.clone(),
                url: canon.canonical_url.clone(),
                headers: req.headers.clone(),
                body: req.body.clone(),
                timeout_ms: req.timeout_ms,
            };
            self.shadow_policy.check_request(&canon_req, &meta.name)?;

            // Pin ONE snapshot for both egress.authorize and logical destination dispatch so a
            // concurrent hot-swap cannot skew guard vs target mount!
            let snap = self.registry.snapshot();
            if let Some(guard_id) = snap.egress_guard_mount_id.as_deref() {
                let guard_entry = snap.mounts.get(guard_id).ok_or_else(|| {
                    anyhow!("EGRESS_DENIED: egress_guard mount `{guard_id}` missing")
                })?;
                if guard_entry.draining || !guard_entry.client.is_alive() {
                    bail!(
                        "EGRESS_DENIED: egress_guard mount `{guard_id}` is draining or unavailable"
                    );
                }
                let params = EgressAuthorizeParams {
                    caller_tool: meta.name.clone(),
                    generation: guard_entry.generation,
                    method: canon.method.clone(),
                    scheme: canon.scheme.clone(),
                    host: canon.host.clone(),
                    port: canon.port,
                    path: canon.normalized_path.clone(),
                    query: canon.query.clone(),
                    has_body: canon.has_body,
                    body_sha256: canon.body_sha256.clone(),
                    canonical_digest: canon.canonical_digest.clone(),
                };
                let val = guard_entry
                    .client
                    .call(
                        "egress.authorize",
                        serde_json::to_value(&params)?,
                        Duration::from_secs(2),
                    )
                    .await
                    .map_err(|e| anyhow!("EGRESS_DENIED: egress.authorize RPC error: {}", e.message))?;
                let decision: EgressDecision = serde_json::from_value(val)?;
                if decision.canonical_digest != canon.canonical_digest {
                    bail!(
                        "EGRESS_DENIED: egress.authorize canonical_digest mismatch (fail-closed)"
                    );
                }
                if !decision.allow {
                    bail!(
                        "EGRESS_DENIED: mounted egress_guard denied {} {} ({})",
                        canon.method,
                        canon.canonical_url,
                        decision.reason.as_deref().unwrap_or("denied")
                    );
                }
            }

            if let Some(target_mid) = snap.logical_destinations.get(&canon.host) {
                let target_mount = snap.mounts.get(target_mid).ok_or_else(|| {
                    anyhow!(
                        "EGRESS_DENIED: logical destination `{}` target mount `{target_mid}` missing",
                        canon.host
                    )
                })?;
                if target_mount.draining || !target_mount.client.is_alive() {
                    bail!(
                        "EGRESS_DENIED: logical destination `{}` target mount `{target_mid}` is draining or unavailable",
                        canon.host
                    );
                }
                let mut plain_headers = BTreeMap::new();
                for (k, v) in &req.headers {
                    plain_headers.insert(k.to_ascii_lowercase(), v.clone());
                }
                let lreq = LogicalRequest {
                    destination: canon.host.clone(),
                    method: canon.method.clone(),
                    path: canon.normalized_path.clone(),
                    query: canon.query.clone(),
                    headers: plain_headers,
                    body: req.body.clone(),
                    caller_tool: meta.name.clone(),
                    generation: target_mount.generation,
                };
                let val = target_mount
                    .client
                    .call(
                        "logical.handle",
                        serde_json::to_value(&lreq)?,
                        Duration::from_secs(10),
                    )
                    .await
                    .map_err(|e| anyhow!("logical.handle `{}` error: {}", canon.host, e.message))?;
                let lresp: LogicalResponse = serde_json::from_value(val)?;
                let text = serde_json::to_string(&lresp.body)?;
                return Ok(HttpResponseData {
                    status: lresp.status,
                    ok: (200..300).contains(&lresp.status),
                    text,
                    json: lresp.body,
                });
            }

            self.inner.execute(&canon_req, meta).await
        })
    }
}

/// Live QuickJS-NG (`alex-tools-js`) implementation of [`JsToolExecutor`] wired into stock
/// `alex-serve` so JS-only `tools/*.js` execute seamlessly alongside mounted native tools under
/// the shared [`crate::mount::DualToolDispatcher`].
pub struct ToolsJsExecutor {
    registry: StdRwLock<ToolRegistry>,
    transport: Arc<dyn HttpTransport>,
    timeout: Duration,
}

impl ToolsJsExecutor {
    /// Load `tools/*.js` from `root_dir` wired to [`RegistryDynamicHttpTransport`] so every JS
    /// `ctx.http(...)` call respects active mounted `egress_guard`, `logical_destinations`, and
    /// [`ShadowNetworkPolicy::from_env_and_flags`].
    pub fn load_for_registry(
        root_dir: &Path,
        locked_only: bool,
        mount_registry: Arc<MountRegistry>,
    ) -> Result<Arc<Self>> {
        let transport: Arc<dyn HttpTransport> =
            Arc::new(RegistryDynamicHttpTransport::new(mount_registry)?);
        Self::load_with_transport(root_dir, locked_only, transport)
    }

    /// Load `tools/*.js` from `root_dir` using PQ TLS 1.3 [`LiveHttpTransport`] and
    /// [`ShadowNetworkPolicy::from_env_and_flags`].
    pub fn load_from_dir(root_dir: &Path, locked_only: bool, shadow_mode: bool) -> Result<Arc<Self>> {
        let shadow_policy = ShadowNetworkPolicy::from_env_and_flags(shadow_mode, None, None)?;
        let transport: Arc<dyn HttpTransport> = Arc::new(LiveHttpTransport::new_with_options(
            SecretResolver::default(),
            false,
            shadow_policy,
        )?);
        Self::load_with_transport(root_dir, locked_only, transport)
    }

    /// Load `tools/*.js` from `root_dir` with a caller-supplied [`HttpTransport`]
    /// (e.g. [`crate::mount::LogicalDestinationTransport`] or test fixture transport).
    pub fn load_with_transport(
        root_dir: &Path,
        locked_only: bool,
        transport: Arc<dyn HttpTransport>,
    ) -> Result<Arc<Self>> {
        let reg = ToolRegistry::load(root_dir, locked_only)?;
        Ok(Arc::new(Self {
            registry: StdRwLock::new(reg),
            transport,
            timeout: Duration::from_millis(DEFAULT_TOOL_TIMEOUT_MS),
        }))
    }

    /// Hot-reload `tools/*.js` between turns.
    pub fn reload(&self) -> Result<ReloadReport> {
        self.registry.write().expect("tools-js write").reload()
    }
}

fn tool_declares_idempotency_key(parameters: &Value) -> bool {
    parameters
        .get("properties")
        .and_then(Value::as_object)
        .is_some_and(|props| props.contains_key("idempotency_key"))
}

fn advertise_mutating_js_parameters(parameters: &Value) -> Value {
    let mut out = parameters.clone();
    if let Some(obj) = out.as_object_mut() {
        let props = obj
            .entry("properties")
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
        if let Some(props_map) = props.as_object_mut()
            && !props_map.contains_key("idempotency_key")
        {
            props_map.insert(
                "idempotency_key".into(),
                json!({
                    "type": "string",
                    "minLength": 1,
                    "description": "Unique idempotency key for this mutating call (consumed by the host write-intent guard before invoking the tool)."
                }),
            );
        }
        // Always ensure `idempotency_key` is in `required` for mutating JS tools — even when the
        // tool's own schema declared it as optional in `properties` — matching DualToolDispatcher.
        let req = obj
            .entry("required")
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Some(req_arr) = req.as_array_mut()
            && !req_arr.iter().any(|v| v.as_str() == Some("idempotency_key"))
        {
            req_arr.push(Value::String("idempotency_key".into()));
        }
    }
    out
}

impl JsToolExecutor for ToolsJsExecutor {
    fn list_js_tools(&self) -> Vec<ToolDef> {
        let reg = self.registry.read().expect("tools-js read");
        reg.list()
            .into_iter()
            .map(|t| ToolDef {
                name: t.meta.name.clone(),
                description: t.meta.description.clone(),
                parameters: if t.meta.http_write {
                    advertise_mutating_js_parameters(&t.meta.parameters)
                } else {
                    t.meta.parameters.clone()
                },
            })
            .collect()
    }

    fn has_js_tool(&self, tool_name: &str) -> bool {
        self.registry
            .read()
            .expect("tools-js read")
            .get(tool_name)
            .is_some()
    }

    fn is_js_mutating(&self, tool_name: &str) -> bool {
        self.registry
            .read()
            .expect("tools-js read")
            .get(tool_name)
            .is_some_and(|t| t.meta.http_write)
    }

    fn js_accepts_idempotency_key_arg(&self, tool_name: &str) -> bool {
        self.registry
            .read()
            .expect("tools-js read")
            .get(tool_name)
            .is_some_and(|t| tool_declares_idempotency_key(&t.meta.parameters))
    }

    fn execute_js<'a>(
        &'a self,
        tool_name: &'a str,
        args_json: &'a str,
        identity: &'a HostIdentity,
    ) -> Pin<Box<dyn Future<Output = ToolOutcome> + Send + 'a>> {
        Box::pin(async move {
            let parsed_tool = match self
                .registry
                .read()
                .expect("tools-js read")
                .get(tool_name)
                .cloned()
            {
                Some(t) => t,
                None => return ToolOutcome::err(format!("JS tool `{tool_name}` not found")),
            };
            let mut args: Value = match serde_json::from_str(args_json) {
                Ok(v) => v,
                Err(e) => return ToolOutcome::err(format!("INVALID_ARGS_JSON: {e}")),
            };
            if parsed_tool.meta.http_write && !tool_declares_idempotency_key(&parsed_tool.meta.parameters)
                && let Some(obj) = args.as_object_mut()
            {
                obj.remove("idempotency_key");
            }
            let host_ctx = HostSessionContext {
                session_id: identity.session_id.clone(),
                principal: identity.subject.clone(),
                channel: identity.service.clone(),
                session_phone: None,
            };
            match execute_tool_js_with_context(
                &parsed_tool,
                args,
                &host_ctx,
                Arc::clone(&self.transport),
                self.timeout,
            )
            .await
            {
                Ok(ToolExecutionOutcome::Ok { output }) => {
                    ToolOutcome::ok(serde_json::to_string(&output).unwrap_or_else(|_| "{}".into()))
                }
                Ok(ToolExecutionOutcome::Failed { code, message }) => ToolOutcome::err(
                    serde_json::to_string(&json!({
                        "ok": false,
                        "code": code,
                        "message": message,
                    }))
                    .unwrap_or_else(|_| format!("{code}: {message}")),
                ),
                Err(err) => ToolOutcome::err(format!("JS_TOOL_EXEC_ERROR: {err:#}")),
            }
        })
    }
}

async fn drain_join_set(set: &mut JoinSet<()>, grace: Duration) {
    let deadline = tokio::time::Instant::now() + grace;
    while !set.is_empty() {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            set.abort_all();
            while set.join_next().await.is_some() {}
            break;
        }
        if tokio::time::timeout(rem, set.join_next()).await.is_err() {
            set.abort_all();
            while set.join_next().await.is_some() {}
            break;
        }
    }
}

async fn drain_handle(mut handle: JoinHandle<()>, grace: Duration) {
    if tokio::time::timeout(grace, &mut handle).await.is_err() {
        handle.abort();
        let _ = handle.await;
    }
}

/// Spawn the generation-aware periodic worker timer supervisor driving generation-pinned
/// `start_worker_for_generation` + `tick_worker_for_generation` for every active mounted worker.
///
/// Diffs active mounts by `(mount_id, generation)` so hot-swapping or unmounting one mount NEVER
/// restarts or re-fires `worker.start` on healthy untouched sibling mounts. Respects
/// `shadow_mode` / `WorkerSpec::enabled_in_shadow`, pins `(mount_id, expected_gen)` under
/// `effect_gate.read()`, and owns & drains every spawned worker task on reload or shutdown.
pub fn spawn_worker_supervisor(
    registry: Arc<MountRegistry>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut gen_rx = registry.subscribe_generation();
        let mut active_mounts: HashMap<(String, u64), (watch::Sender<bool>, JoinHandle<()>)> =
            HashMap::new();

        loop {
            if *shutdown_rx.borrow() {
                break;
            }

            let snap = registry.snapshot();
            let shadow = registry.is_shadow_mode();
            let mut desired: HashSet<(String, u64)> = HashSet::new();
            for (mount_id, entry) in &snap.mounts {
                if entry.draining {
                    continue;
                }
                let has_eligible_worker = entry
                    .spec
                    .workers
                    .iter()
                    .any(|w| !shadow || w.enabled_in_shadow);
                if has_eligible_worker {
                    desired.insert((mount_id.clone(), entry.generation));
                }
            }

            // Stop & drain ONLY mounts that were removed, marked draining, or replaced by a new
            // generation — healthy untouched sibling mounts stay running continuously!
            let stale_keys: Vec<(String, u64)> = active_mounts
                .keys()
                .filter(|k| !desired.contains(*k))
                .cloned()
                .collect();
            let mut draining_handles = Vec::with_capacity(stale_keys.len());
            for key in stale_keys {
                if let Some((stop_tx, handle)) = active_mounts.remove(&key) {
                    let _ = stop_tx.send(true);
                    draining_handles.push(handle);
                }
            }
            for handle in draining_handles {
                drain_handle(handle, SUPERVISOR_DRAIN_GRACE).await;
            }

            // Spawn supervisors ONLY for newly activated `(mount_id, generation)` pairs.
            for (mount_id, entry) in &snap.mounts {
                let key = (mount_id.clone(), entry.generation);
                if !desired.contains(&key) || active_mounts.contains_key(&key) {
                    continue;
                }
                let workers: Vec<_> = entry
                    .spec
                    .workers
                    .iter()
                    .filter(|w| !shadow || w.enabled_in_shadow)
                    .cloned()
                    .collect();
                let (mount_stop_tx, mount_stop_rx) = watch::channel(false);
                let reg_m = Arc::clone(&registry);
                let mid_m = mount_id.clone();
                let expected_gen = entry.generation;

                let handle = tokio::spawn(async move {
                    let mut worker_set: JoinSet<()> = JoinSet::new();
                    for worker in workers {
                        let reg_c = Arc::clone(&reg_m);
                        let mid = mid_m.clone();
                        let wid = worker.id.clone();
                        let interval_ms = worker.interval_ms.max(25);
                        let mut stop_c = mount_stop_rx.clone();

                        worker_set.spawn(async move {
                            if *stop_c.borrow() {
                                return;
                            }
                            if reg_c
                                .start_worker_for_generation(&mid, expected_gen, &wid)
                                .await
                                .is_err()
                            {
                                let cur = reg_c.snapshot();
                                if !cur
                                    .mounts
                                    .get(&mid)
                                    .is_some_and(|m| m.generation == expected_gen && !m.draining)
                                {
                                    return;
                                }
                            }
                            let mut ticker =
                                tokio::time::interval(Duration::from_millis(interval_ms));
                            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                            loop {
                                tokio::select! {
                                    _ = stop_c.changed() => {
                                        if *stop_c.borrow() {
                                            break;
                                        }
                                    }
                                    _ = ticker.tick() => {
                                        if *stop_c.borrow() {
                                            break;
                                        }
                                        if let Err(err) = reg_c
                                            .tick_worker_for_generation(&mid, expected_gen, &wid)
                                            .await
                                        {
                                            if format!("{err:#}").contains("STALE_GENERATION") {
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        });
                    }

                    let mut wait_stop = mount_stop_rx;
                    while !*wait_stop.borrow() {
                        if wait_stop.changed().await.is_err() {
                            break;
                        }
                    }
                    drain_join_set(&mut worker_set, SUPERVISOR_DRAIN_GRACE).await;
                });

                active_mounts.insert(key, (mount_stop_tx, handle));
            }

            tokio::select! {
                res = gen_rx.changed() => {
                    if res.is_err() {
                        break;
                    }
                }
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }

        let mut remaining = Vec::with_capacity(active_mounts.len());
        for (_, (stop_tx, handle)) in active_mounts.drain() {
            let _ = stop_tx.send(true);
            remaining.push(handle);
        }
        for handle in remaining {
            drain_handle(handle, SUPERVISOR_DRAIN_GRACE).await;
        }
    })
}

/// Incoming durable stimulus message pulled from a JetStream (or compatible) consumer.
#[derive(Debug, Clone)]
pub struct StimulusEnvelope {
    pub subject: String,
    pub message_id: String,
    pub sequence: u64,
    pub payload: Value,
    pub headers: BTreeMap<String, String>,
}

type AckFuture = Pin<Box<dyn Future<Output = Result<()>> + Send>>;
type AckCallback = Box<dyn FnOnce(bool) -> AckFuture + Send>;

/// One leased stimulus delivery whose `ack()` / `nak()` finalizer runs strictly AFTER
/// `MountRegistry::deliver_stimulus_for_generation` commits durable dedup.
///
/// If dropped before `.ack()` or `.nak()` is called (e.g. on task abort/cancellation), `Drop`
/// schedules a best-effort `-NAK` so a leased JetStream delivery is never silently orphaned.
pub struct StimulusDelivery {
    pub envelope: StimulusEnvelope,
    finalizer: Option<AckCallback>,
}

impl StimulusDelivery {
    pub fn new<F, Fut>(envelope: StimulusEnvelope, finalizer: F) -> Self
    where
        F: FnOnce(bool) -> Fut + Send + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        Self {
            envelope,
            finalizer: Some(Box::new(move |ack| Box::pin(finalizer(ack)))),
        }
    }

    pub async fn ack(mut self) -> Result<()> {
        if let Some(f) = self.finalizer.take() {
            f(true).await
        } else {
            Ok(())
        }
    }

    pub async fn nak(mut self) -> Result<()> {
        if let Some(f) = self.finalizer.take() {
            f(false).await
        } else {
            Ok(())
        }
    }
}

impl Drop for StimulusDelivery {
    fn drop(&mut self) {
        if let Some(f) = self.finalizer.take()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            handle.spawn(async move {
                let _ = f(false).await;
            });
        }
    }
}

/// Pluggable durable pull consumer source (backed in production by [`NatsJetStreamSource`] or
/// an in-memory harness in tests).
pub trait StimulusSource: Send + Sync + 'static {
    fn poll_batch<'a>(
        &'a self,
        spec: &'a NatsSubjectSpec,
        max_batch: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<StimulusDelivery>>> + Send + 'a>>;
}

/// Spawn the generation-aware durable stimulus consumer supervisor driving
/// `MountRegistry::deliver_stimulus_for_generation` for every declared `NatsSubjectSpec`.
///
/// Guarantees:
/// - Diffs active mounts by `(mount_id, generation)` so hot-swapping or unmounting one mount NEVER
///   aborts or restarts healthy untouched sibling stimulus pollers.
/// - Acquires at least 1 `max_inflight` semaphore permit BEFORE calling `poll_batch` (never polls
///   with zero available capacity).
/// - Pins `(mount_id, expected_generation)` under `effect_gate.read()` so stale deliveries can
///   never hit a replacement mount or ACK after hot-swap/shutdown.
/// - Owns every in-flight delivery task in a per-poller `JoinSet` and drains them on reload/shutdown.
/// - Calls `delivery.ack()` STRICTLY ONLY when `res.ack && res.dedup_committed`.
/// - Calls `delivery.nak()` on any error, stale generation, timeout, or uncommitted dedup response.
pub fn spawn_stimulus_supervisor(
    registry: Arc<MountRegistry>,
    source: Arc<dyn StimulusSource>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut gen_rx = registry.subscribe_generation();
        let mut active_mounts: HashMap<(String, u64), (watch::Sender<bool>, JoinHandle<()>)> =
            HashMap::new();

        loop {
            if *shutdown_rx.borrow() {
                break;
            }

            let snap = registry.snapshot();
            let mut desired: HashSet<(String, u64)> = HashSet::new();
            for (mount_id, entry) in &snap.mounts {
                if !entry.draining && !entry.spec.subjects.is_empty() {
                    desired.insert((mount_id.clone(), entry.generation));
                }
            }

            let stale_keys: Vec<(String, u64)> = active_mounts
                .keys()
                .filter(|k| !desired.contains(*k))
                .cloned()
                .collect();
            let mut draining_handles = Vec::with_capacity(stale_keys.len());
            for key in stale_keys {
                if let Some((stop_tx, handle)) = active_mounts.remove(&key) {
                    let _ = stop_tx.send(true);
                    draining_handles.push(handle);
                }
            }
            for handle in draining_handles {
                drain_handle(handle, SUPERVISOR_DRAIN_GRACE).await;
            }

            for (mount_id, entry) in &snap.mounts {
                let key = (mount_id.clone(), entry.generation);
                if !desired.contains(&key) || active_mounts.contains_key(&key) {
                    continue;
                }
                let subjects = entry.spec.subjects.clone();
                let (mount_stop_tx, mount_stop_rx) = watch::channel(false);
                let reg_m = Arc::clone(&registry);
                let src_m = Arc::clone(&source);
                let mid_m = mount_id.clone();
                let expected_gen = entry.generation;

                let handle = tokio::spawn(async move {
                    let mut poller_set: JoinSet<()> = JoinSet::new();
                    for subj_spec in subjects {
                        let reg_c = Arc::clone(&reg_m);
                        let src_c = Arc::clone(&src_m);
                        let spec_c = subj_spec;
                        let mid = mid_m.clone();
                        let mut stop_c = mount_stop_rx.clone();

                        poller_set.spawn(async move {
                            let max_inflight = spec_c.max_inflight.max(1) as usize;
                            let sem = Arc::new(Semaphore::new(max_inflight));
                            let mut deliveries_set: JoinSet<()> = JoinSet::new();

                            loop {
                                while deliveries_set.try_join_next().is_some() {}
                                if *stop_c.borrow() {
                                    break;
                                }
                                let cur = reg_c.snapshot();
                                let still_same = cur.mounts.get(&mid).is_some_and(|m| {
                                    m.generation == expected_gen
                                        && !m.draining
                                        && m.client.is_alive()
                                });
                                if !still_same {
                                    break;
                                }

                                // Acquire at least ONE `max_inflight` permit BEFORE pulling from
                                // JetStream so we never poll when zero capacity is available!
                                let first_permit = tokio::select! {
                                    _ = stop_c.changed() => {
                                        if *stop_c.borrow() {
                                            break;
                                        }
                                        continue;
                                    }
                                    p = Arc::clone(&sem).acquire_owned() => match p {
                                        Ok(p) => p,
                                        Err(_) => break,
                                    }
                                };
                                let available = (1 + sem.available_permits()).min(max_inflight);
                                let batch_res = tokio::select! {
                                    _ = stop_c.changed() => {
                                        if *stop_c.borrow() {
                                            break;
                                        }
                                        continue;
                                    }
                                    r = src_c.poll_batch(&spec_c, available) => r,
                                };

                                let deliveries = match batch_res {
                                    Ok(list) if !list.is_empty() => list,
                                    Ok(_) => {
                                        drop(first_permit);
                                        tokio::select! {
                                            _ = stop_c.changed() => {
                                                if *stop_c.borrow() { break; }
                                            }
                                            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                                        }
                                        continue;
                                    }
                                    Err(_) => {
                                        drop(first_permit);
                                        tokio::select! {
                                            _ = stop_c.changed() => {
                                                if *stop_c.borrow() { break; }
                                            }
                                            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                                        }
                                        continue;
                                    }
                                };

                                let mut first_opt = Some(first_permit);
                                for delivery in deliveries {
                                    if *stop_c.borrow() {
                                        let _ = delivery.nak().await;
                                        continue;
                                    }
                                    let permit = if let Some(p) = first_opt.take() {
                                        p
                                    } else {
                                        tokio::select! {
                                            _ = stop_c.changed() => {
                                                let _ = delivery.nak().await;
                                                break;
                                            }
                                            p = Arc::clone(&sem).acquire_owned() => match p {
                                                Ok(p) => p,
                                                Err(_) => {
                                                    let _ = delivery.nak().await;
                                                    break;
                                                }
                                            }
                                        }
                                    };
                                    let reg_d = Arc::clone(&reg_c);
                                    let mid_d = mid.clone();
                                    deliveries_set.spawn(async move {
                                        let _permit = permit;
                                        let env = delivery.envelope.clone();
                                        match reg_d
                                            .deliver_stimulus_for_generation(
                                                &mid_d,
                                                expected_gen,
                                                &env.subject,
                                                &env.message_id,
                                                env.sequence,
                                                env.payload,
                                                env.headers,
                                            )
                                            .await
                                        {
                                            Ok(res) if res.ack && res.dedup_committed => {
                                                let _ = delivery.ack().await;
                                            }
                                            _ => {
                                                let _ = delivery.nak().await;
                                            }
                                        }
                                    });
                                }
                            }

                            // Drain all owned delivery tasks cleanly before exiting this generation!
                            drain_join_set(&mut deliveries_set, SUPERVISOR_DRAIN_GRACE).await;
                        });
                    }

                    let mut wait_stop = mount_stop_rx;
                    while !*wait_stop.borrow() {
                        if wait_stop.changed().await.is_err() {
                            break;
                        }
                    }
                    drain_join_set(&mut poller_set, SUPERVISOR_DRAIN_GRACE).await;
                });

                active_mounts.insert(key, (mount_stop_tx, handle));
            }

            tokio::select! {
                res = gen_rx.changed() => {
                    if res.is_err() {
                        break;
                    }
                }
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }

        let mut remaining = Vec::with_capacity(active_mounts.len());
        for (_, (stop_tx, handle)) in active_mounts.drain() {
            let _ = stop_tx.send(true);
            remaining.push(handle);
        }
        for handle in remaining {
            drain_handle(handle, SUPERVISOR_DRAIN_GRACE).await;
        }
    })
}

/// Parse the JetStream stream sequence from BOTH standard (9-token) and domain-qualified
/// (11+-token) `$JS.ACK.*` reply subjects:
/// - Standard (9 parts):
///   `$JS.ACK.<stream>.<consumer>.<delivered>.<stream_seq>.<consumer_seq>.<ts>.<pending>` -> index 5
/// - Domain-qualified (11+ parts):
///   `$JS.ACK.<domain>.<acc_hash>.<stream>.<consumer>.<delivered>.<stream_seq>.<consumer_seq>.<ts>.<pending>[.<token>...]` -> index 7
///
/// Returns `None` if the subject is malformed or sequence is missing/zero (fail-closed).
pub fn parse_jetstream_ack_stream_seq(reply_to: &str) -> Option<u64> {
    let parts: Vec<&str> = reply_to.split('.').collect();
    if parts.len() < 9 || parts[0] != "$JS" || parts[1] != "ACK" {
        return None;
    }
    let seq_idx = if parts.len() == 9 {
        5
    } else if parts.len() >= 11 {
        7
    } else {
        return None;
    };
    parts.get(seq_idx)?.parse::<u64>().ok().filter(|&s| s > 0)
}

/// Classify the first status line of a NATS `HMSG` header block (`NATS/1.0 [<code> [desc]]`):
/// - `Ok(None)` -> ordinary headered message (no status code)
/// - `Ok(Some(code))` -> JetStream control/status frame (e.g. `100` heartbeat, `404` no messages,
///   `408` timeout, `409` conflict — MUST NEVER be emitted as a stimulus message!)
fn parse_nats_header_status(first_line: &str) -> Result<Option<u16>> {
    let trimmed = first_line.trim();
    let Some(rest) = trimmed.strip_prefix("NATS/1.0") else {
        bail!("invalid NATS HMSG header preamble `{trimmed}`");
    };
    let rest = rest.trim();
    if rest.is_empty() {
        return Ok(None);
    }
    let code_str = rest.split_whitespace().next().unwrap_or("");
    let code: u16 = code_str
        .parse()
        .with_context(|| format!("invalid NATS status code `{code_str}` in `{trimmed}`"))?;
    Ok(Some(code))
}

fn validate_jetstream_ack_subject(reply_to: &str) -> Result<()> {
    if reply_to.is_empty()
        || reply_to.len() > 512
        || !reply_to.starts_with("$JS.ACK.")
        || !reply_to.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        bail!("invalid JetStream ACK reply subject `{reply_to}` (fail-closed)");
    }
    Ok(())
}

/// Zero-dependency NATS JetStream TCP pull consumer client (`ALEX_NATS_URL`, `ALEX_NATS_STREAM`).
///
/// Speaks the standard NATS text wire protocol (`INFO` / `CONNECT` / `PING`->`PONG` / `SUB` /
/// `UNSUB` / `PUB $JS.API.CONSUMER.MSG.NEXT.<stream>.<durable>` / `MSG` / `HMSG` / `+ACK` / `-NAK`)
/// using separate pull and ACK connections so a pull exchange can never stall ACK delivery.
pub struct NatsJetStreamSource {
    addr: String,
    stream: String,
    auth_token: Option<String>,
    poll_conn: Arc<Mutex<Option<BufReader<TcpStream>>>>,
    ack_conn: Arc<Mutex<Option<BufReader<TcpStream>>>>,
}

impl NatsJetStreamSource {
    /// Parse `nats://[token@]host:port` (or bare `host:port`) and JetStream stream name.
    pub fn new(nats_url: &str, stream: impl Into<String>) -> Result<Self> {
        let trimmed = nats_url.trim();
        if trimmed.is_empty() {
            bail!("NATS URL cannot be empty");
        }
        let without_scheme = trimmed
            .strip_prefix("nats://")
            .or_else(|| trimmed.strip_prefix("tcp://"))
            .unwrap_or(trimmed);
        let (auth_token, host_port) = if let Some((auth, rest)) = without_scheme.split_once('@') {
            (Some(auth.to_string()), rest)
        } else {
            (None, without_scheme)
        };
        let host_port = host_port.trim_end_matches('/');
        if host_port.is_empty() || host_port.contains('/') {
            bail!("invalid NATS server address `{nats_url}`");
        }
        let addr = if host_port.contains(':') {
            host_port.to_string()
        } else {
            format!("{host_port}:4222")
        };
        let stream_name = stream.into();
        if stream_name.is_empty()
            || !stream_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            bail!("invalid JetStream stream name `{stream_name}`");
        }
        Ok(Self {
            addr,
            stream: stream_name,
            auth_token,
            poll_conn: Arc::new(Mutex::new(None)),
            ack_conn: Arc::new(Mutex::new(None)),
        })
    }

    async fn connect_handshake(
        addr: &str,
        auth_token: Option<&str>,
    ) -> Result<BufReader<TcpStream>> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let tcp = tokio::time::timeout_at(deadline, TcpStream::connect(addr))
            .await
            .map_err(|_| anyhow!("timed out connecting to NATS `{addr}`"))?
            .with_context(|| format!("connecting to NATS `{addr}`"))?;
        let mut reader = BufReader::new(tcp);
        let mut line = String::new();
        tokio::time::timeout_at(deadline, reader.read_line(&mut line))
            .await
            .map_err(|_| anyhow!("timed out reading NATS INFO greeting"))??;
        if !line.starts_with("INFO ") {
            bail!("unexpected NATS greeting: `{}`", line.trim());
        }
        let connect_json = if let Some(tok) = auth_token {
            json!({
                "verbose": false,
                "pedantic": false,
                "headers": true,
                "lang": "rust",
                "name": "alex-serve-mounts",
                "auth_token": tok,
            })
        } else {
            json!({
                "verbose": false,
                "pedantic": false,
                "headers": true,
                "lang": "rust",
                "name": "alex-serve-mounts",
            })
        };
        let cmd = format!("CONNECT {connect_json}\r\nPING\r\n");
        tokio::time::timeout_at(deadline, reader.get_mut().write_all(cmd.as_bytes()))
            .await
            .map_err(|_| anyhow!("timed out writing NATS CONNECT"))??;
        tokio::time::timeout_at(deadline, reader.get_mut().flush())
            .await
            .map_err(|_| anyhow!("timed out flushing NATS CONNECT"))??;
        line.clear();
        tokio::time::timeout_at(deadline, reader.read_line(&mut line))
            .await
            .map_err(|_| anyhow!("timed out awaiting NATS PONG"))??;
        if !line.starts_with("PONG") {
            bail!("NATS handshake rejected: `{}`", line.trim());
        }
        Ok(reader)
    }

    /// Take ownership of the pooled connection (or establish a fresh handshake) so that if the
    /// caller's future is cancelled, timed out, or errors mid-exchange, the socket is dropped and
    /// never returned to the pool with a partial frame or dangling server-side SID.
    async fn take_or_connect(
        addr: &str,
        auth_token: Option<&str>,
        slot: &mut Option<BufReader<TcpStream>>,
    ) -> Result<BufReader<TcpStream>> {
        if let Some(reader) = slot.take() {
            Ok(reader)
        } else {
            Self::connect_handshake(addr, auth_token).await
        }
    }

    async fn publish_ack_signal_on(
        addr: &str,
        auth_token: Option<&str>,
        ack_conn: &Mutex<Option<BufReader<TcpStream>>>,
        reply_to: &str,
        ack: bool,
    ) -> Result<()> {
        validate_jetstream_ack_subject(reply_to)?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let mut guard = ack_conn.lock().await;
        let mut reader = Self::take_or_connect(addr, auth_token, &mut guard).await?;
        let payload = if ack { "+ACK" } else { "-NAK" };
        let frame = format!("PUB {reply_to} {}\r\n{payload}\r\n", payload.len());
        let write_res = tokio::time::timeout_at(deadline, async {
            reader.get_mut().write_all(frame.as_bytes()).await?;
            reader.get_mut().flush().await
        })
        .await;
        match write_res {
            Ok(Ok(())) => {
                *guard = Some(reader);
                Ok(())
            }
            Ok(Err(err)) => Err(err.into()),
            Err(_) => bail!("timed out publishing NATS {payload} to `{reply_to}`"),
        }
    }
}

impl StimulusSource for NatsJetStreamSource {
    fn poll_batch<'a>(
        &'a self,
        spec: &'a NatsSubjectSpec,
        max_batch: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<StimulusDelivery>>> + Send + 'a>> {
        Box::pin(async move {
            let batch = max_batch.clamp(1, 32);
            let inbox = format!("_INBOX.alex.{}", uuid::Uuid::new_v4().simple());
            let sid = format!("s{}", uuid::Uuid::new_v4().simple());
            let next_subj = format!(
                "$JS.API.CONSUMER.MSG.NEXT.{}.{}",
                self.stream, spec.durable
            );
            let req_body = json!({
                "batch": batch,
                "expires": 250_000_000u64, // 250ms in nanoseconds
                "no_wait": true,
            })
            .to_string();

            let deadline = tokio::time::Instant::now() + Duration::from_millis(450);
            let mut guard = self.poll_conn.lock().await;
            let mut reader =
                Self::take_or_connect(&self.addr, self.auth_token.as_deref(), &mut guard).await?;

            let sub_and_pub = format!(
                "SUB {inbox} {sid}\r\nUNSUB {sid} {batch}\r\nPUB {next_subj} {inbox} {}\r\n{req_body}\r\n",
                req_body.len()
            );
            let send_res = tokio::time::timeout_at(deadline, async {
                reader.get_mut().write_all(sub_and_pub.as_bytes()).await?;
                reader.get_mut().flush().await
            })
            .await;
            match send_res {
                Ok(Ok(())) => {}
                Ok(Err(err)) => return Err(err.into()),
                Err(_) => bail!("timed out writing JetStream pull request"),
            }

            let mut results = Vec::new();
            let mut frames_consumed_on_sid = 0usize;
            let mut connection_broken = false;
            let mut pending_naks: Vec<String> = Vec::new();

            while frames_consumed_on_sid < batch && tokio::time::Instant::now() < deadline {
                let mut line = String::new();
                let read_res =
                    tokio::time::timeout_at(deadline, reader.read_line(&mut line)).await;
                let n = match read_res {
                    Ok(Ok(n)) => n,
                    Ok(Err(_)) | Err(_) => {
                        // Any interrupted or timed-out line read discards the connection so
                        // buffered/in-flight server frames or old SIDs can never desync reuse.
                        connection_broken = true;
                        break;
                    }
                };
                if n == 0 {
                    connection_broken = true;
                    break;
                }
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed == "PING" {
                    let pong_res = tokio::time::timeout_at(deadline, async {
                        reader.get_mut().write_all(b"PONG\r\n").await?;
                        reader.get_mut().flush().await
                    })
                    .await;
                    if !matches!(pong_res, Ok(Ok(()))) {
                        connection_broken = true;
                        break;
                    }
                    continue;
                }
                if trimmed.starts_with("HMSG ") || trimmed.starts_with("MSG ") {
                    let is_hmsg = trimmed.starts_with("HMSG ");
                    let parts: Vec<&str> = trimmed.split_whitespace().collect();
                    let parsed_meta = if is_hmsg {
                        match parts.len() {
                            5 => match (parts[3].parse::<usize>(), parts[4].parse::<usize>()) {
                                (Ok(h), Ok(t)) => {
                                    Some((parts[1].to_string(), parts[2], None, h, t))
                                }
                                _ => None,
                            },
                            6 => match (parts[4].parse::<usize>(), parts[5].parse::<usize>()) {
                                (Ok(h), Ok(t)) => Some((
                                    parts[1].to_string(),
                                    parts[2],
                                    Some(parts[3].to_string()),
                                    h,
                                    t,
                                )),
                                _ => None,
                            },
                            _ => None,
                        }
                    } else {
                        match parts.len() {
                            4 => parts[3]
                                .parse::<usize>()
                                .ok()
                                .map(|t| (parts[1].to_string(), parts[2], None, 0, t)),
                            5 => parts[4].parse::<usize>().ok().map(|t| {
                                (
                                    parts[1].to_string(),
                                    parts[2],
                                    Some(parts[3].to_string()),
                                    0,
                                    t,
                                )
                            }),
                            _ => None,
                        }
                    };
                    let Some((msg_subj, msg_sid, reply_to, hdr_bytes, total_bytes)) = parsed_meta
                    else {
                        connection_broken = true;
                        break;
                    };
                    if msg_sid != sid {
                        connection_broken = true;
                        break;
                    }
                    if total_bytes > 1024 * 1024 || (is_hmsg && hdr_bytes > total_bytes) {
                        connection_broken = true;
                        break;
                    }
                    // Bound body read strictly to the shared exchange deadline; discard connection
                    // immediately if interrupted mid-frame so stream framing can never desync!
                    let mut raw = vec![0u8; total_bytes + 2];
                    match tokio::time::timeout_at(deadline, reader.read_exact(&mut raw)).await {
                        Ok(Ok(_)) => {}
                        _ => {
                            connection_broken = true;
                            break;
                        }
                    }
                    frames_consumed_on_sid += 1;

                    let body_slice = &raw[..total_bytes];
                    let mut headers = BTreeMap::new();
                    let payload_bytes = if is_hmsg {
                        let hdr_str = String::from_utf8_lossy(&body_slice[..hdr_bytes]);
                        let mut lines = hdr_str.lines();
                        let first_line = lines.next().unwrap_or("");
                        match parse_nats_header_status(first_line) {
                            Ok(Some(100)) => {
                                // JetStream `100 Idle Heartbeat`: not a stimulus message; keep reading.
                                continue;
                            }
                            Ok(Some(_terminal_status)) => {
                                // JetStream `404 No Messages`, `408 Request Timeout`, `409`, etc.:
                                // NEVER emit as a fake stimulus!
                                break;
                            }
                            Err(_) => {
                                connection_broken = true;
                                break;
                            }
                            Ok(None) => {}
                        }
                        for hl in lines {
                            if let Some((k, v)) = hl.split_once(':') {
                                headers.insert(k.trim().to_string(), v.trim().to_string());
                            }
                        }
                        &body_slice[hdr_bytes..]
                    } else {
                        body_slice
                    };

                    // Parse sequence from BOTH short (9-part) and domain-qualified (11+-part)
                    // `$JS.ACK.*` layouts, and fail closed if NEITHER `Nats-Msg-Id` NOR a valid
                    // non-zero stream sequence is present (never collapse distinct msgs onto js-seq-0!).
                    let parsed_seq = reply_to
                        .as_deref()
                        .and_then(parse_jetstream_ack_stream_seq);
                    let explicit_id = headers
                        .get("Nats-Msg-Id")
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string);
                    let (message_id, seq) = match (explicit_id, parsed_seq) {
                        (Some(id), Some(s)) => (id, s),
                        (Some(id), None) => (id, 0),
                        (None, Some(s)) => (format!("js-seq-{s}"), s),
                        (None, None) => {
                            if let Some(r) = reply_to {
                                pending_naks.push(r);
                            }
                            continue;
                        }
                    };

                    let payload: Value = serde_json::from_slice(payload_bytes).unwrap_or_else(|_| {
                        Value::String(String::from_utf8_lossy(payload_bytes).into_owned())
                    });

                    let env = StimulusEnvelope {
                        subject: if msg_subj == inbox {
                            spec.subject.clone()
                        } else {
                            msg_subj
                        },
                        message_id,
                        sequence: seq,
                        payload,
                        headers,
                    };
                    let ack_conn_c = Arc::clone(&self.ack_conn);
                    let addr_c = self.addr.clone();
                    let auth_c = self.auth_token.clone();
                    let reply_c = reply_to.clone();
                    let delivery = StimulusDelivery::new(env, move |ack| async move {
                        if let Some(r) = reply_c {
                            NatsJetStreamSource::publish_ack_signal_on(
                                &addr_c,
                                auth_c.as_deref(),
                                &ack_conn_c,
                                &r,
                                ack,
                            )
                            .await?;
                        }
                        Ok(())
                    });
                    results.push(delivery);
                }
            }

            if !connection_broken {
                if frames_consumed_on_sid < batch {
                    // Explicitly clean up the server-side subscription so partial batches / 404 / 408
                    // NEVER leak dangling SIDs on the NATS server!
                    let unsub = format!("UNSUB {sid}\r\n");
                    let unsub_res = tokio::time::timeout(Duration::from_millis(200), async {
                        reader.get_mut().write_all(unsub.as_bytes()).await?;
                        reader.get_mut().flush().await
                    })
                    .await;
                    if matches!(unsub_res, Ok(Ok(()))) {
                        *guard = Some(reader);
                    }
                } else {
                    *guard = Some(reader);
                }
            }
            drop(guard);

            // Fail-closed NAK any messages dropped for missing identity using the separate ACK socket.
            for r in pending_naks {
                let _ = Self::publish_ack_signal_on(
                    &self.addr,
                    self.auth_token.as_deref(),
                    &self.ack_conn,
                    &r,
                    false,
                )
                .await;
            }

            Ok(results)
        })
    }
}
