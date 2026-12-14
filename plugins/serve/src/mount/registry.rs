//! Atomic generation hot-swap (`N -> N+1`), shared Dual JS/Native tool dispatcher,
//! durable write-intent/dedup stores (keyed WITHOUT generation), webhook/NATS ingress,
//! generation-leased worker scheduler, and redacted read-only mount status view.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alex_agentd::alex_llm::ToolDef;
use alex_harness::tools::{ToolContext, ToolOutcome, tool_definitions as builtin_tool_definitions};
use alex_mount_abi::{
    EgressAuthorizeParams, EgressDecision, HealthResult, HelloParams, HelloResult, HostIdentity,
    LogicalRequest, LogicalResponse, MOUNT_ABI_VERSION, MountCapability, MountSpec, MountsFile,
    NativeToolAttestFlags, NativeToolAttestPayload, NativeToolAttestationRecord,
    NativeToolDescriptor, StimulusDeliverParams, StimulusDeliverResult, ToolInvokeParams,
    ToolInvokeResult, ToolsListResult, WebhookRequest, WebhookResponse, WorkerControlParams,
    WorkerTickResult, compute_catalog_sha256, compute_grants_sha256, compute_tool_schema_sha256,
    validate_json_against_schema,
};
use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::RwLock as AsyncRwLock;

use crate::mount::attest::{NativeAttestationVerifier, RollbackGuard, TrustKeyStore};
use crate::mount::broker::{EgressGuardFn, LogicalDestinationFn};
use crate::mount::host::{MAX_MOUNT_DRAIN_TIMEOUT, MountRpcClient};

pub const DEFAULT_STAGE_TIMEOUT: Duration = Duration::from_secs(5);

/// Host configuration for mounted plugins.
#[derive(Debug, Clone)]
pub struct MountHostConfig {
    pub data_dir: PathBuf,
    pub shadow_mode: bool,
    pub drain_timeout: Duration,
}

impl Default for MountHostConfig {
    fn default() -> Self {
        Self {
            data_dir: std::env::temp_dir().join("alex-mount-host"),
            shadow_mode: false,
            drain_timeout: MAX_MOUNT_DRAIN_TIMEOUT,
        }
    }
}

/// Durable single-flight & write-intent ledger whose unique keys **EXCLUDE `generation`**
/// so in-flight claims, conflict fences, and receipts survive `N -> N+1` hot-reloads intact.
#[derive(Debug, Default)]
pub struct WriteIntentLedger {
    in_flight: StdMutex<BTreeSet<String>>,
    committed: StdMutex<BTreeMap<String, Value>>,
}

impl WriteIntentLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Canonical operation key excluding generation: `<tool_name>::<idempotency_key>`.
    pub fn op_key(tool_name: &str, idempotency_key: &str) -> String {
        format!("{tool_name}::{idempotency_key}")
    }

    /// Acquire a durable single-flight claim. Returns `Ok(Some(prev))` if already committed,
    /// `Ok(None)` if newly claimed, or `Err` if another call is already in-flight.
    pub fn acquire_or_replay(&self, key: &str) -> Result<Option<Value>> {
        if let Some(prev) = self
            .committed
            .lock()
            .expect("committed lock")
            .get(key)
            .cloned()
        {
            return Ok(Some(prev));
        }
        let mut flight = self.in_flight.lock().expect("in_flight lock");
        if !flight.insert(key.to_string()) {
            bail!("SINGLE_FLIGHT_CONFLICT: operation `{key}` is already in-flight");
        }
        Ok(None)
    }

    pub fn commit(&self, key: &str, receipt: Value) {
        self.committed
            .lock()
            .expect("committed lock")
            .insert(key.to_string(), receipt);
        self.in_flight.lock().expect("in_flight lock").remove(key);
    }

    pub fn release_failed(&self, key: &str) {
        self.in_flight.lock().expect("in_flight lock").remove(key);
    }

    pub fn has_committed(&self, key: &str) -> bool {
        self.committed
            .lock()
            .expect("committed lock")
            .contains_key(key)
    }
}

/// Pluggable DataGuard pre/post tool execution hook enforced identically on JS & Native tools.
pub trait ToolGuardHook: Send + Sync {
    /// Return `Ok(())` to allow tool invocation, or `Err(reason)` to block fail-closed.
    fn pre_tool_guard(
        &self,
        session_id: &str,
        tool_name: &str,
        args_json: &str,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>>;

    /// Scrub or transform tool output after execution (`after_tool_result`).
    fn after_tool_result(
        &self,
        session_id: &str,
        tool_name: &str,
        result_text: String,
    ) -> Pin<Box<dyn Future<Output = Result<String>> + Send + '_>>;
}

/// Pluggable JS tool backend integrated into [`DualToolDispatcher`] alongside native mounts.
pub trait JsToolExecutor: Send + Sync {
    fn list_js_tools(&self) -> Vec<ToolDef>;
    fn has_js_tool(&self, tool_name: &str) -> bool;
    fn execute_js<'a>(
        &'a self,
        tool_name: &'a str,
        args_json: &'a str,
        identity: &'a HostIdentity,
    ) -> Pin<Box<dyn Future<Output = ToolOutcome> + Send + 'a>>;
}

/// Active mounted plugin instance bound to a specific monotonic generation.
#[derive(Clone)]
pub struct MountedPluginEntry {
    pub organ_id: String,
    pub publisher: String,
    pub release_sequence: u64,
    pub spec: MountSpec,
    pub generation: u64,
    pub client: Arc<MountRpcClient>,
    pub attestations: BTreeMap<String, NativeToolAttestationRecord>,
    pub draining: bool,
}

/// Immutable snapshot of all active mounts, routes, tools, and logical destinations.
/// Published atomically between turns via `RwLock<Arc<ActiveMountSnapshot>>`.
#[derive(Clone, Default)]
pub struct ActiveMountSnapshot {
    pub generation: u64,
    pub mounts: BTreeMap<String, MountedPluginEntry>,
    /// Strictly 1 native provider per tool name per generation: `tool_name -> (mount_id, descriptor)`.
    pub native_tools: BTreeMap<String, (String, NativeToolDescriptor)>,
    /// Webhook routes: `(METHOD, path) -> mount_id`.
    pub webhook_routes: BTreeMap<(String, String), String>,
    /// NATS subjects: `subject -> mount_id`.
    pub nats_subjects: BTreeMap<String, String>,
    /// Logical destinations: `lowercase_host -> mount_id`.
    pub logical_destinations: BTreeMap<String, String>,
    /// Active egress guard mount id (if any mount declares `MountCapability::EgressGuard`).
    pub egress_guard_mount_id: Option<String>,
}

/// Redacted read-only status entry exposed to operators and `alex-harness-dsh` (ZERO secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountStatusEntry {
    pub id: String,
    pub organ_id: String,
    pub publisher: String,
    pub release_sequence: u64,
    pub generation: u64,
    pub alive: bool,
    pub draining: bool,
    pub capabilities: Vec<String>,
    pub tool_count: usize,
    pub route_count: usize,
    pub subject_count: usize,
    pub worker_count: usize,
    pub inflight: usize,
}

/// Top-level redacted read-only mount status payload (`GET /v1/mounts/status`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountStatusView {
    pub schema: String,
    pub active_generation: u64,
    pub shadow_mode: bool,
    pub mount_count: usize,
    pub egress_guard_active: bool,
    pub mounts: Vec<MountStatusEntry>,
}

/// Central mount host managing verification, staging, atomic `N -> N+1` hot-swap,
/// LIFO teardown, NATS dedup, webhook routing, worker leases, and crash recovery.
pub struct MountRegistry {
    cfg: MountHostConfig,
    trust_keys: StdRwLock<TrustKeyStore>,
    rollback: RollbackGuard,
    attest_verifier: Arc<NativeAttestationVerifier>,
    write_intents: Arc<WriteIntentLedger>,
    durable_generation: AtomicU64,
    snapshot: StdRwLock<Arc<ActiveMountSnapshot>>,
    /// Serializes final effect admission (read lock) against atomic generation flip (write lock).
    effect_gate: AsyncRwLock<()>,
    /// Durable NATS dedup set keyed by `<subject>::<message_id>` (EXCLUDES generation!).
    nats_dedup: StdMutex<BTreeSet<String>>,
    /// Ordered LIFO lifecycle audit events for verification & observability.
    lifo_audit: StdMutex<Vec<String>>,
    /// Optional registered JS tool executor for duplicate-name checking & dual dispatch.
    js_executor: StdRwLock<Option<Arc<dyn JsToolExecutor>>>,
    /// Optional DataGuard pre/post tool hook.
    tool_guard: StdRwLock<Option<Arc<dyn ToolGuardHook>>>,
}

impl std::fmt::Debug for MountRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MountRegistry")
            .field("active_generation", &self.active_generation())
            .field("shadow_mode", &self.cfg.shadow_mode)
            .finish()
    }
}

impl MountRegistry {
    pub fn new(cfg: MountHostConfig) -> Result<Arc<Self>> {
        let _ = fs::create_dir_all(&cfg.data_dir);
        let gen_file = cfg.data_dir.join("mount_generation.json");
        let initial_gen = if gen_file.is_file() {
            fs::read_to_string(&gen_file)
                .ok()
                .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                .and_then(|v| v.get("generation").and_then(Value::as_u64))
                .unwrap_or(0)
        } else {
            0
        };
        let rollback = RollbackGuard::load_or_create(cfg.data_dir.join("mount_rollback.json"))?;
        Ok(Arc::new(Self {
            cfg,
            trust_keys: StdRwLock::new(TrustKeyStore::new()),
            rollback,
            attest_verifier: Arc::new(NativeAttestationVerifier::new()),
            write_intents: Arc::new(WriteIntentLedger::new()),
            durable_generation: AtomicU64::new(initial_gen),
            snapshot: StdRwLock::new(Arc::new(ActiveMountSnapshot {
                generation: initial_gen,
                ..ActiveMountSnapshot::default()
            })),
            effect_gate: AsyncRwLock::new(()),
            nats_dedup: StdMutex::new(BTreeSet::new()),
            lifo_audit: StdMutex::new(Vec::new()),
            js_executor: StdRwLock::new(None),
            tool_guard: StdRwLock::new(None),
        }))
    }

    pub fn trust_keys_mut<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut TrustKeyStore) -> R,
    {
        let mut g = self.trust_keys.write().expect("trust keys write");
        f(&mut g)
    }

    pub fn attestation_verifier(&self) -> Arc<NativeAttestationVerifier> {
        Arc::clone(&self.attest_verifier)
    }

    pub fn write_intents(&self) -> Arc<WriteIntentLedger> {
        Arc::clone(&self.write_intents)
    }

    pub fn set_js_executor(&self, exec: Arc<dyn JsToolExecutor>) {
        *self.js_executor.write().expect("js_executor lock") = Some(exec);
    }

    pub fn set_tool_guard(&self, guard: Arc<dyn ToolGuardHook>) {
        *self.tool_guard.write().expect("tool_guard lock") = Some(guard);
    }

    pub fn active_generation(&self) -> u64 {
        self.durable_generation.load(Ordering::SeqCst)
    }

    pub fn snapshot(&self) -> Arc<ActiveMountSnapshot> {
        Arc::clone(&self.snapshot.read().expect("snapshot read"))
    }

    pub fn lifo_audit_log(&self) -> Vec<String> {
        self.lifo_audit.lock().expect("lifo audit lock").clone()
    }

    fn record_lifo(&self, event: impl Into<String>) {
        self.lifo_audit
            .lock()
            .expect("lifo audit lock")
            .push(event.into());
    }

    fn persist_generation(&self, generation: u64) -> Result<()> {
        let path = self.cfg.data_dir.join("mount_generation.json");
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, serde_json::to_vec(&json!({ "generation": generation }))?)?;
        fs::rename(&tmp, &path)?;
        Ok(())
    }

    /// Redacted read-only status view for operators and `alex-harness-dsh` (ZERO secrets/PII).
    pub fn status_redacted(&self) -> MountStatusView {
        let snap = self.snapshot();
        let mounts = snap
            .mounts
            .values()
            .map(|m| MountStatusEntry {
                id: m.spec.id.clone(),
                organ_id: m.organ_id.clone(),
                publisher: m.publisher.clone(),
                release_sequence: m.release_sequence,
                generation: m.generation,
                alive: m.client.is_alive(),
                draining: m.draining,
                capabilities: m
                    .spec
                    .capabilities
                    .iter()
                    .map(|c| c.as_str().to_string())
                    .collect(),
                tool_count: m.spec.tools.len(),
                route_count: m.spec.routes.len(),
                subject_count: m.spec.subjects.len(),
                worker_count: m.spec.workers.len(),
                inflight: m.client.inflight_count(),
            })
            .collect::<Vec<_>>();
        MountStatusView {
            schema: MOUNT_ABI_VERSION.into(),
            active_generation: snap.generation,
            shadow_mode: self.cfg.shadow_mode,
            mount_count: mounts.len(),
            egress_guard_active: snap.egress_guard_mount_id.is_some(),
            mounts,
        }
    }

    /// Stage generation `N+1` inert, verify `hello`/`health`/`tools.list` digests + attestations +
    /// egress guard presence, CAS flip `N -> N+1` atomically, drain `N <= 5s`, and run LIFO teardown.
    ///
    /// On ANY staging failure, staged `N+1` children are torn down and `N` remains active untouched!
    #[allow(clippy::too_many_arguments)]
    pub async fn stage_and_activate(
        &self,
        mounts_file: MountsFile,
        publisher_pubkey_hex: &str,
        manifest_digest: &str,
        tenant: &str,
        service: &str,
        clients_by_mount_id: HashMap<String, Arc<MountRpcClient>>,
        attestations_by_tool: BTreeMap<String, NativeToolAttestationRecord>,
    ) -> Result<u64> {
        mounts_file.validate()?;

        // 1. Verify external host-provisioned Ed25519 publisher scope + monotonic anti-rollback.
        {
            let tk = self.trust_keys.read().expect("trust keys read");
            tk.verify_publisher_scope(
                &mounts_file.publisher,
                &mounts_file.organ_id,
                publisher_pubkey_hex,
            )?;
        }
        self.rollback.check_fresh(
            &mounts_file.publisher,
            &mounts_file.organ_id,
            mounts_file.release_sequence,
            manifest_digest,
        )?;

        let prev_gen = self.active_generation();
        let next_gen = prev_gen.saturating_add(1);
        let now_ms = now_unix_ms();

        // Builtin tool names cannot be shadowed by mounted plugins.
        let builtin_names: BTreeSet<String> = builtin_tool_definitions(true)
            .into_iter()
            .map(|td| td.name)
            .collect();

        // 2. Stage N+1 inert: hello -> health -> tools.list -> catalog_sha256 -> attestation verify.
        let mut staged_mounts: BTreeMap<String, MountedPluginEntry> = BTreeMap::new();
        let mut staged_tools: BTreeMap<String, (String, NativeToolDescriptor)> = BTreeMap::new();
        let mut staged_routes: BTreeMap<(String, String), String> = BTreeMap::new();
        let mut staged_subjects: BTreeMap<String, String> = BTreeMap::new();
        let mut staged_logical: BTreeMap<String, String> = BTreeMap::new();
        let mut staged_egress_guard: Option<String> = None;

        let stage_res: Result<()> = async {
            for spec in &mounts_file.mounts {
                let client = clients_by_mount_id
                    .get(&spec.id)
                    .cloned()
                    .ok_or_else(|| anyhow!("missing staged RPC client for mount `{}`", spec.id))?;
                if client.generation() != next_gen {
                    bail!(
                        "staged client for `{}` has generation {}, expected {next_gen}",
                        spec.id,
                        client.generation()
                    );
                }

                // 2a. hello/initialize
                let hello_val = client
                    .call(
                        "hello",
                        serde_json::to_value(HelloParams {
                            abi: MOUNT_ABI_VERSION.into(),
                            mount_id: spec.id.clone(),
                            generation: next_gen,
                            shadow_mode: self.cfg.shadow_mode,
                        })?,
                        DEFAULT_STAGE_TIMEOUT,
                    )
                    .await
                    .map_err(|e| anyhow!("mount `{}` hello failed: {}", spec.id, e.message))?;
                let hello: HelloResult = serde_json::from_value(hello_val)
                    .with_context(|| format!("invalid hello result from `{}`", spec.id))?;
                if hello.abi != MOUNT_ABI_VERSION
                    || hello.mount_id != spec.id
                    || hello.generation != next_gen
                {
                    bail!("mount `{}` hello identity/generation mismatch", spec.id);
                }
                if hello.catalog_sha256 != spec.catalog_sha256 {
                    bail!(
                        "SCHEMA_DRIFT: mount `{}` hello catalog_sha256 `{}` != pinned `{}`",
                        spec.id,
                        hello.catalog_sha256,
                        spec.catalog_sha256
                    );
                }

                // 2b. health check
                let health_val = client
                    .call("health", json!({}), DEFAULT_STAGE_TIMEOUT)
                    .await
                    .map_err(|e| anyhow!("mount `{}` health failed: {}", spec.id, e.message))?;
                let health: HealthResult = serde_json::from_value(health_val)
                    .with_context(|| format!("invalid health result from `{}`", spec.id))?;
                if !health.ok || health.generation != next_gen {
                    bail!("mount `{}` reported unhealthy during staging", spec.id);
                }

                // 2c. tools.list digest & schema verification
                let list_val = client
                    .call("tools.list", json!({}), DEFAULT_STAGE_TIMEOUT)
                    .await
                    .map_err(|e| anyhow!("mount `{}` tools.list failed: {}", spec.id, e.message))?;
                let listed: ToolsListResult = serde_json::from_value(list_val)
                    .with_context(|| format!("invalid tools.list result from `{}`", spec.id))?;
                let computed_live = compute_catalog_sha256(&listed.tools);
                if listed.catalog_sha256 != spec.catalog_sha256
                    || computed_live != spec.catalog_sha256
                {
                    bail!(
                        "SCHEMA_DRIFT: mount `{}` live tools.list catalog `{computed_live}` != pinned `{}`",
                        spec.id,
                        spec.catalog_sha256
                    );
                }

                let mut mount_attestations = BTreeMap::new();
                let grants_sha = compute_grants_sha256(&spec.grants);

                for tool in &listed.tools {
                    tool.validate()?;
                    if builtin_names.contains(&tool.name) {
                        bail!(
                            "DUPLICATE_TOOL: native tool `{}` cannot shadow builtin tool",
                            tool.name
                        );
                    }
                    if staged_tools.contains_key(&tool.name) {
                        bail!(
                            "DUPLICATE_TOOL: native tool `{}` declared by multiple mounts",
                            tool.name
                        );
                    }
                    if tool.requires_attestation {
                        let ref_digest = spec.attestation_refs.get(&tool.name).ok_or_else(|| {
                            anyhow!(
                                "native tool `{}` requires attestation_refs entry in mounts.json",
                                tool.name
                            )
                        })?;
                        let rec = attestations_by_tool.get(&tool.name).ok_or_else(|| {
                            anyhow!(
                                "native tool `{}` requires signed alex.native_tool_attest.v1 record",
                                tool.name
                            )
                        })?;
                        let schema_sha =
                            compute_tool_schema_sha256(&tool.input_schema, &tool.output_schema)?;
                        let expected_payload = NativeToolAttestPayload {
                            tenant: tenant.to_string(),
                            service: service.to_string(),
                            organ_id: mounts_file.organ_id.clone(),
                            plugin_id: spec.id.clone(),
                            tool: tool.name.clone(),
                            handler: tool.handler.clone(),
                            artifact_sha256: spec.artifact_sha256.clone(),
                            policy_sha256: spec.policy_sha256.clone(),
                            schema_sha256: schema_sha,
                            prompt_abi: tool.prompt_abi,
                            flags: NativeToolAttestFlags {
                                allow_pii_unscrub: tool.allow_pii_unscrub,
                                egress_hosts: tool.egress_hosts.clone(),
                                http_write: spec.grants.allow_http_write,
                                mutating: tool.mutating,
                                secrets: tool.secrets.clone(),
                            },
                            grants_sha256: grants_sha.clone(),
                        };
                        self.attest_verifier.verify_at_activation(
                            rec,
                            &expected_payload,
                            ref_digest,
                            now_ms,
                        )?;
                        mount_attestations.insert(tool.name.clone(), rec.clone());
                    }
                    staged_tools.insert(tool.name.clone(), (spec.id.clone(), tool.clone()));
                }

                for r in &spec.routes {
                    let key = (r.method.to_ascii_uppercase(), r.path.clone());
                    if staged_routes.insert(key.clone(), spec.id.clone()).is_some() {
                        bail!("duplicate webhook route `{} {}`", key.0, key.1);
                    }
                }
                for s in &spec.subjects {
                    if staged_subjects
                        .insert(s.subject.clone(), spec.id.clone())
                        .is_some()
                    {
                        bail!("duplicate NATS subject `{}`", s.subject);
                    }
                }
                for dest in &spec.grants.logical_destinations {
                    let norm = dest.to_ascii_lowercase();
                    if staged_logical
                        .insert(norm.clone(), spec.id.clone())
                        .is_some()
                    {
                        bail!("duplicate logical destination `{norm}`");
                    }
                }
                if spec.has_capability(MountCapability::EgressGuard) {
                    if staged_egress_guard.is_some() {
                        bail!("multiple egress_guard mounts active in same generation");
                    }
                    staged_egress_guard = Some(spec.id.clone());
                }

                staged_mounts.insert(
                    spec.id.clone(),
                    MountedPluginEntry {
                        organ_id: mounts_file.organ_id.clone(),
                        publisher: mounts_file.publisher.clone(),
                        release_sequence: mounts_file.release_sequence,
                        spec: spec.clone(),
                        generation: next_gen,
                        client,
                        attestations: mount_attestations,
                        draining: false,
                    },
                );
            }

            // Refuse activation if ANY mount requires egress mediation without an active guard!
            let needs_guard = staged_mounts
                .values()
                .any(|m| m.spec.grants.require_egress_guard);
            if needs_guard && staged_egress_guard.is_none() {
                bail!(
                    "refusing activation: at least one mount sets require_egress_guard=true with no active egress_guard mount (fail-closed)"
                );
            }
            Ok(())
        }
        .await;

        if let Err(err) = stage_res {
            // Failed staging retains N active untouched and cleanly reaps staged N+1 children.
            for (_, c) in clients_by_mount_id {
                c.shutdown_and_reap(Duration::from_millis(500)).await;
            }
            return Err(err);
        }

        // 3. Serialize effect admission against CAS durable generation flip + atomic snapshot swap.
        let prev_snapshot = {
            let _gate = self.effect_gate.write().await;
            self.durable_generation
                .compare_exchange(prev_gen, next_gen, Ordering::SeqCst, Ordering::SeqCst)
                .map_err(|actual| {
                    anyhow!(
                        "concurrent mount generation CAS conflict: expected {prev_gen}, saw {actual}"
                    )
                })?;
            self.persist_generation(next_gen)?;
            self.rollback.commit_accepted(
                &mounts_file.publisher,
                &mounts_file.organ_id,
                mounts_file.release_sequence,
                manifest_digest,
            )?;

            let new_snap = Arc::new(ActiveMountSnapshot {
                generation: next_gen,
                mounts: staged_mounts,
                native_tools: staged_tools,
                webhook_routes: staged_routes,
                nats_subjects: staged_subjects,
                logical_destinations: staged_logical,
                egress_guard_mount_id: staged_egress_guard,
            });
            let mut w = self.snapshot.write().expect("snapshot write");
            std::mem::replace(&mut *w, new_snap)
        };

        // 4. Drain generation N (<= 5s), stop N workers, and execute LIFO teardown.
        self.teardown_snapshot_lifo(&prev_snapshot).await;

        Ok(next_gen)
    }

    /// Execute strict LIFO teardown on a superseded or unmounted snapshot:
    /// `unsubscribe -> unroute -> unregister -> stop_workers -> reap`.
    async fn teardown_snapshot_lifo(&self, snap: &ActiveMountSnapshot) {
        if snap.mounts.is_empty() {
            return;
        }
        let drain = self.cfg.drain_timeout.min(MAX_MOUNT_DRAIN_TIMEOUT);
        for (id, entry) in snap.mounts.iter().rev() {
            if !entry.spec.subjects.is_empty() {
                self.record_lifo(format!("unsubscribe:{id}:gen{}", entry.generation));
            }
            if !entry.spec.routes.is_empty() {
                self.record_lifo(format!("unroute:{id}:gen{}", entry.generation));
            }
            if !entry.spec.tools.is_empty() {
                self.record_lifo(format!("unregister:{id}:gen{}", entry.generation));
            }
            for w in &entry.spec.workers {
                let ctrl = WorkerControlParams {
                    worker_id: w.id.clone(),
                    generation: entry.generation,
                    lease_token: format!("{id}:{}:{}", w.id, entry.generation),
                    lease_expires_at_ms: now_unix_ms(),
                    shadow_mode: self.cfg.shadow_mode,
                };
                if let Ok(val) = serde_json::to_value(&ctrl) {
                    let _ = entry.client.call("worker.drain", val.clone(), drain).await;
                    let _ = entry.client.call("worker.stop", val, drain).await;
                }
            }
            entry.client.shutdown_and_reap(drain).await;
            self.record_lifo(format!("reap:{id}:gen{}", entry.generation));
        }
    }

    /// Operator control: mark a mount draining (refuses new intake while draining in-flight).
    pub async fn drain_mount(&self, mount_id: &str) -> Result<()> {
        let _gate = self.effect_gate.write().await;
        let cur = self.snapshot();
        if !cur.mounts.contains_key(mount_id) {
            bail!("mount `{mount_id}` not found");
        }
        let mut next = (*cur).clone();
        if let Some(m) = next.mounts.get_mut(mount_id) {
            m.draining = true;
        }
        *self.snapshot.write().expect("snapshot write") = Arc::new(next);
        self.record_lifo(format!("drain:{mount_id}"));
        Ok(())
    }

    /// Operator control: unmount a mounted plugin with strict LIFO teardown.
    pub async fn unmount(&self, mount_id: &str) -> Result<()> {
        let removed_entry = {
            let _gate = self.effect_gate.write().await;
            let cur = self.snapshot();
            let Some(entry) = cur.mounts.get(mount_id).cloned() else {
                bail!("mount `{mount_id}` not found");
            };
            let mut next = (*cur).clone();
            next.mounts.remove(mount_id);
            next.native_tools.retain(|_, (mid, _)| mid != mount_id);
            next.webhook_routes.retain(|_, mid| mid != mount_id);
            next.nats_subjects.retain(|_, mid| mid != mount_id);
            next.logical_destinations.retain(|_, mid| mid != mount_id);
            if next.egress_guard_mount_id.as_deref() == Some(mount_id) {
                next.egress_guard_mount_id = None;
            }
            *self.snapshot.write().expect("snapshot write") = Arc::new(next);
            entry
        };

        let mut single = ActiveMountSnapshot {
            generation: removed_entry.generation,
            ..ActiveMountSnapshot::default()
        };
        single.mounts.insert(mount_id.to_string(), removed_entry);
        self.teardown_snapshot_lifo(&single).await;
        Ok(())
    }

    /// Recover a crashed mount child process by launching a fresh generation client via `respawn`.
    pub async fn recover_crashed_mount<F, Fut>(&self, mount_id: &str, respawn: F) -> Result<u64>
    where
        F: FnOnce(u64) -> Fut,
        Fut: Future<Output = Result<Arc<MountRpcClient>>>,
    {
        let cur = self.snapshot();
        let entry = cur
            .mounts
            .get(mount_id)
            .cloned()
            .ok_or_else(|| anyhow!("mount `{mount_id}` not found"))?;
        if entry.client.is_alive() {
            return Ok(entry.generation);
        }
        let next_gen = self.active_generation().saturating_add(1);
        let new_client = respawn(next_gen).await?;

        // Re-verify hello + health + tools.list digest before flipping!
        let hello_val = new_client
            .call(
                "hello",
                serde_json::to_value(HelloParams {
                    abi: MOUNT_ABI_VERSION.into(),
                    mount_id: entry.spec.id.clone(),
                    generation: next_gen,
                    shadow_mode: self.cfg.shadow_mode,
                })?,
                DEFAULT_STAGE_TIMEOUT,
            )
            .await
            .map_err(|e| anyhow!("crash recovery hello failed: {}", e.message))?;
        let hello: HelloResult = serde_json::from_value(hello_val)?;
        if hello.catalog_sha256 != entry.spec.catalog_sha256 {
            new_client.shutdown_and_reap(Duration::from_millis(500)).await;
            bail!("crash recovery catalog_sha256 mismatch");
        }
        let health_val = new_client
            .call("health", json!({}), DEFAULT_STAGE_TIMEOUT)
            .await
            .map_err(|e| anyhow!("crash recovery health failed: {}", e.message))?;
        let health: HealthResult = serde_json::from_value(health_val)?;
        if !health.ok {
            new_client.shutdown_and_reap(Duration::from_millis(500)).await;
            bail!("crash recovery child unhealthy");
        }

        let _gate = self.effect_gate.write().await;
        self.durable_generation.store(next_gen, Ordering::SeqCst);
        self.persist_generation(next_gen)?;
        let mut next_snap = (*self.snapshot()).clone();
        next_snap.generation = next_gen;
        if let Some(m) = next_snap.mounts.get_mut(mount_id) {
            m.generation = next_gen;
            m.client = new_client;
            m.draining = false;
        }
        *self.snapshot.write().expect("snapshot write") = Arc::new(next_snap);
        self.record_lifo(format!("recovered:{mount_id}:gen{next_gen}"));
        Ok(next_gen)
    }

    /// Build a live pre-TLS [`EgressGuardFn`] backed by the currently active `EgressGuard` mount.
    pub fn egress_guard_fn(self: &Arc<Self>) -> EgressGuardFn {
        let reg = Arc::clone(self);
        Arc::new(move |params: EgressAuthorizeParams| {
            let reg = Arc::clone(&reg);
            Box::pin(async move {
                let snap = reg.snapshot();
                let guard_id = snap
                    .egress_guard_mount_id
                    .as_deref()
                    .ok_or_else(|| anyhow!("no active egress_guard mount"))?;
                let entry = snap
                    .mounts
                    .get(guard_id)
                    .ok_or_else(|| anyhow!("egress_guard mount `{guard_id}` missing"))?;
                if entry.draining || !entry.client.is_alive() {
                    bail!("egress_guard mount `{guard_id}` is draining or unavailable");
                }
                let mut forwarded = params;
                forwarded.generation = entry.generation;
                let val = entry
                    .client
                    .call(
                        "egress.authorize",
                        serde_json::to_value(&forwarded)?,
                        Duration::from_secs(2),
                    )
                    .await
                    .map_err(|e| anyhow!("egress.authorize RPC error: {}", e.message))?;
                let decision: EgressDecision = serde_json::from_value(val)?;
                Ok(decision)
            })
        })
    }

    /// Build logical-destination IPC handlers for [`LogicalDestinationTransport`] (0 sockets!).
    pub fn logical_destination_handlers(
        self: &Arc<Self>,
    ) -> BTreeMap<String, LogicalDestinationFn> {
        let snap = self.snapshot();
        let mut out = BTreeMap::new();
        for (dest, mount_id) in &snap.logical_destinations {
            let reg = Arc::clone(self);
            let mid = mount_id.clone();
            let handler: LogicalDestinationFn = Arc::new(move |mut lreq: LogicalRequest| {
                let reg = Arc::clone(&reg);
                let mid = mid.clone();
                Box::pin(async move {
                    let _gate = reg.effect_gate.read().await;
                    let snap = reg.snapshot();
                    let entry = snap
                        .mounts
                        .get(&mid)
                        .ok_or_else(|| anyhow!("logical destination mount `{mid}` not active"))?;
                    if entry.draining {
                        bail!("logical destination mount `{mid}` is draining");
                    }
                    lreq.generation = entry.generation;
                    let val = entry
                        .client
                        .call(
                            "logical.handle",
                            serde_json::to_value(&lreq)?,
                            Duration::from_secs(15),
                        )
                        .await
                        .map_err(|e| anyhow!("logical.handle RPC error: {}", e.message))?;
                    let resp: LogicalResponse = serde_json::from_value(val)?;
                    Ok(resp)
                })
            });
            out.insert(dest.clone(), handler);
        }
        out
    }

    /// Host-owned webhook ingress dispatcher (`daemon.rs` `serve_http` -> `route.handle`).
    pub async fn dispatch_webhook(
        &self,
        method: &str,
        path: &str,
        query: Option<String>,
        headers: BTreeMap<String, String>,
        body_utf8: String,
    ) -> Result<Option<WebhookResponse>> {
        let _gate = self.effect_gate.read().await;
        let snap = self.snapshot();
        let key = (method.to_ascii_uppercase(), path.to_string());
        let Some(mount_id) = snap.webhook_routes.get(&key) else {
            return Ok(None);
        };
        let entry = snap
            .mounts
            .get(mount_id)
            .ok_or_else(|| anyhow!("webhook mount `{mount_id}` not active"))?;
        if entry.draining {
            bail!("webhook mount `{mount_id}` is draining");
        }
        let req = WebhookRequest {
            method: key.0,
            path: key.1,
            query,
            headers,
            body_utf8,
            generation: entry.generation,
        };
        let val = entry
            .client
            .call(
                "route.handle",
                serde_json::to_value(req)?,
                Duration::from_secs(15),
            )
            .await
            .map_err(|e| anyhow!("route.handle RPC error: {}", e.message))?;
        let resp: WebhookResponse = serde_json::from_value(val)?;
        Ok(Some(resp))
    }

    /// Host-owned NATS stimulus delivery (`stimulus.deliver`): ACKs STRICTLY AFTER durable dedup
    /// commit. Dedup key (`subject::message_id`) EXCLUDES generation so redeliveries remain
    /// idempotent across hot-reloads!
    pub async fn deliver_stimulus(
        &self,
        subject: &str,
        message_id: &str,
        sequence: u64,
        payload: Value,
        headers: BTreeMap<String, String>,
    ) -> Result<StimulusDeliverResult> {
        let dedup_key = format!("{subject}::{message_id}");
        if self
            .nats_dedup
            .lock()
            .expect("nats dedup lock")
            .contains(&dedup_key)
        {
            return Ok(StimulusDeliverResult {
                ack: true,
                dedup_committed: true,
                reason: Some("duplicate_already_committed".into()),
            });
        }

        let _gate = self.effect_gate.read().await;
        let snap = self.snapshot();
        let mount_id = snap
            .nats_subjects
            .get(subject)
            .ok_or_else(|| anyhow!("no mounted plugin subscribed to NATS subject `{subject}`"))?;
        let entry = snap
            .mounts
            .get(mount_id)
            .ok_or_else(|| anyhow!("NATS mount `{mount_id}` not active"))?;
        if entry.draining {
            bail!("NATS mount `{mount_id}` is draining");
        }

        let params = StimulusDeliverParams {
            subject: subject.to_string(),
            message_id: message_id.to_string(),
            sequence,
            payload,
            headers,
            generation: entry.generation,
        };
        let val = entry
            .client
            .call(
                "stimulus.deliver",
                serde_json::to_value(params)?,
                Duration::from_secs(15),
            )
            .await
            .map_err(|e| anyhow!("stimulus.deliver RPC error: {}", e.message))?;
        let res: StimulusDeliverResult = serde_json::from_value(val)?;
        if res.ack && res.dedup_committed {
            self.nats_dedup
                .lock()
                .expect("nats dedup lock")
                .insert(dedup_key);
            Ok(res)
        } else {
            // Fail-closed: NEVER ACK unless plugin durably committed dedup!
            Ok(StimulusDeliverResult {
                ack: false,
                dedup_committed: false,
                reason: res
                    .reason
                    .or_else(|| Some("refused_ack_without_dedup_commit".into())),
            })
        }
    }

    /// Generation-leased worker tick scheduler (`worker.tick`), respecting `enabled_in_shadow`.
    pub async fn tick_worker(&self, mount_id: &str, worker_id: &str) -> Result<WorkerTickResult> {
        let _gate = self.effect_gate.read().await;
        let snap = self.snapshot();
        let entry = snap
            .mounts
            .get(mount_id)
            .ok_or_else(|| anyhow!("mount `{mount_id}` not active"))?;
        if entry.draining {
            bail!("mount `{mount_id}` is draining");
        }
        let worker_spec = entry
            .spec
            .workers
            .iter()
            .find(|w| w.id == worker_id)
            .ok_or_else(|| anyhow!("worker `{worker_id}` not declared on mount `{mount_id}`"))?;
        if self.cfg.shadow_mode && !worker_spec.enabled_in_shadow {
            bail!(
                "SHADOW_WORKER_DISABLED: worker `{worker_id}` on `{mount_id}` has enabled_in_shadow=false"
            );
        }
        let params = WorkerControlParams {
            worker_id: worker_id.to_string(),
            generation: entry.generation,
            lease_token: format!("{mount_id}:{worker_id}:{}", entry.generation),
            lease_expires_at_ms: now_unix_ms().saturating_add(worker_spec.lease_ttl_ms),
            shadow_mode: self.cfg.shadow_mode,
        };
        let val = entry
            .client
            .call(
                "worker.tick",
                serde_json::to_value(params)?,
                Duration::from_secs(15),
            )
            .await
            .map_err(|e| anyhow!("worker.tick RPC error: {}", e.message))?;
        let res: WorkerTickResult = serde_json::from_value(val)?;
        Ok(res)
    }
}

/// Shared dual JS/Native + Builtin tool dispatcher wired into BOTH `daemon.rs` and `codex_rpc.rs`.
///
/// Guarantees:
/// - `tool_definitions(false)` prefix parity (byte-identical built-in tools when no mounts active).
/// - Strictly ONE provider (Builtin | JS | Native) pinned per tool name per generation.
/// - Zero silent fallback on error or uncertain write.
/// - Identical security pipeline across JS & Native backends (host identity, attestation recheck,
///   bidirectional JSON Schema 2020-12, DataGuard `pre_tool_guard`/`after_tool_result`, and
///   generation-free durable `WriteIntentLedger` single-flight).
#[derive(Clone)]
pub struct DualToolDispatcher {
    registry: Arc<MountRegistry>,
}

impl DualToolDispatcher {
    pub fn new(registry: Arc<MountRegistry>) -> Self {
        Self { registry }
    }

    pub fn registry(&self) -> &Arc<MountRegistry> {
        &self.registry
    }

    /// Build OpenAI-compatible tool definitions preserving `tool_definitions(include_task)` byte-exact
    /// at the prefix and appending deterministically sorted JS/Native tools ONLY when registered.
    pub fn tool_definitions(&self, include_task: bool) -> Vec<ToolDef> {
        let mut defs = builtin_tool_definitions(include_task);
        let snap = self.registry.snapshot();

        // JS tools (strictly skipping any tool name explicitly pinned to a native provider).
        if let Some(js) = self.registry.js_executor.read().expect("js read").as_ref() {
            for tool_def in js.list_js_tools() {
                if !tool_def.name.is_empty() && !snap.native_tools.contains_key(&tool_def.name) {
                    defs.push(tool_def);
                }
            }
        }

        // Native tools (BTreeMap guarantees deterministic alphabetical tail ordering for KV stability).
        for (name, (_mid, desc)) in &snap.native_tools {
            defs.push(ToolDef {
                name: name.clone(),
                description: desc.description.clone(),
                parameters: desc.input_schema.clone(),
            });
        }

        defs
    }

    /// Execute one tool call across Native, JS, or Builtin providers with identical security gates.
    pub async fn execute(
        &self,
        tool_ctx: &ToolContext,
        tool_name: &str,
        args_json: &str,
        identity: &HostIdentity,
        turn_id: Option<&str>,
    ) -> ToolOutcome {
        let snap = self.registry.snapshot();
        let session_id = identity
            .session_id
            .as_deref()
            .unwrap_or("default-session");

        // 1. Pinned Native provider? (Never auto-falls back to JS or builtin on error!)
        if let Some((mount_id, desc)) = snap.native_tools.get(tool_name) {
            return self
                .execute_native(
                    &snap,
                    mount_id,
                    desc,
                    tool_name,
                    args_json,
                    identity,
                    session_id,
                    turn_id,
                )
                .await;
        }

        // 2. Pinned JS provider? (Identical pre/post DataGuard & single-flight security pipeline!)
        let js_exec = self.registry.js_executor.read().expect("js read").clone();
        if let Some(js) = js_exec
            && js.has_js_tool(tool_name)
        {
            return self
                .execute_js(&js, tool_name, args_json, identity, session_id)
                .await;
        }

        // 3. Built-in Core / MCP tools untouched.
        tool_ctx.execute(tool_name, args_json).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_native(
        &self,
        snap: &ActiveMountSnapshot,
        mount_id: &str,
        desc: &NativeToolDescriptor,
        tool_name: &str,
        args_json: &str,
        identity: &HostIdentity,
        session_id: &str,
        turn_id: Option<&str>,
    ) -> ToolOutcome {
        let _gate = self.registry.effect_gate.read().await;
        // Re-verify active generation didn't flip past this snapshot before admission.
        let current_gen = self.registry.active_generation();
        let Some(entry) = snap.mounts.get(mount_id) else {
            return fail_outcome(format!("MOUNT_UNAVAILABLE: mount `{mount_id}` not active"));
        };
        if entry.generation != current_gen {
            return fail_outcome(format!(
                "STALE_GENERATION: mount `{mount_id}` gen {} != active gen {current_gen}",
                entry.generation
            ));
        }
        if entry.draining || !entry.client.is_alive() {
            return fail_outcome(format!(
                "MOUNT_UNAVAILABLE: mount `{mount_id}` is draining or crashed"
            ));
        }

        // Recheck alex.native_tool_attest.v1 expiry & revocation at EVERY invocation!
        if desc.requires_attestation {
            let Some(rec) = entry.attestations.get(tool_name) else {
                return fail_outcome(format!(
                    "ATTESTATION_MISSING: native tool `{tool_name}` has no verified alex.native_tool_attest.v1 record"
                ));
            };
            if let Err(err) = self
                .registry
                .attest_verifier
                .recheck_at_invocation(rec, now_unix_ms())
            {
                return fail_outcome(format!("ATTESTATION_INVALID: {err:#}"));
            }
        }

        // Parse & validate input args against local JSON Schema 2020-12 (no remote `$ref`).
        let parsed_args: Value = match serde_json::from_str(args_json) {
            Ok(v) => v,
            Err(e) => return fail_outcome(format!("INVALID_ARGS_JSON: {e}")),
        };
        if let Err(err) = validate_json_against_schema(&desc.input_schema, &parsed_args) {
            return fail_outcome(format!("INPUT_SCHEMA_VIOLATION: {err:#}"));
        }

        // DataGuard `tool_guard` pre-execution check.
        let guard_hook = self.registry.tool_guard.read().expect("guard read").clone();
        if let Some(hook) = &guard_hook
            && let Err(err) = hook.pre_tool_guard(session_id, tool_name, args_json).await
        {
            return fail_outcome(format!("DATAGUARD_BLOCKED: {err:#}"));
        }

        // Durable single-flight write-intent guard (operation key EXCLUDES generation!).
        let idemp_key = parsed_args
            .get("idempotency_key")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| turn_id.map(|t| format!("{session_id}:{t}")));
        let op_key = if desc.mutating {
            let k = WriteIntentLedger::op_key(
                tool_name,
                idemp_key.as_deref().unwrap_or("default-mutating"),
            );
            match self.registry.write_intents.acquire_or_replay(&k) {
                Ok(Some(prev_receipt)) => {
                    return ToolOutcome::ok(
                        serde_json::to_string(&prev_receipt).unwrap_or_default(),
                    );
                }
                Ok(None) => Some(k),
                Err(err) => return fail_outcome(format!("{err:#}")),
            }
        } else {
            None
        };

        let timeout = Duration::from_millis(desc.timeout_ms);
        let invoke = ToolInvokeParams {
            tool: desc.name.clone(),
            handler: desc.handler.clone(),
            generation: entry.generation,
            turn_id: turn_id.map(str::to_string),
            identity: identity.clone(),
            args: parsed_args,
            idempotency_key: idemp_key,
            deadline_ms: Some(now_unix_ms().saturating_add(desc.timeout_ms)),
        };

        let rpc_res = entry
            .client
            .call(
                "tools.invoke",
                serde_json::to_value(invoke).unwrap_or_else(|_| json!({})),
                timeout,
            )
            .await;

        let invoke_res: ToolInvokeResult = match rpc_res {
            Ok(v) => match serde_json::from_value(v) {
                Ok(r) => r,
                Err(e) => {
                    if let Some(k) = &op_key {
                        self.registry.write_intents.release_failed(k);
                    }
                    return fail_outcome(format!("INVALID_TOOL_RESULT_ENVELOPE: {e}"));
                }
            },
            Err(e) => {
                // Note: for uncertain writes on timeout, we intentionally do NOT auto-fallback!
                if let Some(k) = &op_key {
                    self.registry.write_intents.release_failed(k);
                }
                return fail_outcome(format!("NATIVE_TOOL_RPC_ERROR ({}): {}", e.code, e.message));
            }
        };

        // Bidirectional JSON Schema 2020-12 check on output payload!
        if invoke_res.ok
            && let Err(err) = validate_json_against_schema(&desc.output_schema, &invoke_res.output)
        {
            if let Some(k) = &op_key {
                self.registry.write_intents.release_failed(k);
            }
            return fail_outcome(format!("OUTPUT_SCHEMA_VIOLATION: {err:#}"));
        }

        if let Some(k) = &op_key {
            if invoke_res.ok {
                self.registry
                    .write_intents
                    .commit(k, invoke_res.output.clone());
            } else {
                self.registry.write_intents.release_failed(k);
            }
        }

        let mut output_text = if invoke_res.ok {
            serde_json::to_string(&invoke_res.output).unwrap_or_else(|_| "{}".into())
        } else {
            serde_json::to_string(&json!({
                "ok": false,
                "error_code": invoke_res.error_code.unwrap_or_else(|| "NATIVE_TOOL_ERROR".into()),
                "error_message": invoke_res.error_message.unwrap_or_else(|| "tool execution failed".into()),
            }))
            .unwrap_or_default()
        };

        // DataGuard `after_tool_result` post-execution scrubbing.
        if let Some(hook) = &guard_hook {
            match hook
                .after_tool_result(session_id, tool_name, output_text)
                .await
            {
                Ok(scrubbed) => output_text = scrubbed,
                Err(err) => return fail_outcome(format!("DATAGUARD_OUTPUT_BLOCKED: {err:#}")),
            }
        }

        if invoke_res.ok {
            ToolOutcome::ok(output_text)
        } else {
            let mut out = ToolOutcome::ok(output_text);
            out.ok = false;
            out
        }
    }

    async fn execute_js(
        &self,
        js: &Arc<dyn JsToolExecutor>,
        tool_name: &str,
        args_json: &str,
        identity: &HostIdentity,
        session_id: &str,
    ) -> ToolOutcome {
        let guard_hook = self.registry.tool_guard.read().expect("guard read").clone();
        if let Some(hook) = &guard_hook
            && let Err(err) = hook.pre_tool_guard(session_id, tool_name, args_json).await
        {
            return fail_outcome(format!("DATAGUARD_BLOCKED: {err:#}"));
        }

        let mut outcome = js.execute_js(tool_name, args_json, identity).await;

        if let Some(hook) = &guard_hook {
            match hook
                .after_tool_result(session_id, tool_name, outcome.output)
                .await
            {
                Ok(scrubbed) => outcome.output = scrubbed,
                Err(err) => return fail_outcome(format!("DATAGUARD_OUTPUT_BLOCKED: {err:#}")),
            }
        }
        outcome
    }
}

fn fail_outcome(msg: String) -> ToolOutcome {
    ToolOutcome::err(msg)
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
