//! Atomic generation hot-swap (`N -> N+1`), shared Dual JS/Native tool dispatcher,
//! durable write-intent/dedup stores (keyed WITHOUT generation), webhook/NATS ingress,
//! generation-leased worker scheduler, and redacted read-only mount status view.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alex_agentd::alex_llm::ToolDef;
use alex_harness::tools::{
    ToolContext, ToolOutcome,
    tool_definitions_with_capabilities as builtin_tool_definitions_with_capabilities,
};
use alex_mount_abi::{
    EgressAuthorizeParams, EgressDecision, HealthResult, HelloParams, HelloResult, HostIdentity,
    LogicalRequest, LogicalResponse, MOUNT_ABI_VERSION, MountCapability, MountSpec, MountsFile,
    NativeToolAttestFlags, NativeToolAttestPayload, NativeToolAttestationRecord,
    NativeToolDescriptor, StimulusDeliverParams, StimulusDeliverResult, ToolInvokeParams,
    ToolInvokeResult, ToolsListResult, WebhookRequest, WebhookResponse, WorkerControlParams,
    WorkerTickResult, compute_catalog_sha256, compute_grants_sha256, compute_tool_schema_sha256,
    validate_json_against_schema,
};
use alex_organ::lifecycle::{AttachedOrgan, CoeffectSnapshot, OrganLifecycle, OrganManager, OrganState};
use alex_organ::manifest::OrganVerificationPolicy;
use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{RwLock as AsyncRwLock, watch};

use crate::mount::attest::{NativeAttestationVerifier, RollbackGuard, TrustKeyStore};
use crate::mount::broker::{
    EgressGuardFn, HostBlobStore, HostEgressBroker, LogicalDestinationFn,
};
use crate::mount::host::{
    BlobReadCallback, HostHttpCallback, HostMediaFetchCallback, MAX_MOUNT_DRAIN_TIMEOUT,
    MountHostCallbacks, MountLaunchConfig, MountOrganHost, MountRpcClient,
    launch_verified_mount_binary_with_callbacks,
};

pub const DEFAULT_STAGE_TIMEOUT: Duration = Duration::from_secs(5);
/// Hard cap on webhook UTF-8 body forwarded inside a 64 KiB NDJSON `route.handle` RPC frame.
pub const MAX_WEBHOOK_RPC_BODY_BYTES: usize = 48 * 1024;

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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedWriteIntents {
    #[serde(default)]
    in_flight: BTreeSet<String>,
    #[serde(default)]
    uncertain: BTreeMap<String, String>,
    #[serde(default)]
    committed: BTreeMap<String, Value>,
}

#[derive(Debug, Default)]
struct WriteIntentInner {
    in_flight: BTreeSet<String>,
    uncertain: BTreeMap<String, String>,
    committed: BTreeMap<String, Value>,
}

/// Atomic single-lock durable write-intent ledger whose unique keys **EXCLUDE `generation`**
/// so in-flight claims, uncertain-write fences, and receipts survive `N -> N+1` hot-reloads
/// AND process restarts intact (any leftover `in_flight` on restart loads as `uncertain`).
#[derive(Debug, Default)]
pub struct WriteIntentLedger {
    path: Option<PathBuf>,
    inner: StdMutex<WriteIntentInner>,
}

impl WriteIntentLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn load_or_create(path: PathBuf) -> Result<Self> {
        let mut inner = WriteIntentInner::default();
        if path.is_file() {
            let raw = fs::read_to_string(&path)
                .with_context(|| format!("reading write intents {}", path.display()))?;
            let persisted: PersistedWriteIntents = serde_json::from_str(&raw)
                .with_context(|| format!("parsing write intents {}", path.display()))?;
            inner.committed = persisted.committed;
            inner.uncertain = persisted.uncertain;
            for k in persisted.in_flight {
                inner
                    .uncertain
                    .entry(k)
                    .or_insert_with(|| "host_restarted_mid_write".into());
            }
        }
        Ok(Self {
            path: Some(path),
            inner: StdMutex::new(inner),
        })
    }

    fn persist_snapshot(path: &Option<PathBuf>, inner: &WriteIntentInner) -> Result<()> {
        let Some(path) = path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let payload = PersistedWriteIntents {
            in_flight: inner.in_flight.clone(),
            uncertain: inner.uncertain.clone(),
            committed: inner.committed.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&payload)?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, &bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn op_key(tool_name: &str, idempotency_key: &str) -> String {
        format!("{tool_name}::{idempotency_key}")
    }

    pub fn acquire_or_replay(&self, key: &str) -> Result<Option<Value>> {
        let mut g = self.inner.lock().expect("write intent lock");
        if let Some(prev) = g.committed.get(key).cloned() {
            return Ok(Some(prev));
        }
        if let Some(reason) = g.uncertain.get(key) {
            bail!(
                "UNCERTAIN_WRITE_FENCED: operation `{key}` is fenced after an ambiguous outcome ({reason}); reconcile before retrying"
            );
        }
        if g.in_flight.contains(key) {
            bail!("SINGLE_FLIGHT_CONFLICT: operation `{key}` is already in-flight");
        }
        g.in_flight.insert(key.to_string());
        if let Err(err) = Self::persist_snapshot(&self.path, &g) {
            g.in_flight.remove(key);
            return Err(err.context("persisting durable in_flight write claim"));
        }
        Ok(None)
    }

    pub fn commit(&self, key: &str, receipt: Value) -> Result<()> {
        let mut g = self.inner.lock().expect("write intent lock");
        let prev_comm = g.committed.insert(key.to_string(), receipt);
        let prev_unc = g.uncertain.remove(key);
        let was_flight = g.in_flight.remove(key);
        if let Err(err) = Self::persist_snapshot(&self.path, &g) {
            match prev_comm {
                Some(v) => {
                    g.committed.insert(key.to_string(), v);
                }
                None => {
                    g.committed.remove(key);
                }
            }
            if let Some(u) = prev_unc {
                g.uncertain.insert(key.to_string(), u);
            } else if was_flight {
                g.uncertain
                    .insert(key.to_string(), "commit_persist_failed".into());
            }
            return Err(err.context("persisting committed write receipt"));
        }
        Ok(())
    }

    pub fn mark_uncertain(&self, key: &str, reason: impl Into<String>) -> Result<()> {
        let mut g = self.inner.lock().expect("write intent lock");
        g.uncertain.insert(key.to_string(), reason.into());
        g.in_flight.remove(key);
        Self::persist_snapshot(&self.path, &g)
    }

    pub fn release_unstarted(&self, key: &str) {
        let mut g = self.inner.lock().expect("write intent lock");
        g.in_flight.remove(key);
        let _ = Self::persist_snapshot(&self.path, &g);
    }

    pub fn has_committed(&self, key: &str) -> bool {
        self.inner
            .lock()
            .expect("write intent lock")
            .committed
            .contains_key(key)
    }

    pub fn is_uncertain(&self, key: &str) -> bool {
        self.inner
            .lock()
            .expect("write intent lock")
            .uncertain
            .contains_key(key)
    }
}

struct WriteClaimGuard {
    ledger: Arc<WriteIntentLedger>,
    key: Option<String>,
}

impl WriteClaimGuard {
    fn new(ledger: Arc<WriteIntentLedger>, key: String) -> Self {
        Self {
            ledger,
            key: Some(key),
        }
    }

    fn commit(mut self, receipt: Value) -> Result<()> {
        if let Some(k) = self.key.take() {
            self.ledger.commit(&k, receipt)?;
        }
        Ok(())
    }

    fn mark_uncertain(mut self, reason: impl Into<String>) {
        if let Some(k) = self.key.take() {
            let _ = self.ledger.mark_uncertain(&k, reason);
        }
    }
}

impl Drop for WriteClaimGuard {
    fn drop(&mut self) {
        if let Some(k) = self.key.take() {
            let _ = self
                .ledger
                .mark_uncertain(&k, "caller_future_cancelled_mid_write");
        }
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
    fn is_js_mutating(&self, _tool_name: &str) -> bool {
        false
    }
    /// Whether the JS tool's own parameter schema explicitly declares `idempotency_key` as a
    /// business argument. Defaults to `false`, so host-consumed `idempotency_key` is stripped
    /// before invoking QuickJS `run(args, ctx)` (preventing `additionalProperties: false`
    /// rejections on `httpWrite: true` tools).
    fn js_accepts_idempotency_key_arg(&self, _tool_name: &str) -> bool {
        false
    }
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
    pub attestations: BTreeMap<String, (NativeToolAttestationRecord, Vec<u8>)>,
    pub draining: bool,
}

/// Immutable snapshot of all active mounts, routes, tools, and logical destinations.
/// Published atomically between turns via `RwLock<Arc<ActiveMountSnapshot>>`.
#[derive(Clone, Default)]
pub struct ActiveMountSnapshot {
    pub generation: u64,
    /// Exact acquisition order of mount IDs so LIFO teardown unwinds in true reverse acquisition order.
    pub mount_order: Vec<String>,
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
    /// Live `AttachedOrgan` teardown handles owned by this snapshot (`organ_id -> handle`).
    /// Published atomically with the snapshot and detached strictly during LIFO teardown.
    #[allow(clippy::type_complexity)]
    pub(crate) attached_organs:
        BTreeMap<String, Arc<StdMutex<Option<(AttachedOrgan, MountOrganHost)>>>>,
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
    /// Explicit mount-generation provider map (`tool_name -> "native" | "js"`, native wins strictly).
    #[serde(default)]
    pub tool_providers: BTreeMap<String, String>,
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
    blob_store: Arc<HostBlobStore>,
    durable_generation: AtomicU64,
    gen_tx: watch::Sender<u64>,
    snapshot: StdRwLock<Arc<ActiveMountSnapshot>>,
    /// Serializes final effect admission (read lock) against atomic generation flip (write lock).
    effect_gate: AsyncRwLock<()>,
    /// Durable NATS dedup set keyed by `<subject>::<message_id>` (EXCLUDES generation!).
    nats_dedup: StdMutex<BTreeSet<String>>,
    /// Single-flight lock preventing concurrent NATS deliveries for the same `<subject>::<message_id>`.
    nats_in_flight: StdMutex<BTreeSet<String>>,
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
        let trust_path = std::env::var_os("ALEX_MOUNT_TRUST_KEYS")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| cfg.data_dir.join("trust_keys.json"));
        let trust_store = if trust_path.is_file() {
            TrustKeyStore::load_from_file(&trust_path)?
        } else {
            TrustKeyStore::new()
        };
        let attest_verifier = Arc::new(NativeAttestationVerifier::new());
        let signers_path = std::env::var_os("ALEX_MOUNT_ATTEST_SIGNERS")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| cfg.data_dir.join("attest_signers.json"));
        if signers_path.is_file() {
            attest_verifier.load_signers_from_file(&signers_path)?;
        }
        // Single atomic state file holding durable generation + anti-rollback/anti-replay state.
        let state_path = cfg.data_dir.join("mount_state.json");
        if !state_path.is_file()
            && (cfg.data_dir.join("mount_generation.json").is_file()
                || cfg.data_dir.join("mount_rollback.json").is_file())
        {
            bail!(
                "legacy split mount_generation.json/mount_rollback.json found in {} without consolidated mount_state.json (fail-closed to prevent rollback history reset)",
                cfg.data_dir.display()
            );
        }
        let rollback = RollbackGuard::load_or_create(state_path)?;
        let initial_gen = rollback.durable_generation();
        let write_intents =
            Arc::new(WriteIntentLedger::load_or_create(cfg.data_dir.join("mount_write_intents.json"))?);
        let dedup_path = cfg.data_dir.join("mount_nats_dedup.json");
        let nats_dedup_init: BTreeSet<String> = if dedup_path.is_file() {
            fs::read_to_string(&dedup_path)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default()
        } else {
            BTreeSet::new()
        };
        let (gen_tx, _) = watch::channel(initial_gen);
        Ok(Arc::new(Self {
            cfg,
            trust_keys: StdRwLock::new(trust_store),
            rollback,
            attest_verifier,
            write_intents,
            blob_store: Arc::new(HostBlobStore::new()),
            durable_generation: AtomicU64::new(initial_gen),
            gen_tx,
            snapshot: StdRwLock::new(Arc::new(ActiveMountSnapshot {
                generation: initial_gen,
                ..ActiveMountSnapshot::default()
            })),
            effect_gate: AsyncRwLock::new(()),
            nats_dedup: StdMutex::new(nats_dedup_init),
            nats_in_flight: StdMutex::new(BTreeSet::new()),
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

    pub fn blob_store(&self) -> Arc<HostBlobStore> {
        Arc::clone(&self.blob_store)
    }

    pub fn is_shadow_mode(&self) -> bool {
        self.cfg.shadow_mode
    }

    pub fn subscribe_generation(&self) -> watch::Receiver<u64> {
        self.gen_tx.subscribe()
    }

    pub fn set_js_executor(&self, exec: Arc<dyn JsToolExecutor>) {
        *self.js_executor.write().expect("js_executor lock") = Some(exec);
    }

    pub fn has_js_executor(&self) -> bool {
        self.js_executor.read().expect("js_executor read").is_some()
    }

    /// Explicit mount-generation tool provider map (`tool_name -> "native" | "js"`).
    /// Native tools strictly own their name; JS-only tools appear as `"js"`.
    pub fn tool_provider_map(&self) -> BTreeMap<String, String> {
        let snap = self.snapshot();
        let mut providers = BTreeMap::new();
        if let Some(js) = self.js_executor.read().expect("js read").as_ref() {
            for def in js.list_js_tools() {
                providers.insert(def.name, "js".to_string());
            }
        }
        for name in snap.native_tools.keys() {
            providers.insert(name.clone(), "native".to_string());
        }
        providers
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
        let tool_providers = self.tool_provider_map();
        MountStatusView {
            schema: MOUNT_ABI_VERSION.into(),
            active_generation: snap.generation,
            shadow_mode: self.cfg.shadow_mode,
            mount_count: mounts.len(),
            egress_guard_active: snap.egress_guard_mount_id.is_some(),
            tool_providers,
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
        self.stage_and_activate_inner(
            mounts_file,
            publisher_pubkey_hex,
            manifest_digest,
            tenant,
            service,
            clients_by_mount_id,
            attestations_by_tool,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn stage_and_activate_inner(
        &self,
        mounts_file: MountsFile,
        publisher_pubkey_hex: &str,
        manifest_digest: &str,
        tenant: &str,
        service: &str,
        clients_by_mount_id: HashMap<String, Arc<MountRpcClient>>,
        attestations_by_tool: BTreeMap<String, NativeToolAttestationRecord>,
        mut attached_organ: Option<(String, AttachedOrgan, MountOrganHost)>,
    ) -> Result<u64> {
        let cleanup_organ = |opt: &mut Option<(String, AttachedOrgan, MountOrganHost)>| {
            if let Some((_, mut att, host)) = opt.take() {
                let _ = OrganManager.detach(&mut att, &host);
            }
        };
        if let Err(err) = mounts_file.validate() {
            cleanup_organ(&mut attached_organ);
            return Err(err);
        }

        // 1. Verify external host-provisioned Ed25519 publisher scope + monotonic anti-rollback.
        {
            let tk = self.trust_keys.read().expect("trust keys read");
            if let Err(err) = tk.verify_publisher_scope(
                &mounts_file.publisher,
                &mounts_file.organ_id,
                publisher_pubkey_hex,
            ) {
                cleanup_organ(&mut attached_organ);
                return Err(err);
            }
        }
        if let Err(err) = self.rollback.check_fresh(
            &mounts_file.publisher,
            &mounts_file.organ_id,
            mounts_file.release_sequence,
            manifest_digest,
        ) {
            cleanup_organ(&mut attached_organ);
            return Err(err);
        }

        let prev_gen = self.active_generation();
        let next_gen = prev_gen.saturating_add(1);
        let now_ms = now_unix_ms();

        // Builtin tool names (including privileged capability & subagent tools) cannot be shadowed by mounted plugins.
        let mut builtin_names: BTreeSet<String> = builtin_tool_definitions_with_capabilities(true, true)
            .into_iter()
            .map(|td| td.name)
            .collect();
        builtin_names.insert("spawn_agent".to_string());
        builtin_names.insert("self_diagnose".to_string());

        // 2. Stage N+1 inert: hello -> health -> tools.list -> catalog_sha256 -> attestation verify.
        let mut staged_order: Vec<String> = Vec::new();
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
                    let shadows_js_tool = self
                        .js_executor
                        .read()
                        .expect("js read")
                        .as_ref()
                        .is_some_and(|js| js.has_js_tool(&tool.name));
                    let restricted_flags = tool.mutating
                        || tool.allow_pii_unscrub
                        || !tool.secrets.is_empty()
                        || spec.grants.allow_http_write
                        || spec.grants.allow_pii_unscrub
                        || !spec.grants.secrets.is_empty();
                    let must_attest = tool.requires_attestation || restricted_flags || shadows_js_tool;
                    if must_attest {
                        let ref_digest = spec.attestation_refs.get(&tool.name).ok_or_else(|| {
                            anyhow!(
                                "ATTESTATION_REQUIRED: native tool `{}` (requires_attestation={}, restricted={}, shadows_js={}) requires attestation_refs entry in mounts.json (fail-closed)",
                                tool.name,
                                tool.requires_attestation,
                                restricted_flags,
                                shadows_js_tool
                            )
                        })?;
                        let rec = attestations_by_tool.get(&tool.name).ok_or_else(|| {
                            anyhow!(
                                "ATTESTATION_REQUIRED: native tool `{}` requires signed alex.native_tool_attest.v1 record (fail-closed)",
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
                        let verified_pubkey = self.attest_verifier.verify_at_activation(
                            rec,
                            &expected_payload,
                            ref_digest,
                            now_ms,
                        )?;
                        mount_attestations.insert(tool.name.clone(), (rec.clone(), verified_pubkey));
                    }
                    let mut effective_tool = tool.clone();
                    if must_attest {
                        effective_tool.requires_attestation = true;
                    }
                    staged_tools.insert(tool.name.clone(), (spec.id.clone(), effective_tool));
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

                staged_order.push(spec.id.clone());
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

            // Refuse activation whenever ANY mount requires egress mediation OR declares outbound
            // egress grants (`egress_hosts` / `allow_http_write`) without an active `egress_guard`!
            let needs_guard = staged_mounts.values().any(|m| {
                m.spec.grants.require_egress_guard
                    || !m.spec.grants.egress_hosts.is_empty()
                    || m.spec.grants.allow_http_write
            });
            if needs_guard && staged_egress_guard.is_none() {
                bail!(
                    "refusing activation: mount declares egress grants or require_egress_guard=true with no active egress_guard mount (fail-closed)"
                );
            }
            Ok(())
        }
        .await;

        if let Err(err) = stage_res {
            for spec in mounts_file.mounts.iter().rev() {
                if let Some(c) = clients_by_mount_id.get(&spec.id) {
                    c.shutdown_and_reap(Duration::from_millis(500)).await;
                }
            }
            cleanup_organ(&mut attached_organ);
            return Err(err);
        }

        let prev_snapshot = {
            let _gate = self.effect_gate.write().await;
            let live_gen = self.durable_generation.load(Ordering::SeqCst);
            if live_gen != prev_gen {
                for spec in mounts_file.mounts.iter().rev() {
                    if let Some(c) = clients_by_mount_id.get(&spec.id) {
                        c.shutdown_and_reap(Duration::from_millis(500)).await;
                    }
                }
                cleanup_organ(&mut attached_organ);
                bail!(
                    "concurrent mount generation CAS conflict: expected {prev_gen}, saw {live_gen}"
                );
            }
            if let Err(err) = self.rollback.commit_generation_and_release(
                next_gen,
                &mounts_file.publisher,
                &mounts_file.organ_id,
                mounts_file.release_sequence,
                manifest_digest,
            ) {
                for spec in mounts_file.mounts.iter().rev() {
                    if let Some(c) = clients_by_mount_id.get(&spec.id) {
                        c.shutdown_and_reap(Duration::from_millis(500)).await;
                    }
                }
                cleanup_organ(&mut attached_organ);
                return Err(err);
            }

            let mut next_attached = BTreeMap::new();
            if let Some((oid, att, host)) = attached_organ.take() {
                next_attached.insert(oid, Arc::new(StdMutex::new(Some((att, host)))));
            }
            let new_snap = Arc::new(ActiveMountSnapshot {
                generation: next_gen,
                mount_order: staged_order,
                mounts: staged_mounts,
                native_tools: staged_tools,
                webhook_routes: staged_routes,
                nats_subjects: staged_subjects,
                logical_destinations: staged_logical,
                egress_guard_mount_id: staged_egress_guard,
                attached_organs: next_attached,
            });
            self.durable_generation.store(next_gen, Ordering::SeqCst);
            let mut w = self.snapshot.write().expect("snapshot write");
            let prev = std::mem::replace(&mut *w, new_snap);
            let _ = self.gen_tx.send(next_gen);
            prev
        };

        // 4. Drain generation N (<= 5s), stop N workers, and execute LIFO teardown + organ detach.
        self.teardown_snapshot_lifo(&prev_snapshot).await;

        Ok(next_gen)
    }

    /// Build the full [`MountHostCallbacks`] bundle (`host.http.send`, `host.media.fetch`, and
    /// `blob.read`) wired to this registry's egress broker and TTL-scoped [`HostBlobStore`].
    pub fn host_callbacks_for(
        self: &Arc<Self>,
        grants: alex_mount_abi::MountGrants,
    ) -> Result<MountHostCallbacks> {
        Ok(MountHostCallbacks {
            http_send: Some(self.host_http_callback_for(grants.clone())?),
            media_fetch: Some(self.host_media_fetch_callback_for()?),
            blob_read: Some(self.host_blob_read_callback()),
        })
    }

    /// Build a host-mediated `host.media.fetch` callback enforcing HTTPS exact allowlist,
    /// pre-TLS `egress.authorize`, public DNS pinning, PQ TLS 1.3, and `<= 2 MiB` blob storage.
    pub fn host_media_fetch_callback_for(self: &Arc<Self>) -> Result<HostMediaFetchCallback> {
        let shadow_policy = alex_tools_js::transport::ShadowNetworkPolicy::from_env_and_flags(
            self.cfg.shadow_mode,
            None,
            None,
        )?;
        let broker = Arc::new(HostEgressBroker::new(
            alex_tools_js::transport::SecretResolver::default(),
            shadow_policy,
            Some(self.egress_guard_fn()),
            false,
        )?);
        let reg = Arc::clone(self);
        Ok(Arc::new(move |mount_id, req_gen, mreq| {
            let broker = Arc::clone(&broker);
            let reg = Arc::clone(&reg);
            Box::pin(async move {
                let snap = reg.snapshot();
                let Some(origin_mount) = snap.mounts.get(&mount_id) else {
                    return Err(alex_mount_abi::RpcError::new(
                        alex_mount_abi::frame::error_codes::STALE_GENERATION,
                        format!("unknown or unmounted mount `{mount_id}` for host.media.fetch"),
                    ));
                };
                if origin_mount.generation != req_gen {
                    return Err(alex_mount_abi::RpcError::new(
                        alex_mount_abi::frame::error_codes::STALE_GENERATION,
                        format!(
                            "stale host.media.fetch generation {req_gen} for mount `{mount_id}` (active {})",
                            origin_mount.generation
                        ),
                    ));
                }
                let grants = origin_mount.spec.grants.clone();
                broker
                    .fetch_media_verified(&mount_id, req_gen, &grants, &mreq, &reg.blob_store)
                    .await
                    .map_err(|e| {
                        alex_mount_abi::RpcError::new(
                            alex_mount_abi::frame::error_codes::EGRESS_DENIED,
                            format!("{e:#}"),
                        )
                    })
            })
        }))
    }

    /// Build a host-mediated `blob.read` callback serving bounded `<= 32 KiB` base64 chunks
    /// strictly scoped to the owning `(mount_id, generation)` and TTL.
    pub fn host_blob_read_callback(self: &Arc<Self>) -> BlobReadCallback {
        let reg = Arc::clone(self);
        Arc::new(move |mount_id, req_gen, breq| {
            let reg = Arc::clone(&reg);
            Box::pin(async move {
                let snap = reg.snapshot();
                let Some(origin_mount) = snap.mounts.get(&mount_id) else {
                    return Err(alex_mount_abi::RpcError::new(
                        alex_mount_abi::frame::error_codes::STALE_GENERATION,
                        format!("unknown or unmounted mount `{mount_id}` for blob.read"),
                    ));
                };
                if origin_mount.generation != req_gen {
                    return Err(alex_mount_abi::RpcError::new(
                        alex_mount_abi::frame::error_codes::STALE_GENERATION,
                        format!(
                            "stale blob.read generation {req_gen} for mount `{mount_id}` (active {})",
                            origin_mount.generation
                        ),
                    ));
                }
                reg.blob_store
                    .read_chunk(&mount_id, req_gen, &breq)
                    .map_err(|e| {
                        alex_mount_abi::RpcError::new(
                            alex_mount_abi::frame::error_codes::INVALID_PARAMS,
                            format!("{e:#}"),
                        )
                    })
            })
        })
    }

    /// Build a host-mediated `host.http.send` callback that unconditionally enforces
    /// `HostEgressBroker::send_verified` (`authorize_pre_tls` + `ShadowNetworkPolicy` +
    /// `redirects=off` + blind secret injection + response scrubbing) for every plugin outbound call.
    pub fn host_http_callback_for(
        self: &Arc<Self>,
        grants: alex_mount_abi::MountGrants,
    ) -> Result<HostHttpCallback> {
        let shadow_policy = alex_tools_js::transport::ShadowNetworkPolicy::from_env_and_flags(
            self.cfg.shadow_mode,
            None,
            None,
        )?;
        let broker = Arc::new(HostEgressBroker::new(
            alex_tools_js::transport::SecretResolver::default(),
            shadow_policy,
            Some(self.egress_guard_fn()),
            false,
        )?);
        let reg = Arc::clone(self);
        Ok(Arc::new(move |mount_id, req_gen, hreq| {
            let broker = Arc::clone(&broker);
            let _fallback_grants = grants.clone();
            let reg = Arc::clone(&reg);
            Box::pin(async move {
                let snap = reg.snapshot();
                // Bind `req_gen` strictly to the originating `mount_id` so a stale generation of
                // one mount can never borrow a live sibling mount's generation.
                let Some(origin_mount) = snap.mounts.get(&mount_id) else {
                    return Err(alex_mount_abi::RpcError::new(
                        alex_mount_abi::frame::error_codes::STALE_GENERATION,
                        format!("unknown or unmounted mount `{mount_id}` for host.http.send"),
                    ));
                };
                if origin_mount.generation != req_gen {
                    return Err(alex_mount_abi::RpcError::new(
                        alex_mount_abi::frame::error_codes::STALE_GENERATION,
                        format!(
                            "stale host.http.send generation {req_gen} for mount `{mount_id}` (active {})",
                            origin_mount.generation
                        ),
                    ));
                }
                let grants = origin_mount.spec.grants.clone();
                let body_bytes = hreq.body.as_ref().map(|v| match v {
                    Value::String(s) => s.as_bytes().to_vec(),
                    other => serde_json::to_vec(other).unwrap_or_default(),
                });

                let canon = crate::mount::broker::canonicalize_egress_request(
                    &hreq.method,
                    &hreq.url,
                    body_bytes.as_deref(),
                )
                .map_err(|e| {
                    alex_mount_abi::RpcError::new(
                        alex_mount_abi::frame::error_codes::EGRESS_DENIED,
                        format!("{e:#}"),
                    )
                })?;
                if grants
                    .logical_destinations
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(&canon.host))
                {
                    // Resolve the target logical mount from the EXACT SAME admission snapshot so
                    // generation admission and logical routing cannot skew across a hot-swap.
                    let target_mount = snap
                        .logical_destinations
                        .get(&canon.host)
                        .and_then(|mid| snap.mounts.get(mid))
                        .cloned()
                        .ok_or_else(|| {
                            alex_mount_abi::RpcError::new(
                                alex_mount_abi::frame::error_codes::EGRESS_DENIED,
                                format!(
                                    "logical destination `{}` has no active local native handler",
                                    canon.host
                                ),
                            )
                        })?;
                    broker
                        .authorize_pre_tls(
                            &hreq.caller_tool,
                            req_gen,
                            &grants,
                            &hreq.method,
                            &hreq.url,
                            body_bytes.as_deref(),
                        )
                        .await
                        .map_err(|e| {
                            alex_mount_abi::RpcError::new(
                                alex_mount_abi::frame::error_codes::EGRESS_DENIED,
                                format!("{e:#}"),
                            )
                        })?;
                    let mut plain_headers = BTreeMap::new();
                    for (k, v) in &hreq.headers {
                        if let Some(s) = v.as_str() {
                            plain_headers.insert(k.to_ascii_lowercase(), s.to_string());
                        }
                    }
                    let lreq = LogicalRequest {
                        destination: canon.host,
                        method: canon.method,
                        path: canon.normalized_path,
                        query: canon.query,
                        headers: plain_headers,
                        body: hreq.body,
                        caller_tool: hreq.caller_tool,
                        generation: target_mount.generation,
                    };
                    let val = target_mount
                        .client
                        .call(
                            "logical.handle",
                            serde_json::to_value(lreq).unwrap_or_else(|_| json!({})),
                            Duration::from_secs(15),
                        )
                        .await?;
                    let lresp: LogicalResponse = serde_json::from_value(val).map_err(|e| {
                        alex_mount_abi::RpcError::new(
                            alex_mount_abi::frame::error_codes::INTERNAL_ERROR,
                            format!("invalid logical.handle response: {e}"),
                        )
                    })?;
                    return Ok(alex_mount_abi::HostHttpResponse {
                        status: lresp.status,
                        ok: (200..300).contains(&lresp.status),
                        headers: lresp.headers,
                        body_text: serde_json::to_string(&lresp.body).unwrap_or_default(),
                    });
                }

                let resp = broker
                    .send_verified(
                        &hreq.caller_tool,
                        req_gen,
                        &grants,
                        &hreq.method,
                        &hreq.url,
                        &hreq.headers,
                        body_bytes,
                    )
                    .await
                    .map_err(|e| {
                        alex_mount_abi::RpcError::new(
                            alex_mount_abi::frame::error_codes::EGRESS_DENIED,
                            format!("{e:#}"),
                        )
                    })?;
                Ok(alex_mount_abi::HostHttpResponse {
                    status: resp.status,
                    ok: resp.ok,
                    headers: BTreeMap::new(),
                    body_text: resp.text,
                })
            })
        }))
    }

    /// Production end-to-end organ activation path:
    /// 1. Looks up host-provisioned Ed25519 trust keys scoped to `(publisher, organ_id)`.
    /// 2. Verifies the signed `alex-organ.toml` + `SHA256SUMS` (`assets_sha256_digest`) via `OrganManager.verify`.
    /// 3. Parses `mounts.json` strictly from the verified immutable asset snapshot and pins every
    ///    `spec.artifact_sha256` against the signed `SHA256SUMS` binary bytes.
    /// 4. Launches every mount binary via zero-TOCTOU `launch_verified_mount_binary` (`openat2` ->
    ///    single-read sealed `memfd` -> SHA-256 verify -> seccomp -> `execveat(AT_EMPTY_PATH)`),
    ///    wiring `host_http_callback_for` so every `host.http.send` passes `authorize_pre_tls`.
    /// 5. Attaches the verified organ via `OrganManager.attach` and atomically activates generation `N+1`.
    #[allow(clippy::too_many_arguments)]
    pub async fn mount_verified_organ_dir(
        self: &Arc<Self>,
        organ_dir: &Path,
        organ_id: &str,
        publisher: &str,
        tenant: &str,
        service: &str,
        caps: &CoeffectSnapshot,
        attestations_by_tool: BTreeMap<String, NativeToolAttestationRecord>,
        launch_cfg: &MountLaunchConfig,
    ) -> Result<u64> {
        let allowed_keys = {
            let tk = self.trust_keys.read().expect("trust keys read");
            tk.allowed_keys_for(publisher, organ_id)
        };
        if allowed_keys.is_empty() {
            bail!(
                "no active host-provisioned Ed25519 keys for ({publisher}, {organ_id}); refusing mount"
            );
        }

        let policy = OrganVerificationPolicy::pinned(allowed_keys);
        let verified = OrganManager
            .verify(organ_dir, &policy, caps)
            .with_context(|| format!("verifying signed organ directory {}", organ_dir.display()))?;
        if verified.manifest().organ.id != organ_id {
            bail!(
                "organ manifest id `{}` != requested organ_id `{organ_id}`",
                verified.manifest().organ.id
            );
        }
        let sig = verified
            .manifest()
            .signature
            .as_ref()
            .ok_or_else(|| anyhow!("verified organ missing Ed25519 signature"))?;
        let pubkey_hex = sig.publisher_pubkey_hex.clone();

        let mounts_bytes = verified
            .verified_assets()
            .get("mounts.json")
            .ok_or_else(|| {
                anyhow!("signed organ SHA256SUMS does not cover required `mounts.json`")
            })?;
        let mounts_file: MountsFile = serde_json::from_slice(mounts_bytes)
            .context("parsing signed mounts.json from verified organ snapshot")?;
        mounts_file.validate()?;
        if mounts_file.organ_id != organ_id || mounts_file.publisher != publisher {
            bail!(
                "mounts.json scope ({}, {}) != requested ({publisher}, {organ_id})",
                mounts_file.publisher,
                mounts_file.organ_id
            );
        }
        let mut unsigned_manifest = verified.manifest().clone();
        unsigned_manifest.signature = None;
        unsigned_manifest.provides.assets_sha256_digest = None;
        let (_, expected_unsigned_manifest_sha) =
            alex_organ::manifest::canonical_manifest_sha256(&unsigned_manifest)?;
        for spec in &mounts_file.mounts {
            if spec.manifest_sha256 != expected_unsigned_manifest_sha {
                bail!(
                    "mount `{}` manifest_sha256 `{}` != canonical unsigned alex-organ.toml digest `{expected_unsigned_manifest_sha}`",
                    spec.id,
                    spec.manifest_sha256
                );
            }
            // Verify signed SHA256SUMS covers the exact binary bytes matching `spec.artifact_sha256`
            // (binds `mounts.json` + binary together under the outer Ed25519 organ signature with
            // zero circular hash dependency on `alex-organ.toml`).
            let signed_bin = verified
                .verified_assets()
                .get(&spec.binary_path)
                .ok_or_else(|| {
                    anyhow!(
                        "mount `{}` binary `{}` is not covered by signed SHA256SUMS",
                        spec.id,
                        spec.binary_path
                    )
                })?;
            let signed_bin_sha = alex_mount_abi::sha256_prefixed(signed_bin);
            if signed_bin_sha != spec.artifact_sha256 {
                bail!(
                    "mount `{}` artifact_sha256 `{}` != signed SHA256SUMS binary digest `{signed_bin_sha}`",
                    spec.id,
                    spec.artifact_sha256
                );
            }
            if let Some(pp) = spec.policy_path.as_deref() {
                let pbytes = verified.verified_assets().get(pp).ok_or_else(|| {
                    anyhow!("mount `{}` policy_path `{pp}` missing from signed SHA256SUMS", spec.id)
                })?;
                let actual = alex_mount_abi::sha256_prefixed(pbytes);
                if actual != spec.policy_sha256 {
                    bail!(
                        "mount `{}` policy `{pp}` digest mismatch: expected `{}`, got `{actual}`",
                        spec.id,
                        spec.policy_sha256
                    );
                }
            }
        }

        let organ_host = MountOrganHost::new();
        let mut attached = OrganManager
            .attach(verified.clone(), &organ_host)
            .map_err(|ae| anyhow!("organ attach failed: {}", ae.error))?;
        if !matches!(attached.state(), OrganState::Active) {
            let _ = OrganManager.detach(&mut attached, &organ_host);
            bail!(
                "refusing mount launch: organ `{organ_id}` attached in non-Active state {:?} (missing required coeffects)",
                attached.state()
            );
        }

        let next_gen = self.active_generation().saturating_add(1);
        let mut launched_clients: HashMap<String, Arc<MountRpcClient>> = HashMap::new();
        for spec in &mounts_file.mounts {
            let callbacks = self.host_callbacks_for(spec.grants.clone())?;
            match launch_verified_mount_binary_with_callbacks(
                verified.root_dir(),
                &spec.binary_path,
                &spec.artifact_sha256,
                &spec.id,
                next_gen,
                launch_cfg,
                callbacks,
            ) {
                Ok((client, _outcome)) => {
                    launched_clients.insert(spec.id.clone(), client);
                }
                Err(err) => {
                    for s in mounts_file.mounts.iter().rev() {
                        if let Some(c) = launched_clients.remove(&s.id) {
                            c.shutdown_and_reap(Duration::from_millis(500)).await;
                        }
                    }
                    let _ = OrganManager.detach(&mut attached, &organ_host);
                    return Err(err);
                }
            }
        }

        self.stage_and_activate_inner(
            mounts_file,
            &pubkey_hex,
            verified.manifest_sha256(),
            tenant,
            service,
            launched_clients,
            attestations_by_tool,
            Some((organ_id.to_string(), attached, organ_host)),
        )
        .await
    }

    /// Execute strict LIFO teardown on a superseded or unmounted snapshot in exact reverse
    /// acquisition order: `unsubscribe -> unroute -> unregister -> stop_workers -> reap`.
    async fn teardown_snapshot_lifo(&self, snap: &ActiveMountSnapshot) {
        if snap.mounts.is_empty() {
            return;
        }
        let drain = self.cfg.drain_timeout.min(MAX_MOUNT_DRAIN_TIMEOUT);
        let order: Vec<String> = if !snap.mount_order.is_empty() {
            snap.mount_order.iter().rev().cloned().collect()
        } else {
            snap.mounts.keys().rev().cloned().collect()
        };
        for id in order {
            let Some(entry) = snap.mounts.get(&id) else {
                continue;
            };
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
            self.blob_store.purge_mount(&id, entry.generation);
            self.record_lifo(format!("reap:{id}:gen{}", entry.generation));
        }
        // Detach any `AttachedOrgan` handles owned by this superseded/unmounted snapshot.
        for (organ_id, cell) in &snap.attached_organs {
            if let Some((mut attached, host)) = cell.lock().expect("attached organ cell").take() {
                let _ = OrganManager.detach(&mut attached, &host);
                self.record_lifo(format!("detach_organ:{organ_id}"));
            }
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
        let _ = self.gen_tx.send(self.active_generation());
        self.record_lifo(format!("drain:{mount_id}"));
        Ok(())
    }

    /// Operator control: unmount a mounted plugin with strict LIFO teardown.
    pub async fn unmount(&self, mount_id: &str) -> Result<()> {
        let (removed_entry, detached_organ) = {
            let _gate = self.effect_gate.write().await;
            let cur = self.snapshot();
            let Some(entry) = cur.mounts.get(mount_id).cloned() else {
                bail!("mount `{mount_id}` not found");
            };
            let mut next = (*cur).clone();
            next.mounts.remove(mount_id);
            next.mount_order.retain(|id| id != mount_id);
            next.native_tools.retain(|_, (mid, _)| mid != mount_id);
            next.webhook_routes.retain(|_, mid| mid != mount_id);
            next.nats_subjects.retain(|_, mid| mid != mount_id);
            next.logical_destinations.retain(|_, mid| mid != mount_id);
            if next.egress_guard_mount_id.as_deref() == Some(mount_id) {
                next.egress_guard_mount_id = None;
            }
            let organ_still_active = next.mounts.values().any(|m| m.organ_id == entry.organ_id);
            let detached = if !organ_still_active {
                next.attached_organs
                    .remove(&entry.organ_id)
                    .map(|cell| (entry.organ_id.clone(), cell))
            } else {
                None
            };
            *self.snapshot.write().expect("snapshot write") = Arc::new(next);
            let _ = self.gen_tx.send(self.active_generation());
            (entry, detached)
        };

        let mut single = ActiveMountSnapshot {
            generation: removed_entry.generation,
            mount_order: vec![mount_id.to_string()],
            ..ActiveMountSnapshot::default()
        };
        single.mounts.insert(mount_id.to_string(), removed_entry);
        if let Some((oid, cell)) = detached_organ {
            single.attached_organs.insert(oid, cell);
        }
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
        let cur_snap = self.snapshot();
        let Some(cur_entry) = cur_snap.mounts.get(mount_id) else {
            new_client.shutdown_and_reap(Duration::from_millis(500)).await;
            bail!("mount `{mount_id}` was unmounted during crash recovery");
        };
        if cur_entry.generation != entry.generation {
            new_client.shutdown_and_reap(Duration::from_millis(500)).await;
            bail!(
                "concurrent mount generation change on `{mount_id}` during crash recovery"
            );
        }
        let live_gen = self.durable_generation.load(Ordering::SeqCst);
        if live_gen != next_gen.saturating_sub(1) {
            new_client.shutdown_and_reap(Duration::from_millis(500)).await;
            bail!(
                "concurrent mount generation CAS conflict during crash recovery: expected {}, saw {live_gen}",
                next_gen.saturating_sub(1)
            );
        }
        self.rollback.commit_generation(next_gen)?;
        let mut next_snap = (*cur_snap).clone();
        next_snap.generation = next_gen;
        if let Some(m) = next_snap.mounts.get_mut(mount_id) {
            m.generation = next_gen;
            m.client = new_client;
            m.draining = false;
        }
        self.durable_generation.store(next_gen, Ordering::SeqCst);
        *self.snapshot.write().expect("snapshot write") = Arc::new(next_snap);
        self.blob_store.purge_mount(mount_id, entry.generation);
        let _ = self.gen_tx.send(next_gen);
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

    /// Single-snapshot webhook authorization, body-size enforcement, and IPC dispatch.
    ///
    /// Resolves `require_auth`, `max_body_bytes` (capped by `MAX_WEBHOOK_RPC_BODY_BYTES`),
    /// and the target mount client from ONE single `ActiveMountSnapshot` under `effect_gate.read()`
    /// so a concurrent hot-reload can never cause an auth-vs-dispatch TOCTOU mismatch.
    ///
    /// Returns:
    /// - `Ok(None)` when no mounted route matches `(method, path)` (or `require_auth` demands auth
    ///   while `caller_authenticated == false`)
    /// - `Ok(Some(WebhookResponse))` (including `413` when body exceeds `max_body_bytes`)
    pub async fn dispatch_webhook_checked(
        &self,
        method: &str,
        path: &str,
        query: Option<String>,
        headers: BTreeMap<String, String>,
        body: &[u8],
        caller_authenticated: bool,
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
        let Some(route_spec) = entry
            .spec
            .routes
            .iter()
            .find(|r| r.method.eq_ignore_ascii_case(method) && r.path == path)
        else {
            return Ok(None);
        };
        // Public pre-auth pass ONLY serves routes explicitly declaring `require_auth == false`.
        if !caller_authenticated && route_spec.require_auth {
            return Ok(None);
        }
        let effective_limit = route_spec.max_body_bytes.min(MAX_WEBHOOK_RPC_BODY_BYTES);
        if body.len() > effective_limit {
            return Ok(Some(WebhookResponse {
                status: 413,
                headers: BTreeMap::new(),
                body: json!({
                    "refused": "payload_too_large",
                    "max_body_bytes": effective_limit,
                }),
            }));
        }
        if entry.draining {
            bail!("webhook mount `{mount_id}` is draining");
        }
        let body_utf8 = String::from_utf8_lossy(body).into_owned();
        let req = WebhookRequest {
            method: key.0,
            path: key.1,
            query,
            headers,
            body_utf8,
            generation: entry.generation,
        };
        let req_params = serde_json::to_value(req)?;
        let encoded_probe_len = serde_json::to_string(&req_params)?.len() + 256;
        if encoded_probe_len > alex_mount_abi::MAX_FRAME_BYTES {
            return Ok(Some(WebhookResponse {
                status: 413,
                headers: BTreeMap::new(),
                body: json!({
                    "refused": "payload_too_large",
                    "max_frame_bytes": alex_mount_abi::MAX_FRAME_BYTES,
                }),
            }));
        }
        let val = entry
            .client
            .call("route.handle", req_params, Duration::from_secs(15))
            .await
            .map_err(|e| anyhow!("route.handle RPC error: {}", e.message))?;
        let resp: WebhookResponse = serde_json::from_value(val)?;
        Ok(Some(resp))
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
        self.dispatch_webhook_checked(method, path, query, headers, body_utf8.as_bytes(), true)
            .await
    }

    /// Host-owned NATS stimulus delivery (`stimulus.deliver`): ACKs STRICTLY AFTER durable dedup
    /// commit. Dedup key (`subject::message_id`) EXCLUDES generation and uses a single-flight
    /// in-flight lock so concurrent redeliveries cannot double-dispatch!
    pub async fn deliver_stimulus(
        &self,
        subject: &str,
        message_id: &str,
        sequence: u64,
        payload: Value,
        headers: BTreeMap<String, String>,
    ) -> Result<StimulusDeliverResult> {
        self.deliver_stimulus_inner(None, subject, message_id, sequence, payload, headers)
            .await
    }

    /// Generation-pinned variant used by [`crate::mount::spawn_stimulus_supervisor`]:
    /// re-verifies `(expected_mount_id, expected_generation)` under `effect_gate.read()` so work
    /// pulled for a superseded generation can NEVER hit a replacement mount or ACK after reload!
    #[allow(clippy::too_many_arguments)]
    pub async fn deliver_stimulus_for_generation(
        &self,
        expected_mount_id: &str,
        expected_generation: u64,
        subject: &str,
        message_id: &str,
        sequence: u64,
        payload: Value,
        headers: BTreeMap<String, String>,
    ) -> Result<StimulusDeliverResult> {
        self.deliver_stimulus_inner(
            Some((expected_mount_id, expected_generation)),
            subject,
            message_id,
            sequence,
            payload,
            headers,
        )
        .await
    }

    async fn deliver_stimulus_inner(
        &self,
        pinned: Option<(&str, u64)>,
        subject: &str,
        message_id: &str,
        sequence: u64,
        payload: Value,
        headers: BTreeMap<String, String>,
    ) -> Result<StimulusDeliverResult> {
        if message_id.trim().is_empty() {
            bail!("INVALID_STIMULUS_ID: stimulus message_id cannot be empty (fail-closed)");
        }
        let dedup_key = format!("{subject}::{message_id}");
        {
            let committed = self.nats_dedup.lock().expect("nats dedup lock");
            if committed.contains(&dedup_key) {
                return Ok(StimulusDeliverResult {
                    ack: true,
                    dedup_committed: true,
                    reason: Some("duplicate_already_committed".into()),
                });
            }
            let mut flight = self.nats_in_flight.lock().expect("nats in_flight lock");
            if !flight.insert(dedup_key.clone()) {
                return Ok(StimulusDeliverResult {
                    ack: false,
                    dedup_committed: false,
                    reason: Some("stimulus_already_in_flight".into()),
                });
            }
        }
        struct NatsFlightGuard<'a> {
            set: &'a StdMutex<BTreeSet<String>>,
            key: String,
        }
        impl Drop for NatsFlightGuard<'_> {
            fn drop(&mut self) {
                self.set.lock().expect("nats in_flight lock").remove(&self.key);
            }
        }
        let _flight_guard = NatsFlightGuard {
            set: &self.nats_in_flight,
            key: dedup_key.clone(),
        };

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
        if let Some((expected_mid, expected_gen)) = pinned
            && (mount_id != expected_mid || entry.generation != expected_gen)
        {
            bail!(
                "STALE_GENERATION: stimulus subject `{subject}` owner changed from ({expected_mid}, gen {expected_gen}) to ({mount_id}, gen {})",
                entry.generation
            );
        }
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
            let mut committed = self.nats_dedup.lock().expect("nats dedup lock");
            let mut candidate = committed.clone();
            candidate.insert(dedup_key);
            let dedup_path = self.cfg.data_dir.join("mount_nats_dedup.json");
            let tmp = dedup_path.with_extension("json.tmp");
            let persist_res: Result<()> = (|| {
                let bytes = serde_json::to_vec_pretty(&candidate)?;
                fs::write(&tmp, &bytes)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
                }
                fs::rename(&tmp, &dedup_path)?;
                Ok(())
            })();
            if let Err(err) = persist_res {
                return Ok(StimulusDeliverResult {
                    ack: false,
                    dedup_committed: false,
                    reason: Some(format!("host_dedup_persist_failed: {err:#}")),
                });
            }
            *committed = candidate;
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

    /// Generation-leased worker start (`worker.start`), respecting `enabled_in_shadow`.
    pub async fn start_worker(&self, mount_id: &str, worker_id: &str) -> Result<WorkerTickResult> {
        self.run_worker_rpc(mount_id, None, worker_id, "worker.start")
            .await
    }

    /// Generation-pinned `worker.start` re-verified under `effect_gate.read()`.
    pub async fn start_worker_for_generation(
        &self,
        mount_id: &str,
        expected_generation: u64,
        worker_id: &str,
    ) -> Result<WorkerTickResult> {
        self.run_worker_rpc(
            mount_id,
            Some(expected_generation),
            worker_id,
            "worker.start",
        )
        .await
    }

    /// Generation-leased worker tick scheduler (`worker.tick`), respecting `enabled_in_shadow`.
    pub async fn tick_worker(&self, mount_id: &str, worker_id: &str) -> Result<WorkerTickResult> {
        self.run_worker_rpc(mount_id, None, worker_id, "worker.tick")
            .await
    }

    /// Generation-pinned `worker.tick` re-verified under `effect_gate.read()`.
    pub async fn tick_worker_for_generation(
        &self,
        mount_id: &str,
        expected_generation: u64,
        worker_id: &str,
    ) -> Result<WorkerTickResult> {
        self.run_worker_rpc(
            mount_id,
            Some(expected_generation),
            worker_id,
            "worker.tick",
        )
        .await
    }

    async fn run_worker_rpc(
        &self,
        mount_id: &str,
        expected_generation: Option<u64>,
        worker_id: &str,
        method: &str,
    ) -> Result<WorkerTickResult> {
        let _gate = self.effect_gate.read().await;
        let snap = self.snapshot();
        let entry = snap
            .mounts
            .get(mount_id)
            .ok_or_else(|| anyhow!("mount `{mount_id}` not active"))?;
        if let Some(exp_gen) = expected_generation
            && entry.generation != exp_gen
        {
            bail!(
                "STALE_GENERATION: worker `{worker_id}` on `{mount_id}` expected gen {exp_gen}, active gen {}",
                entry.generation
            );
        }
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
            .call(method, serde_json::to_value(params)?, Duration::from_secs(15))
            .await
            .map_err(|e| anyhow!("{method} RPC error: {}", e.message))?;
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
        self.tool_definitions_with_capabilities(include_task, false)
    }

    /// Build OpenAI-compatible tool definitions preserving
    /// `tool_definitions_with_capabilities(include_task, include_capabilities)` byte-exact at the
    /// prefix and appending deterministically sorted JS/Native tools ONLY when registered.
    pub fn tool_definitions_with_capabilities(
        &self,
        include_task: bool,
        include_capabilities: bool,
    ) -> Vec<ToolDef> {
        let mut defs = builtin_tool_definitions_with_capabilities(include_task, include_capabilities);
        let builtin_names: BTreeSet<String> = defs.iter().map(|d| d.name.clone()).collect();
        let snap = self.registry.snapshot();

        // JS tools (strictly skipping any tool shadowing a builtin or pinned to a native provider).
        if let Some(js) = self.registry.js_executor.read().expect("js read").as_ref() {
            let mut js_defs: Vec<ToolDef> = js
                .list_js_tools()
                .into_iter()
                .filter(|td| {
                    !td.name.is_empty()
                        && !builtin_names.contains(&td.name)
                        && !snap.native_tools.contains_key(&td.name)
                })
                .collect();
            js_defs.sort_by(|a, b| a.name.cmp(&b.name));
            defs.extend(js_defs);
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
        let live_snap = self.registry.snapshot();
        let Some(entry) = snap.mounts.get(mount_id) else {
            return fail_outcome(format!("MOUNT_UNAVAILABLE: mount `{mount_id}` not active"));
        };
        let Some(live_entry) = live_snap.mounts.get(mount_id) else {
            return fail_outcome(format!("MOUNT_UNAVAILABLE: mount `{mount_id}` unmounted"));
        };
        if entry.generation != live_entry.generation {
            return fail_outcome(format!(
                "STALE_GENERATION: mount `{mount_id}` gen {} != live gen {}",
                entry.generation, live_entry.generation
            ));
        }
        if entry.draining || !entry.client.is_alive() {
            return fail_outcome(format!(
                "MOUNT_UNAVAILABLE: mount `{mount_id}` is draining or crashed"
            ));
        }

        if desc.requires_attestation {
            let Some((rec, verified_pk)) = entry.attestations.get(tool_name) else {
                return fail_outcome(format!(
                    "ATTESTATION_MISSING: native tool `{tool_name}` has no verified alex.native_tool_attest.v1 record"
                ));
            };
            if let Err(err) = self
                .registry
                .attest_verifier
                .recheck_at_invocation(rec, verified_pk, now_unix_ms())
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
        // Mutating tools MUST carry an explicit non-empty `idempotency_key` (fail-closed; never
        // falling back to turn_id or a shared default that could collide across calls/sessions).
        let idemp_key = parsed_args
            .get("idempotency_key")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let write_guard = if desc.mutating {
            let Some(ref explicit_key) = idemp_key else {
                return fail_outcome(format!(
                    "IDEMPOTENCY_KEY_REQUIRED: mutating native tool `{tool_name}` requires a non-empty `idempotency_key` argument (fail-closed)"
                ));
            };
            let k = WriteIntentLedger::op_key(tool_name, explicit_key);
            match self.registry.write_intents.acquire_or_replay(&k) {
                Ok(Some(prev_receipt)) => {
                    let mut replayed_text =
                        serde_json::to_string(&prev_receipt).unwrap_or_default();
                    if let Some(hook) = &guard_hook {
                        match hook
                            .after_tool_result(session_id, tool_name, replayed_text)
                            .await
                        {
                            Ok(scrubbed) => replayed_text = scrubbed,
                            Err(err) => {
                                return fail_outcome(format!("DATAGUARD_OUTPUT_BLOCKED: {err:#}"));
                            }
                        }
                    }
                    return ToolOutcome::ok(replayed_text);
                }
                Ok(None) => Some(WriteClaimGuard::new(
                    Arc::clone(&self.registry.write_intents),
                    k,
                )),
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
                    if let Some(wg) = write_guard {
                        wg.mark_uncertain(format!("malformed tool result envelope: {e}"));
                    }
                    return fail_outcome(format!("INVALID_TOOL_RESULT_ENVELOPE: {e}"));
                }
            },
            Err(e) => {
                // Never trust child-reported RPC error codes after dispatch to release a mutating
                // write-intent claim; keep the key fenced in `Uncertain` state until reconciled!
                if let Some(wg) = write_guard {
                    wg.mark_uncertain(format!("rpc_err({}): {}", e.code, e.message));
                }
                return fail_outcome(format!("NATIVE_TOOL_RPC_ERROR ({}): {}", e.code, e.message));
            }
        };

        // Bidirectional JSON Schema 2020-12 check on output payload!
        if invoke_res.ok
            && let Err(err) = validate_json_against_schema(&desc.output_schema, &invoke_res.output)
        {
            if let Some(wg) = write_guard {
                wg.mark_uncertain(format!("output schema violation after ok=true: {err:#}"));
            }
            return fail_outcome(format!("OUTPUT_SCHEMA_VIOLATION: {err:#}"));
        }

        if let Some(wg) = write_guard {
            if invoke_res.ok {
                if let Err(err) = wg.commit(invoke_res.output.clone()) {
                    return fail_outcome(format!("WRITE_RECEIPT_PERSIST_FAILED: {err:#}"));
                }
            } else {
                // Once dispatched to the child, a child-reported `ok: false` never proves side
                // effects did not start; keep the idempotency key fenced as uncertain.
                wg.mark_uncertain(format!(
                    "native_tool_failed_after_dispatch({}): {}",
                    invoke_res.error_code.as_deref().unwrap_or("NATIVE_TOOL_ERROR"),
                    invoke_res
                        .error_message
                        .as_deref()
                        .unwrap_or("tool execution failed")
                ));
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

        let (write_guard, forwarded_args_json) = if js.is_js_mutating(tool_name) {
            let mut parsed_args: Value = match serde_json::from_str(args_json) {
                Ok(v) => v,
                Err(e) => return fail_outcome(format!("INVALID_ARGS_JSON: {e}")),
            };
            let Some(explicit_key) = parsed_args
                .get("idempotency_key")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
            else {
                return fail_outcome(format!(
                    "IDEMPOTENCY_KEY_REQUIRED: mutating JS tool `{tool_name}` requires a non-empty `idempotency_key` argument (fail-closed)"
                ));
            };
            // Strip host-consumed `idempotency_key` BEFORE acquiring the write claim unless the
            // JS tool's own schema explicitly declares `idempotency_key`, so strict
            // `additionalProperties: false` validators never reject host-required keys.
            let forwarded = if !js.js_accepts_idempotency_key_arg(tool_name) {
                if let Some(obj) = parsed_args.as_object_mut() {
                    obj.remove("idempotency_key");
                }
                match serde_json::to_string(&parsed_args) {
                    Ok(s) => std::borrow::Cow::Owned(s),
                    Err(e) => return fail_outcome(format!("INVALID_ARGS_JSON: {e}")),
                }
            } else {
                std::borrow::Cow::Borrowed(args_json)
            };
            let k = WriteIntentLedger::op_key(tool_name, &explicit_key);
            let guard = match self.registry.write_intents.acquire_or_replay(&k) {
                Ok(Some(prev_receipt)) => {
                    let mut text = serde_json::to_string(&prev_receipt).unwrap_or_default();
                    if let Some(hook) = &guard_hook {
                        match hook.after_tool_result(session_id, tool_name, text).await {
                            Ok(scrubbed) => text = scrubbed,
                            Err(err) => {
                                return fail_outcome(format!("DATAGUARD_OUTPUT_BLOCKED: {err:#}"));
                            }
                        }
                    }
                    return ToolOutcome::ok(text);
                }
                Ok(None) => Some(WriteClaimGuard::new(
                    Arc::clone(&self.registry.write_intents),
                    k,
                )),
                Err(err) => return fail_outcome(format!("{err:#}")),
            };
            (guard, forwarded)
        } else {
            (None, std::borrow::Cow::Borrowed(args_json))
        };

        let mut outcome = js
            .execute_js(tool_name, forwarded_args_json.as_ref(), identity)
            .await;

        if let Some(wg) = write_guard {
            if outcome.ok {
                let parsed = serde_json::from_str::<Value>(&outcome.output)
                    .unwrap_or_else(|_| Value::String(outcome.output.clone()));
                if let Err(err) = wg.commit(parsed) {
                    return fail_outcome(format!("WRITE_RECEIPT_PERSIST_FAILED: {err:#}"));
                }
            } else {
                // Post-dispatch JS failure does not prove side effects never started; fence fail-closed.
                wg.mark_uncertain("js_tool_failed_after_dispatch");
            }
        }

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
