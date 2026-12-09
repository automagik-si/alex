//! Live per-person `FractalCx` Firecracker microVM dispatcher & reverse proxy.
//!
//! Speaks the frozen v1 Arca Firecracker ephemeral microVM contract verbatim over BOTH:
//! - Arca's in-tenant Unix domain socket (`unix:///run/arca/services.sock`), AND
//! - Node HTTPS / private HTTP (`https://...` / `http://...`),
//! using `Authorization: Bearer <arca_token>` with NO `Origin` header:
//! - `POST   /v1/microvms/spawn`
//! - `POST   /v1/microvms/{vm_id}/touch`
//! - `DELETE /v1/microvms/{vm_id}`
//! - `GET    /v1/microvms/events` (SSE with `Last-Event-ID` / `?since_seq=` + `: keepalive`)
//!
//! Security & privacy invariants:
//! - Every person identifier is converted into a keyed HMAC-SHA256 digest (`hmac:<64hex>`)
//!   before leaving the dispatcher boundary; raw PII never reaches Arca or SSE events.
//! - Per-VM ephemeral `daemon_token`s stay strictly in-RAM inside `CachedMicroVm` and are
//!   structurally absent from `FractalCxSessionView` and `MicroVmLifecycleEvent`.
//! - Generation promotion stays strictly manual (operator/Passkey): the dispatcher reads
//!   `<evolution_dir>/active.json` (verifying `gen_sha256` against `<gen_id>.json`) and never
//!   writes to `active.json` or `gen-NNNN.json`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use alex_protocol::evolution::{EvolutionActive, is_valid_gen_id, is_valid_sha256_ref};
use alex_protocol::fractal_cx::{
    CX_SESSION_HANDLE_HEADER, FRACTAL_CX_SPAWN_SCHEMA_V1, FleetInstanceLifecycleEvent,
    MicroVmLifecycleEvent, MicroVmNetworkPolicy, MicroVmResources, MicroVmRole,
    MicroVmSpawnRequest, MicroVmSpawnResponse, MicroVmState, MicroVmTouchRequest,
    MicroVmTouchResponse, is_valid_person_key_hmac, parse_sse_fleet_lifecycle_block,
    parse_sse_microvm_block,
};
use anyhow::{Context, Result, anyhow, bail};
use rustls_platform_verifier::BuilderVerifierExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::{Mutex, RwLock, broadcast, watch};

/// Configuration for the live per-person `FractalCx` microVM dispatcher.
#[derive(Debug, Clone)]
pub struct FractalCxConfig {
    /// Arca controller endpoint: `unix:///run/arca/services.sock`, `http://...`, or `https://...`.
    pub arca_endpoint: String,
    /// Arca Bearer token (read from `/run/arca-secrets/...` or env; NEVER logged).
    pub arca_token: String,
    /// Tenant identifier enforced by Arca (`tenant_id == caller's token tenant`).
    pub tenant_id: String,
    /// Optional Arca `PoolAdmission` pool class name (`§3.10`: `cx_open { pool, image, ttl }`).
    pub pool: Option<String>,
    /// Pinned rootfs catalog reference approved on the Arca node (`ghcr.io/.../alex@sha256:...` or catalog ID).
    pub rootfs_ref: String,
    /// Living Box evolution dir (`active.json`, `gen-NNNN.json`) consulted read-only on spawn.
    pub evolution_dir: PathBuf,
    /// Fallback generation ID when `active.json` is absent on a fresh Day-0 tenant (`gen-0000`).
    pub fallback_gen_id: String,
    /// Fallback generation SHA-256 when `active.json` is absent (`sha256:<64hex>`).
    pub fallback_gen_sha256: String,
    /// Secret HMAC pepper bytes for `person_key_hmac` (`hmac:<64hex>`).
    pub hmac_pepper: Vec<u8>,
    pub resources: MicroVmResources,
    pub network_policy: MicroVmNetworkPolicy,
    /// Tenant-owned Arca secret names injected into ephemeral guest tmpfs.
    pub secret_names: Vec<String>,
    pub request_timeout: Duration,
}

/// Zero-PII, zero-token public session view returned by `GET /v1/fractal-cx/sessions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FractalCxSessionView {
    pub person_key_hmac: String,
    pub vm_id: String,
    pub boot_id: String,
    pub gen_id: String,
    pub gen_sha256: String,
    pub state: MicroVmState,
    pub expires_at: String,
    pub boot_ms: u64,
    pub routed_turns: u64,
}

#[derive(Debug, Clone)]
struct CachedMicroVm {
    person_key_hmac: String,
    vm_id: String,
    boot_id: String,
    gen_id: String,
    gen_sha256: String,
    endpoint: String,
    /// Private per-VM ephemeral Bearer token — NEVER exposed outside `forward_http`.
    daemon_token: String,
    /// Optional kernel-signed session handle (`§5.6`: `cx1.<payload>.<sig>`), pinning routing to
    /// the issuing node without re-placement (never exposed in Canvas SSE or inventory!).
    session_handle: Option<String>,
    state: MicroVmState,
    expires_at: String,
    boot_ms: u64,
    routed_turns: u64,
}

impl CachedMicroVm {
    fn to_public_view(&self) -> FractalCxSessionView {
        FractalCxSessionView {
            person_key_hmac: self.person_key_hmac.clone(),
            vm_id: self.vm_id.clone(),
            boot_id: self.boot_id.clone(),
            gen_id: self.gen_id.clone(),
            gen_sha256: self.gen_sha256.clone(),
            state: self.state,
            expires_at: self.expires_at.clone(),
            boot_ms: self.boot_ms,
            routed_turns: self.routed_turns,
        }
    }
}

/// Parsed Arca controller transport (`unix://` UDS, `http://` TCP, or `https://` TLS).
#[derive(Debug, Clone)]
enum ArcaTransport {
    Unix(PathBuf),
    Http { host: String, port: u16, base_path: String },
    Https { base_url: String },
}

impl ArcaTransport {
    fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if let Some(rest) = trimmed.strip_prefix("unix://") {
            let path = rest.trim();
            if path.is_empty() {
                bail!("unix:// Arca endpoint path must not be empty");
            }
            return Ok(Self::Unix(PathBuf::from(path)));
        }
        if trimmed.starts_with('/') {
            return Ok(Self::Unix(PathBuf::from(trimmed)));
        }
        if let Some(rest) = trimmed.strip_prefix("http://") {
            let (host_port, base_path) = match rest.split_once('/') {
                Some((hp, p)) => (hp, format!("/{}", p.trim_end_matches('/'))),
                None => (rest, String::new()),
            };
            let (host, port) = parse_host_port(host_port, 80)?;
            let base_path = if base_path == "/" { String::new() } else { base_path };
            return Ok(Self::Http {
                host,
                port,
                base_path,
            });
        }
        if trimmed.starts_with("https://") {
            return Ok(Self::Https {
                base_url: trimmed.trim_end_matches('/').to_string(),
            });
        }
        bail!(
            "unsupported Arca endpoint `{raw}` (expected unix:///run/arca/services.sock, http://host:port, or https://host)"
        );
    }
}

fn parse_host_port(host_port: &str, default_port: u16) -> Result<(String, u16)> {
    if let Some(rest) = host_port.strip_prefix('[') {
        let (ip, after) = rest
            .split_once(']')
            .ok_or_else(|| anyhow!("malformed IPv6 host `{host_port}`"))?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse::<u16>().context("invalid port")?,
            None => default_port,
        };
        return Ok((ip.to_string(), port));
    }
    match host_port.rsplit_once(':') {
        Some((h, p)) => Ok((h.to_string(), p.parse::<u16>().context("invalid port")?)),
        None => Ok((host_port.to_string(), default_port)),
    }
}

/// Low-level Arca Firecracker controller client supporting UDS (`/run/arca/services.sock`),
/// private HTTP, and node HTTPS with `Authorization: Bearer <token>` and NO `Origin` header.
#[derive(Clone)]
pub struct ArcaMicroVmClient {
    transport: ArcaTransport,
    token: String,
    timeout: Duration,
    https_client: Option<reqwest::Client>,
}

/// Incoming event emitted by Arca's SSE stream (either `event: microvm` or `§5.8` `event: instance.lifecycle`).
#[derive(Debug, Clone)]
pub enum ArcaStreamEvent {
    MicroVm(MicroVmLifecycleEvent),
    FleetLifecycle(FleetInstanceLifecycleEvent),
}

impl ArcaMicroVmClient {
    pub fn new(endpoint: &str, token: String, timeout: Duration) -> Result<Self> {
        Self::new_with_pq_only(endpoint, token, timeout, env_arca_pq_only())
    }

    /// Construct an Arca microVM client with an explicit post-quantum-only TLS policy.
    /// When `pq_only` is `true`, HTTPS connections offer ONLY `X25519MLKEM768` (`0x11EC`)
    /// with zero classical fallback (Lab Job 44 §2.5).
    pub fn new_with_pq_only(
        endpoint: &str,
        token: String,
        timeout: Duration,
        pq_only: bool,
    ) -> Result<Self> {
        let transport = ArcaTransport::parse(endpoint)?;
        let https_client = match &transport {
            ArcaTransport::Https { .. } => Some(build_tls_client(timeout, pq_only)?),
            _ => None,
        };
        Ok(Self {
            transport,
            token,
            timeout,
            https_client,
        })
    }

    pub async fn spawn(&self, req: &MicroVmSpawnRequest) -> Result<MicroVmSpawnResponse> {
        if let Err(errs) = req.validate() {
            bail!("invalid MicroVmSpawnRequest: {}", errs.join("; "));
        }
        let body = serde_json::to_vec(req)?;
        let (code, resp_bytes) = self
            .request_json("POST", "/v1/microvms/spawn", None, Some(&body))
            .await?;
        if code != 200 && code != 201 {
            bail!(
                "Arca POST /v1/microvms/spawn failed (HTTP {code}): {}",
                String::from_utf8_lossy(&resp_bytes).trim()
            );
        }
        let parsed: MicroVmSpawnResponse = serde_json::from_slice(&resp_bytes)
            .with_context(|| "invalid JSON from Arca POST /v1/microvms/spawn")?;
        if let Err(errs) = parsed.validate() {
            bail!("invalid MicroVmSpawnResponse from Arca: {}", errs.join("; "));
        }
        Ok(parsed)
    }

    pub async fn touch(
        &self,
        vm_id: &str,
        idle_ttl_s: u64,
        session_handle: Option<&str>,
    ) -> Result<MicroVmTouchResponse> {
        let body = serde_json::to_vec(&MicroVmTouchRequest { idle_ttl_s })?;
        let path = format!("/v1/microvms/{vm_id}/touch");
        let (code, resp_bytes) = self
            .request_json("POST", &path, session_handle, Some(&body))
            .await?;
        if code != 200 {
            bail!(
                "Arca POST {path} failed (HTTP {code}): {}",
                String::from_utf8_lossy(&resp_bytes).trim()
            );
        }
        serde_json::from_slice(&resp_bytes)
            .with_context(|| format!("invalid JSON from Arca POST {path}"))
    }

    pub async fn destroy(&self, vm_id: &str, session_handle: Option<&str>) -> Result<()> {
        let path = format!("/v1/microvms/{vm_id}");
        let (code, resp_bytes) = self
            .request_json("DELETE", &path, session_handle, None)
            .await?;
        if code != 200 && code != 204 && code != 404 {
            bail!(
                "Arca DELETE {path} failed (HTTP {code}): {}",
                String::from_utf8_lossy(&resp_bytes).trim()
            );
        }
        Ok(())
    }

    /// Connect to `GET /v1/microvms/events?since_seq=<since_seq>` (or unified fleet stream) and
    /// invoke `on_event` for each parsed `event: microvm` or `§5.8` `event: instance.lifecycle` frame.
    pub async fn stream_events<F>(
        &self,
        since_seq: u64,
        mut shutdown_rx: watch::Receiver<bool>,
        mut on_event: F,
    ) -> Result<()>
    where
        F: FnMut(ArcaStreamEvent),
    {
        let path = if since_seq > 0 {
            format!("/v1/microvms/events?since_seq={since_seq}")
        } else {
            "/v1/microvms/events".to_string()
        };
        match &self.transport {
            ArcaTransport::Unix(sock) => {
                let stream = UnixStream::connect(sock)
                    .await
                    .with_context(|| format!("connecting Arca UDS SSE {}", sock.display()))?;
                stream_sse_over_io(
                    stream,
                    "localhost",
                    &path,
                    &self.token,
                    since_seq,
                    &mut shutdown_rx,
                    &mut on_event,
                )
                .await
            }
            ArcaTransport::Http {
                host,
                port,
                base_path,
            } => {
                let stream = TcpStream::connect((host.as_str(), *port))
                    .await
                    .with_context(|| format!("connecting Arca HTTP SSE {host}:{port}"))?;
                let full_path = format!("{base_path}{path}");
                let host_hdr = format!("{host}:{port}");
                stream_sse_over_io(
                    stream,
                    &host_hdr,
                    &full_path,
                    &self.token,
                    since_seq,
                    &mut shutdown_rx,
                    &mut on_event,
                )
                .await
            }
            ArcaTransport::Https { base_url } => {
                let client = self
                    .https_client
                    .as_ref()
                    .ok_or_else(|| anyhow!("missing HTTPS client"))?;
                let url = format!("{base_url}{path}");
                let mut req = client
                    .get(&url)
                    .bearer_auth(&self.token)
                    .header("Accept", "text/event-stream");
                if since_seq > 0 {
                    req = req.header("Last-Event-ID", since_seq.to_string());
                }
                let mut resp = req.send().await.with_context(|| format!("GET {url}"))?;
                if !resp.status().is_success() {
                    bail!("Arca SSE GET {url} returned HTTP {}", resp.status());
                }
                let mut buf = String::new();
                loop {
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                return Ok(());
                            }
                        }
                        chunk = resp.chunk() => {
                            match chunk? {
                                None => return Ok(()),
                                Some(bytes) => {
                                    buf.push_str(&String::from_utf8_lossy(&bytes));
                                    drain_sse_blocks(&mut buf, &mut on_event);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    async fn request_json(
        &self,
        method: &str,
        path: &str,
        session_handle: Option<&str>,
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>)> {
        if let Some(handle) = session_handle
            && (handle.contains('\r') || handle.contains('\n'))
        {
            bail!("invalid {CX_SESSION_HANDLE_HEADER}: must not contain CR/LF");
        }
        match &self.transport {
            ArcaTransport::Unix(sock) => {
                let stream = tokio::time::timeout(self.timeout, UnixStream::connect(sock))
                    .await
                    .context("Arca UDS connect timeout")?
                    .with_context(|| format!("connecting Arca UDS {}", sock.display()))?;
                raw_http_request(
                    stream,
                    "localhost",
                    method,
                    path,
                    &self.token,
                    session_handle,
                    body,
                    self.timeout,
                )
                .await
            }
            ArcaTransport::Http {
                host,
                port,
                base_path,
            } => {
                let stream =
                    tokio::time::timeout(self.timeout, TcpStream::connect((host.as_str(), *port)))
                        .await
                        .context("Arca HTTP connect timeout")?
                        .with_context(|| format!("connecting Arca HTTP {host}:{port}"))?;
                let full_path = format!("{base_path}{path}");
                let host_hdr = format!("{host}:{port}");
                raw_http_request(
                    stream,
                    &host_hdr,
                    method,
                    &full_path,
                    &self.token,
                    session_handle,
                    body,
                    self.timeout,
                )
                .await
            }
            ArcaTransport::Https { base_url } => {
                let client = self
                    .https_client
                    .as_ref()
                    .ok_or_else(|| anyhow!("missing HTTPS client"))?;
                let url = format!("{base_url}{path}");
                let req_method = reqwest::Method::from_bytes(method.as_bytes())?;
                let mut req = client
                    .request(req_method, &url)
                    .bearer_auth(&self.token)
                    .header("Accept", "application/json");
                if let Some(handle) = session_handle {
                    req = req.header(CX_SESSION_HANDLE_HEADER, handle);
                }
                if let Some(b) = body {
                    req = req
                        .header("Content-Type", "application/json")
                        .body(b.to_vec());
                }
                let resp = req.send().await.with_context(|| format!("{method} {url}"))?;
                let status = resp.status().as_u16();
                let bytes = resp.bytes().await?.to_vec();
                Ok((status, bytes))
            }
        }
    }
}

/// Forwarded HTTP response returned from a person's isolated Firecracker microVM.
#[derive(Debug, Clone)]
pub struct ProxiedVmResponse {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
    pub vm_id: String,
    pub gen_id: String,
    pub person_key_hmac: String,
}

/// Live per-person `FractalCx` microVM dispatcher & reverse proxy.
pub struct FractalCxDispatcher {
    cfg: FractalCxConfig,
    client: ArcaMicroVmClient,
    /// `person_key_hmac -> CachedMicroVm`
    sessions: RwLock<BTreeMap<String, CachedMicroVm>>,
    /// Per-person single-flight mutex coalescing concurrent spawns cleanly.
    person_locks: Mutex<BTreeMap<String, Arc<Mutex<()>>>>,
    /// Last seen Arca SSE sequence number for `Last-Event-ID` reconnect replay.
    last_event_seq: AtomicU64,
    /// Zero-PII broadcast bus relaying `alex.fractal_cx.event.v1` to local UI/Canvas subscribers.
    events_tx: broadcast::Sender<MicroVmLifecycleEvent>,
}

impl FractalCxDispatcher {
    pub fn new(cfg: FractalCxConfig) -> Result<Arc<Self>> {
        let client = ArcaMicroVmClient::new(
            &cfg.arca_endpoint,
            cfg.arca_token.clone(),
            cfg.request_timeout,
        )?;
        let (events_tx, _) = broadcast::channel(1024);
        Ok(Arc::new(Self {
            cfg,
            client,
            sessions: RwLock::new(BTreeMap::new()),
            person_locks: Mutex::new(BTreeMap::new()),
            last_event_seq: AtomicU64::new(0),
            events_tx,
        }))
    }

    /// Compute or validate the zero-PII keyed HMAC digest (`hmac:<64 lowercase hex>`).
    pub fn normalize_person_key(&self, raw_or_hmac: &str) -> String {
        let trimmed = raw_or_hmac.trim();
        if is_valid_person_key_hmac(trimmed) {
            return trimmed.to_string();
        }
        compute_person_key_hmac(&self.cfg.hmac_pepper, trimmed)
    }

    /// Subscribe to zero-PII `alex.fractal_cx.event.v1` lifecycle events (Customer View Canvas).
    pub fn subscribe_events(&self) -> broadcast::Receiver<MicroVmLifecycleEvent> {
        self.events_tx.subscribe()
    }

    /// Return zero-PII, zero-token active session inventory.
    pub async fn list_sessions(&self) -> Vec<FractalCxSessionView> {
        self.sessions
            .read()
            .await
            .values()
            .map(CachedMicroVm::to_public_view)
            .collect()
    }

    /// Resolve active approved `(gen_id, gen_sha256)` strictly read-only from `evolution_dir/active.json`.
    pub fn resolve_active_generation(&self) -> Result<(String, String)> {
        let active_path = self.cfg.evolution_dir.join("active.json");
        if !active_path.is_file() {
            if !is_valid_gen_id(&self.cfg.fallback_gen_id)
                || !is_valid_sha256_ref(&self.cfg.fallback_gen_sha256)
            {
                bail!("invalid FractalCx fallback generation metadata");
            }
            return Ok((
                self.cfg.fallback_gen_id.clone(),
                self.cfg.fallback_gen_sha256.clone(),
            ));
        }
        let raw = std::fs::read_to_string(&active_path)
            .with_context(|| format!("reading `{}`", active_path.display()))?;
        let active: EvolutionActive = serde_json::from_str(&raw)
            .with_context(|| format!("parsing `{}`", active_path.display()))?;
        if let Err(errs) = active.validate() {
            bail!("invalid active.json: {}", errs.join("; "));
        }
        let gen_path = self
            .cfg
            .evolution_dir
            .join(format!("{}.json", active.gen_id));
        if gen_path.is_file() {
            let bytes = std::fs::read(&gen_path)?;
            let actual_sha = sha256_prefixed(&bytes);
            if actual_sha != active.gen_sha256 {
                bail!(
                    "refusing FractalCx spawn: `{}` sha256 mismatch (active={} actual={})",
                    gen_path.display(),
                    active.gen_sha256,
                    actual_sha
                );
            }
        }
        Ok((active.gen_id, active.gen_sha256))
    }

    /// Spawn the background Arca SSE listener (`GET /v1/microvms/events`) that automatically
    /// evicts destroyed/errored VMs from the dispatcher cache and relays events to local subscribers.
    pub fn spawn_sse_listener(
        self: &Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                let since = this.last_event_seq.load(Ordering::Relaxed);
                let this_ev = Arc::clone(&this);
                let res = this
                    .client
                    .stream_events(since, shutdown_rx.clone(), move |ev| {
                        let d = Arc::clone(&this_ev);
                        tokio::spawn(async move {
                            match ev {
                                ArcaStreamEvent::MicroVm(m) => d.apply_lifecycle_event(m).await,
                                ArcaStreamEvent::FleetLifecycle(f) => {
                                    d.apply_fleet_lifecycle_event(f).await
                                }
                            }
                        });
                    })
                    .await;
                if *shutdown_rx.borrow() {
                    break;
                }
                if res.is_err() {
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_millis(500)) => {}
                        _ = shutdown_rx.changed() => {}
                    }
                } else {
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                        _ = shutdown_rx.changed() => {}
                    }
                }
            }
        })
    }

    /// Apply an incoming Arca `MicroVmLifecycleEvent`: advance `last_event_seq`, update or evict
    /// the cached VM entry, and broadcast zero-PII event to Canvas subscribers.
    pub async fn apply_lifecycle_event(&self, ev: MicroVmLifecycleEvent) {
        self.last_event_seq.fetch_max(ev.seq, Ordering::Relaxed);
        {
            let mut guard = self.sessions.write().await;
            if ev.state.is_terminal_or_evictable() {
                if let Some(existing) = guard.get(&ev.person_key_hmac)
                    && existing.vm_id == ev.vm_id
                {
                    guard.remove(&ev.person_key_hmac);
                }
            } else if let Some(existing) = guard.get_mut(&ev.person_key_hmac)
                && existing.vm_id == ev.vm_id
            {
                existing.state = ev.state;
            }
        }
        let _ = self.events_tx.send(ev);
    }

    /// Apply an incoming `§5.8` `event: instance.lifecycle` event: evict cached VM on `draining`/`destroyed`.
    pub async fn apply_fleet_lifecycle_event(&self, ev: FleetInstanceLifecycleEvent) {
        if ev.is_evictable() {
            let mut guard = self.sessions.write().await;
            guard.retain(|_, vm| vm.vm_id != ev.instance_id);
        }
    }

    /// Ensure an active Firecracker microVM exists for `raw_or_hmac_person` pinned to the current
    /// operator-approved generation, coalescing concurrent spawns via per-person lock & extending
    /// lease via `POST /v1/microvms/{vm_id}/touch` on warm hits.
    async fn ensure_vm_for_person(&self, raw_or_hmac_person: &str) -> Result<CachedMicroVm> {
        let person_hmac = self.normalize_person_key(raw_or_hmac_person);
        let (target_gen_id, target_gen_sha) = self.resolve_active_generation()?;

        let lock = {
            let mut map = self.person_locks.lock().await;
            Arc::clone(
                map.entry(person_hmac.clone())
                    .or_insert_with(|| Arc::new(Mutex::new(()))),
            )
        };
        let _guard = lock.lock().await;

        // 1. Check warm cache under per-person single-flight lock.
        let cached = self.sessions.read().await.get(&person_hmac).cloned();
        if let Some(mut vm) = cached {
            if vm.gen_id == target_gen_id
                && vm.gen_sha256 == target_gen_sha
                && !vm.state.is_terminal_or_evictable()
            {
                match self
                    .client
                    .touch(
                        &vm.vm_id,
                        self.cfg.resources.idle_ttl_s,
                        vm.session_handle.as_deref(),
                    )
                    .await
                {
                    Ok(touched) => {
                        vm.expires_at = touched.expires_at;
                        vm.routed_turns += 1;
                        self.sessions
                            .write()
                            .await
                            .insert(person_hmac.clone(), vm.clone());
                        return Ok(vm);
                    }
                    Err(touch_err) => {
                        // §5.6 split-brain prevention: when holding a kernel-signed `cx1.*` session
                        // handle, an unreachable pinned node MUST surface `session_lost` rather than
                        // silently placing a duplicate second copy on another node!
                        let had_signed_handle = vm.session_handle.is_some();
                        let explicit_gone = touch_err.to_string().contains("HTTP 404")
                            || touch_err.to_string().contains("HTTP 410");
                        self.sessions.write().await.remove(&person_hmac);
                        if had_signed_handle && !explicit_gone {
                            bail!(
                                "session_lost: pinned node unreachable for signed handle on vm `{}` (refusing duplicate re-placement): {touch_err:#}",
                                vm.vm_id
                            );
                        }
                    }
                }
            } else {
                // Operator promoted a newer generation -> retire stale VM before spawning new gen.
                let _ = self
                    .client
                    .destroy(&vm.vm_id, vm.session_handle.as_deref())
                    .await;
                self.sessions.write().await.remove(&person_hmac);
            }
        }

        // 2. Spawn fresh isolated Firecracker microVM for this person & approved generation.
        let session_id = uuid::Uuid::new_v4().to_string();
        let idempotency_key = format!(
            "fcx-{}-{}-{}",
            &person_hmac[5..21],
            target_gen_id,
            &session_id[..8]
        );
        let spawn_req = MicroVmSpawnRequest {
            schema: FRACTAL_CX_SPAWN_SCHEMA_V1.into(),
            tenant_id: self.cfg.tenant_id.clone(),
            pool: self.cfg.pool.clone(),
            role: MicroVmRole::Cx,
            person_key_hmac: person_hmac.clone(),
            session_id,
            idempotency_key,
            rootfs_ref: self.cfg.rootfs_ref.clone(),
            gen_id: target_gen_id.clone(),
            gen_sha256: target_gen_sha.clone(),
            resources: self.cfg.resources,
            network_policy: self.cfg.network_policy,
            secret_names: self.cfg.secret_names.clone(),
        };
        let spawned = self.client.spawn(&spawn_req).await?;
        let vm = CachedMicroVm {
            person_key_hmac: person_hmac.clone(),
            vm_id: spawned.vm_id,
            boot_id: spawned.boot_id,
            gen_id: target_gen_id,
            gen_sha256: target_gen_sha,
            endpoint: spawned.endpoint,
            daemon_token: spawned.daemon_token,
            session_handle: spawned.session_handle,
            state: spawned.state,
            expires_at: spawned.expires_at,
            boot_ms: spawned.boot_ms,
            routed_turns: 1,
        };
        self.sessions
            .write()
            .await
            .insert(person_hmac, vm.clone());
        Ok(vm)
    }

    /// Route an HTTP request (`method`, `path`, `body`) directly to `raw_or_hmac_person`'s
    /// isolated Firecracker microVM `http://<vm_ip>:7700` using its ephemeral `daemon_token`.
    pub async fn route_http(
        &self,
        raw_or_hmac_person: &str,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<ProxiedVmResponse> {
        let vm = self.ensure_vm_for_person(raw_or_hmac_person).await?;
        let transport = ArcaTransport::parse(&vm.endpoint)?;
        let (status, content_type, resp_body) = match transport {
            ArcaTransport::Http {
                host,
                port,
                base_path,
            } => {
                let stream = tokio::time::timeout(
                    self.cfg.request_timeout,
                    TcpStream::connect((host.as_str(), port)),
                )
                .await
                .context("guest microVM HTTP connect timeout")?
                .with_context(|| format!("connecting guest microVM {host}:{port}"))?;
                let full_path = format!("{base_path}{path}");
                let host_hdr = format!("{host}:{port}");
                raw_http_request_with_ct(
                    stream,
                    &host_hdr,
                    method,
                    &full_path,
                    &vm.daemon_token,
                    vm.session_handle.as_deref(),
                    body,
                    self.cfg.request_timeout,
                )
                .await?
            }
            _ => bail!("guest microVM endpoint `{}` must be http://<vm_ip>:7700", vm.endpoint),
        };
        Ok(ProxiedVmResponse {
            status,
            content_type,
            body: resp_body,
            vm_id: vm.vm_id,
            gen_id: vm.gen_id,
            person_key_hmac: vm.person_key_hmac,
        })
    }

    /// Explicitly destroy a person's microVM (`DELETE /v1/microvms/{vm_id}`) and evict from cache.
    pub async fn destroy_person(&self, raw_or_hmac_person: &str) -> Result<bool> {
        let person_hmac = self.normalize_person_key(raw_or_hmac_person);
        let removed = self.sessions.write().await.remove(&person_hmac);
        if let Some(vm) = removed {
            self.client
                .destroy(&vm.vm_id, vm.session_handle.as_deref())
                .await?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

/// Standard RFC 2104 HMAC-SHA256 formatted as `"hmac:<64 lowercase hex>"`.
pub fn compute_person_key_hmac(pepper: &[u8], raw_key: &str) -> String {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if pepper.len() > BLOCK_SIZE {
        let h = Sha256::digest(pepper);
        key_block[..32].copy_from_slice(&h);
    } else {
        key_block[..pepper.len()].copy_from_slice(pepper);
    }
    let mut o_key_pad = [0x5cu8; BLOCK_SIZE];
    let mut i_key_pad = [0x36u8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        o_key_pad[i] ^= key_block[i];
        i_key_pad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(i_key_pad);
    inner.update(raw_key.as_bytes());
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(o_key_pad);
    outer.update(inner_hash);
    let mac = outer.finalize();

    let mut out = String::with_capacity(5 + 64);
    out.push_str("hmac:");
    for b in mac {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn sha256_prefixed(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn env_arca_pq_only() -> bool {
    matches!(
        std::env::var("ALEX_ARCA_PQ_ONLY")
            .ok()
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref(),
        Some("1" | "true" | "yes" | "on")
    )
}

fn build_tls_client(timeout: Duration, pq_only: bool) -> Result<reqwest::Client> {
    alex_agentd::alex_llm::install_pq_provider();
    let provider = if pq_only {
        Arc::new(alex_agentd::alex_llm::pq_only_crypto_provider())
    } else {
        Arc::new(rustls::crypto::aws_lc_rs::default_provider())
    };
    let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("configuring TLS protocol versions")?
        .with_platform_verifier()
        .context("initializing platform TLS verifier")?
        .with_no_client_auth();
    reqwest::Client::builder()
        .use_preconfigured_tls(tls_cfg)
        .timeout(timeout)
        .build()
        .context("building Arca HTTPS client")
}

#[allow(clippy::too_many_arguments)]
async fn raw_http_request<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    host: &str,
    method: &str,
    path: &str,
    bearer_token: &str,
    session_handle: Option<&str>,
    body: Option<&[u8]>,
    timeout: Duration,
) -> Result<(u16, Vec<u8>)> {
    let (status, _ct, bytes) = raw_http_request_with_ct(
        stream,
        host,
        method,
        path,
        bearer_token,
        session_handle,
        body,
        timeout,
    )
    .await?;
    Ok((status, bytes))
}

#[allow(clippy::too_many_arguments)]
async fn raw_http_request_with_ct<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    host: &str,
    method: &str,
    path: &str,
    bearer_token: &str,
    session_handle: Option<&str>,
    body: Option<&[u8]>,
    timeout: Duration,
) -> Result<(u16, String, Vec<u8>)> {
    let body_bytes = body.unwrap_or(&[]);
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {bearer_token}\r\nAccept: application/json, text/event-stream\r\nConnection: close\r\n"
    );
    if let Some(handle) = session_handle {
        if handle.contains('\r') || handle.contains('\n') {
            bail!("invalid {CX_SESSION_HANDLE_HEADER}: must not contain CR/LF");
        }
        req.push_str(&format!("{CX_SESSION_HANDLE_HEADER}: {handle}\r\n"));
    }
    if !body_bytes.is_empty() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body_bytes.len()
        ));
    }
    req.push_str("\r\n");

    tokio::time::timeout(timeout, async {
        stream.write_all(req.as_bytes()).await?;
        if !body_bytes.is_empty() {
            stream.write_all(body_bytes).await?;
        }
        stream.flush().await?;
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await?;
        Ok::<Vec<u8>, std::io::Error>(raw)
    })
    .await
    .context("HTTP request timed out")?
    .context("HTTP I/O failed")
    .and_then(|raw| parse_http_response(&raw))
}

fn parse_http_response(raw: &[u8]) -> Result<(u16, String, Vec<u8>)> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("malformed HTTP response (missing header terminator)"))?;
    let hdr_str = std::str::from_utf8(&raw[..split]).context("non-UTF8 HTTP response headers")?;
    let mut lines = hdr_str.lines();
    let status_line = lines.next().ok_or_else(|| anyhow!("empty HTTP status line"))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| anyhow!("invalid HTTP status line `{status_line}`"))?;

    let mut content_type = "application/json".to_string();
    let mut chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-type") {
                content_type = v.trim().to_string();
            } else if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }
    let raw_body = &raw[split + 4..];
    let body = if chunked {
        decode_chunked_body(raw_body)?
    } else {
        raw_body.to_vec()
    };
    Ok((status, content_type, body))
}

fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = input.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_str = std::str::from_utf8(&input[..pos])
            .context("invalid chunk size")?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16).context("invalid hex chunk size")?;
        input = &input[pos + 2..];
        if size == 0 {
            break;
        }
        if input.len() < size {
            bail!("truncated HTTP chunk");
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size..];
        if input.starts_with(b"\r\n") {
            input = &input[2..];
        }
    }
    Ok(out)
}

async fn stream_sse_over_io<S, F>(
    mut stream: S,
    host: &str,
    path: &str,
    bearer_token: &str,
    since_seq: u64,
    shutdown_rx: &mut watch::Receiver<bool>,
    on_event: &mut F,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnMut(ArcaStreamEvent),
{
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {bearer_token}\r\nAccept: text/event-stream\r\nConnection: keep-alive\r\n"
    );
    if since_seq > 0 {
        req.push_str(&format!("Last-Event-ID: {since_seq}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = reader.read_line(&mut status_line).await?;
    if n == 0 {
        bail!("Arca SSE server closed before response headers");
    }
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if status != 200 {
        bail!("Arca SSE returned HTTP {status}: {}", status_line.trim());
    }
    // Consume response headers until blank line.
    loop {
        let mut hline = String::new();
        let r = reader.read_line(&mut hline).await?;
        if r == 0 || hline == "\r\n" || hline == "\n" {
            break;
        }
    }

    let mut block = String::new();
    loop {
        let mut line = String::new();
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return Ok(());
                }
            }
            read_res = reader.read_line(&mut line) => {
                let bytes = read_res?;
                if bytes == 0 {
                    if !block.trim().is_empty() {
                        emit_parsed_sse_block(&block, on_event);
                    }
                    return Ok(());
                }
                if line == "\n" || line == "\r\n" {
                    emit_parsed_sse_block(&block, on_event);
                    block.clear();
                } else {
                    block.push_str(&line);
                }
            }
        }
    }
}

fn emit_parsed_sse_block<F: FnMut(ArcaStreamEvent)>(block: &str, on_event: &mut F) {
    if let Ok(Some(ev)) = parse_sse_microvm_block(block) {
        on_event(ArcaStreamEvent::MicroVm(ev));
    } else if let Ok(Some(ev)) = parse_sse_fleet_lifecycle_block(block) {
        on_event(ArcaStreamEvent::FleetLifecycle(ev));
    }
}

fn drain_sse_blocks<F: FnMut(ArcaStreamEvent)>(buf: &mut String, on_event: &mut F) {
    let normalized = buf.replace("\r\n", "\n");
    let mut rest = normalized.as_str();
    let mut consumed = 0usize;
    while let Some(pos) = rest.find("\n\n") {
        let block = &rest[..pos];
        emit_parsed_sse_block(block, on_event);
        consumed += pos + 2;
        rest = &rest[pos + 2..];
    }
    if consumed > 0 {
        *buf = normalized[consumed..].to_string();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alex_protocol::evolution::FailureTaxonomyCode;
    use alex_protocol::fractal_cx::FRACTAL_CX_EVENT_SCHEMA_V1;
    use serde_json::{Value, json};
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::UnixListener;

    use crate::daemon::{DaemonConfig, start_daemon};

    #[tokio::test]
    async fn fractal_cx_uds_spawn_coalescing_touch_sse_eviction_and_gen_swap_e2e() {
        // Keep UDS path short (<104B) for macOS SUN_LEN compatibility.
        let short_id = &uuid::Uuid::new_v4().simple().to_string()[..8];
        let tmp = PathBuf::from("/tmp").join(format!("afcx-{short_id}"));
        let evo_dir = tmp.join("evo");
        std::fs::create_dir_all(&evo_dir).unwrap();

        // 1. Start a real guest `alex-serve` daemon representing the spawned Firecracker microVM.
        let vm_token = "ephemeral-guest-vm-token-0123456789abcdef";
        let vm_tok_file = tmp.join("vm.tok");
        std::fs::write(&vm_tok_file, format!("{vm_token}\n")).unwrap();
        let _ = std::fs::set_permissions(&vm_tok_file, std::fs::Permissions::from_mode(0o400));

        let mut vm_cfg = DaemonConfig::from_defaults(tmp.join("gd"), tmp.clone());
        vm_cfg.listen_addr = Some("127.0.0.1:0".parse().unwrap());
        vm_cfg.token_file = vm_tok_file.clone();
        vm_cfg.evolution_dir = Some(evo_dir.clone());
        let (vm_shutdown_tx, vm_shutdown_rx) = watch::channel(false);
        let vm_handle = start_daemon(vm_cfg, vm_shutdown_rx).await.unwrap();
        let vm_endpoint = format!("http://{}", vm_handle.listen_addr.unwrap());

        // 2. Write operator-approved gen-0001.json + active.json.
        let write_gen = |gen_id: &str| -> String {
            let bytes = serde_json::to_vec_pretty(&json!({
                "schema": "alex.evolution.gen.v1",
                "gen_id": gen_id,
                "parent_gen_id": "gen-0000",
                "created_at": "2026-12-08T14:00:00Z",
                "repo_commit": "f355beb",
                "artifacts": {
                    "alex_bin": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                    "expert_cartridge": null,
                    "ple_ngram_patch": null,
                    "system1_models": {}
                },
                "shadow_proof": {
                    "simworld_pass": true,
                    "promotion_split_delta": 0.03,
                    "compliance_regressions": 0,
                    "anchor_canary_drop_pp": 0.0,
                    "kv_hit_rate": 0.995
                }
            }))
            .unwrap();
            let sha = sha256_prefixed(&bytes);
            std::fs::write(evo_dir.join(format!("{gen_id}.json")), &bytes).unwrap();
            std::fs::write(
                evo_dir.join("active.json"),
                serde_json::to_vec_pretty(&json!({
                    "schema": "alex.evolution.active.v1",
                    "gen_id": gen_id,
                    "gen_sha256": sha,
                    "prev_gen_id": "gen-0000",
                    "activated_at": "2026-12-08T14:00:00Z",
                    "promoted_by": "operator",
                    "canary_pct": 100
                }))
                .unwrap(),
            )
            .unwrap();
            sha
        };
        let gen1_sha = write_gen("gen-0001");

        // 3. Spin up a real mock Arca Firecracker controller on Unix domain socket (`services.sock`).
        let arca_sock = tmp.join("services.sock");
        let arca_token = "arca-tenant-bearer-token-abcdef0123456789";
        let listener = UnixListener::bind(&arca_sock).unwrap();

        #[derive(Default)]
        struct MockArcaState {
            spawns: Vec<MicroVmSpawnRequest>,
            issued_handles: BTreeMap<String, String>,
            touches: Vec<(String, Option<String>)>,
            destroys: Vec<(String, Option<String>)>,
            next_vm_seq: u64,
        }
        let mock_state = Arc::new(Mutex::new(MockArcaState::default()));
        let (sse_tx, _) = broadcast::channel::<MicroVmLifecycleEvent>(32);

        let st_srv = Arc::clone(&mock_state);
        let sse_srv = sse_tx.clone();
        let vm_ep_srv = vm_endpoint.clone();
        let arca_tok_srv = arca_token.to_string();
        let mock_server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let st = Arc::clone(&st_srv);
                let sse_tx = sse_srv.clone();
                let vm_ep = vm_ep_srv.clone();
                let expected_tok = arca_tok_srv.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 32 * 1024];
                    let mut total = 0usize;
                    let header_end = loop {
                        let n = stream.read(&mut buf[total..]).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        total += n;
                        if let Some(p) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                            break p;
                        }
                    };
                    let hdr = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let mut lines = hdr.lines();
                    let first = lines.next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
                    let mut auth_ok = false;
                    let mut has_origin = false;
                    let mut content_len = 0usize;
                    let mut req_session_handle: Option<String> = None;
                    for l in lines {
                        if let Some((k, v)) = l.split_once(':') {
                            if k.eq_ignore_ascii_case("authorization")
                                && v.trim() == format!("Bearer {expected_tok}")
                            {
                                auth_ok = true;
                            } else if k.eq_ignore_ascii_case("origin") {
                                has_origin = true;
                            } else if k.eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse().unwrap_or(0);
                            } else if k.eq_ignore_ascii_case(CX_SESSION_HANDLE_HEADER) {
                                req_session_handle = Some(v.trim().to_string());
                            }
                        }
                    }
                    if !auth_ok || has_origin {
                        let _ = stream
                            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                            .await;
                        return;
                    }
                    let mut body = buf[header_end + 4..total].to_vec();
                    while body.len() < content_len {
                        let mut tmp = vec![0u8; 4096];
                        let n = stream.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&tmp[..n]);
                    }
                    body.truncate(content_len);

                    if method == "GET" && path.starts_with("/v1/microvms/events") {
                        let mut rx = sse_tx.subscribe();
                        let _ = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n\r\n: keepalive\n\n")
                            .await;
                        let _ = stream.flush().await;
                        while let Ok(ev) = rx.recv().await {
                            let frame = ev.to_sse_frame().unwrap();
                            if stream.write_all(frame.as_bytes()).await.is_err() {
                                break;
                            }
                            let _ = stream.flush().await;
                        }
                        return;
                    }

                    let (code, resp_val) = if method == "POST" && path == "/v1/microvms/spawn" {
                        let req: MicroVmSpawnRequest = serde_json::from_slice(&body).unwrap();
                        req.validate().unwrap();
                        let mut g = st.lock().await;
                        g.next_vm_seq += 1;
                        let vm_id = format!("fc-vm-{}", g.next_vm_seq);
                        let handle = format!("cx1.eyJub2RlSWQiOiJnOSJ9.sig{}", g.next_vm_seq);
                        g.issued_handles.insert(vm_id.clone(), handle.clone());
                        g.spawns.push(req);
                        (
                            201u16,
                            json!({
                                "vm_id": vm_id,
                                "boot_id": format!("boot-{}", g.next_vm_seq),
                                "state": "ready",
                                "endpoint": vm_ep,
                                "daemon_token": vm_token,
                                "session_handle": handle,
                                "expires_at": "2026-12-08T15:00:00Z",
                                "boot_ms": 115
                            }),
                        )
                    } else if method == "POST" && path.ends_with("/touch") {
                        let vm_id = path
                            .trim_start_matches("/v1/microvms/")
                            .trim_end_matches("/touch")
                            .to_string();
                        let mut g = st.lock().await;
                        let expected = g.issued_handles.get(&vm_id).cloned();
                        g.touches.push((vm_id.clone(), req_session_handle.clone()));
                        if expected.is_some() && req_session_handle != expected {
                            (503u16, json!({"error": "session_lost"}))
                        } else {
                            (
                                200u16,
                                json!({
                                    "vm_id": vm_id,
                                    "expires_at": "2026-12-08T15:10:00Z"
                                }),
                            )
                        }
                    } else if method == "DELETE" && path.starts_with("/v1/microvms/") {
                        let vm_id = path.trim_start_matches("/v1/microvms/").to_string();
                        let mut g = st.lock().await;
                        let expected = g.issued_handles.get(&vm_id).cloned();
                        g.destroys.push((vm_id, req_session_handle.clone()));
                        if expected.is_some() && req_session_handle != expected {
                            (503u16, json!({"error": "session_lost"}))
                        } else {
                            (200u16, json!({"ok": true}))
                        }
                    } else {
                        (404u16, json!({"error": "not_found"}))
                    };
                    let resp_bytes = serde_json::to_vec(&resp_val).unwrap();
                    let header = format!(
                        "HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_bytes.len()
                    );
                    let _ = stream.write_all(header.as_bytes()).await;
                    let _ = stream.write_all(&resp_bytes).await;
                });
            }
        });

        // 4. Start FractalCxDispatcher pointed at Arca UDS + SSE subscriber.
        let disp = FractalCxDispatcher::new(FractalCxConfig {
            arca_endpoint: format!("unix://{}", arca_sock.display()),
            arca_token: arca_token.into(),
            tenant_id: "tenant-demo".into(),
            pool: Some("cx-default".into()),
            rootfs_ref: "ghcr.io/automagik-si/alex@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            evolution_dir: evo_dir.clone(),
            fallback_gen_id: "gen-0000".into(),
            fallback_gen_sha256: gen1_sha.clone(),
            hmac_pepper: b"super-secret-pepper-bytes".to_vec(),
            resources: MicroVmResources::default(),
            network_policy: MicroVmNetworkPolicy::EgressAllowlist,
            secret_names: vec!["alex_llm_api_key".into(), "brain_v3_token".into()],
            request_timeout: Duration::from_secs(5),
        })
        .unwrap();

        let (sse_stop_tx, sse_stop_rx) = watch::channel(false);
        let sse_task = disp.spawn_sse_listener(sse_stop_rx);
        tokio::time::sleep(Duration::from_millis(80)).await;

        // 5. Concurrent requests for Person A coalesce into 1 spawn; Person B gets isolated VM #2!
        let d1 = Arc::clone(&disp);
        let d2 = Arc::clone(&disp);
        let d3 = Arc::clone(&disp);
        let (r_a1, r_a2, r_b1) = tokio::join!(
            d1.route_http("person-raw-phone-A", "GET", "/v1/models", None),
            d2.route_http("person-raw-phone-A", "GET", "/v1/models", None),
            d3.route_http("person-raw-phone-B", "GET", "/v1/models", None),
        );
        let (r_a1, r_a2, r_b1) = (r_a1.unwrap(), r_a2.unwrap(), r_b1.unwrap());
        assert_eq!(r_a1.status, 200);
        assert_eq!(r_a2.status, 200);
        assert_eq!(r_b1.status, 200);
        assert_eq!(r_a1.vm_id, r_a2.vm_id, "concurrent Person A requests must coalesce");
        assert_ne!(r_a1.vm_id, r_b1.vm_id, "Person B must get a distinct isolated microVM");
        assert!(r_a1.person_key_hmac.starts_with("hmac:"));
        assert!(!r_a1.person_key_hmac.contains("person-raw-phone"));

        // Verify zero raw PII in Arca spawn calls AND warm touch fired with signed handle for second Person A turn!
        {
            let st = mock_state.lock().await;
            assert_eq!(st.spawns.len(), 2);
            assert_eq!(st.touches.len(), 1);
            let expected_a_handle = st.issued_handles.get(&r_a1.vm_id).cloned();
            assert_eq!(st.touches[0], (r_a1.vm_id.clone(), expected_a_handle));
            assert_eq!(st.spawns[0].gen_id, "gen-0001");
            assert_eq!(st.spawns[0].gen_sha256, gen1_sha);
            assert!(st.spawns.iter().all(|s| s.person_key_hmac.starts_with("hmac:")));
        }

        // Verify zero daemon_token and zero signed handle in public inventory!
        let inv_json = serde_json::to_string(&disp.list_sessions().await).unwrap();
        assert!(!inv_json.contains(vm_token));
        assert!(!inv_json.contains("cx1."));
        assert!(!inv_json.contains("person-raw-phone"));

        // 6. Emit Arca SSE `destroyed` event for Person A -> dispatcher MUST auto-evict Person A!
        let _ = sse_tx.send(MicroVmLifecycleEvent {
            schema: FRACTAL_CX_EVENT_SCHEMA_V1.into(),
            seq: 1,
            ts: "2026-12-08T14:05:00Z".into(),
            tenant_id: "tenant-demo".into(),
            person_key_hmac: r_a1.person_key_hmac.clone(),
            vm_id: r_a1.vm_id.clone(),
            boot_id: "boot-1".into(),
            gen_id: "gen-0001".into(),
            state: MicroVmState::Destroyed,
            boot_ms: None,
            reason: Some("idle_ttl".into()),
            failure_taxonomy_code: FailureTaxonomyCode::None,
        });
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(disp.list_sessions().await.len(), 1);

        // 7. Operator promotes gen-0002 -> next request for Person B retires old VM & spawns gen-0002!
        let gen2_sha = write_gen("gen-0002");
        let r_b2 = disp
            .route_http("person-raw-phone-B", "GET", "/v1/models", None)
            .await
            .unwrap();
        assert_eq!(r_b2.status, 200);
        assert_eq!(r_b2.gen_id, "gen-0002");
        assert_ne!(r_b2.vm_id, r_b1.vm_id);
        let body_val: Value = serde_json::from_slice(&r_b2.body).unwrap();
        assert!(body_val["data"].is_array());
        {
            let st = mock_state.lock().await;
            let expected_b1_handle = st.issued_handles.get(&r_b1.vm_id).cloned();
            assert!(
                st.destroys
                    .contains(&(r_b1.vm_id.clone(), expected_b1_handle)),
                "gen-swap DELETE must forward X-Arca-Session-Handle"
            );
            let last_spawn = st.spawns.last().unwrap();
            assert_eq!(last_spawn.gen_id, "gen-0002");
            assert_eq!(last_spawn.gen_sha256, gen2_sha);
        }

        // 8. Explicit destroy tears down Person B's gen-0002 VM cleanly with X-Arca-Session-Handle.
        assert!(disp.destroy_person("person-raw-phone-B").await.unwrap());
        {
            let st = mock_state.lock().await;
            let expected_b2_handle = st.issued_handles.get(&r_b2.vm_id).cloned();
            assert!(
                st.destroys
                    .contains(&(r_b2.vm_id.clone(), expected_b2_handle)),
                "destroy_person DELETE must forward X-Arca-Session-Handle"
            );
        }
        assert!(disp.list_sessions().await.is_empty());

        let _ = sse_stop_tx.send(true);
        let _ = sse_task.await;
        mock_server.abort();
        let _ = vm_shutdown_tx.send(true);
        vm_handle.wait().await;
        let _ = std::fs::set_permissions(&vm_tok_file, std::fs::Permissions::from_mode(0o600));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn fractal_cx_signed_handle_session_lost_prevents_split_brain_and_fleet_sse_evicts() {
        let short_id = &uuid::Uuid::new_v4().simple().to_string()[..8];
        let tmp = PathBuf::from("/tmp").join(format!("afcx-sl-{short_id}"));
        let evo_dir = tmp.join("evo");
        std::fs::create_dir_all(&evo_dir).unwrap();

        // 1. Lightweight mock guest HTTP server that records the forwarded `X-Arca-Session-Handle` header.
        let guest_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let guest_addr = guest_listener.local_addr().unwrap();
        let guest_endpoint = format!("http://{guest_addr}");
        let seen_handles = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
        let seen_handles_srv = Arc::clone(&seen_handles);
        let guest_server = tokio::spawn(async move {
            while let Ok((mut s, _)) = guest_listener.accept().await {
                let seen = Arc::clone(&seen_handles_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req_str = String::from_utf8_lossy(&buf[..n]);
                    let mut handle = None;
                    for line in req_str.lines() {
                        if let Some((k, v)) = line.split_once(':')
                            && k.eq_ignore_ascii_case(CX_SESSION_HANDLE_HEADER)
                        {
                            handle = Some(v.trim().to_string());
                        }
                    }
                    seen.lock().await.push(handle);
                    let body = br#"{"ok":true}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.write_all(body).await;
                });
            }
        });

        // 2. Mock Arca UDS server supporting `pool`/`role` assertions, raw SSE frames (`§5.8`
        //    `event: instance.lifecycle`), and toggleable `touch` 503 failure to simulate partition.
        let arca_sock = tmp.join("services.sock");
        let arca_token = "arca-tenant-bearer-token-abcdef0123456789";
        let listener = UnixListener::bind(&arca_sock).unwrap();

        #[derive(Default)]
        struct State {
            spawns: Vec<MicroVmSpawnRequest>,
            touch_handles: Vec<Option<String>>,
            fail_touch_503: bool,
            next_seq: u64,
        }
        let state = Arc::new(Mutex::new(State::default()));
        let (raw_sse_tx, _) = broadcast::channel::<String>(16);

        let st_srv = Arc::clone(&state);
        let sse_srv = raw_sse_tx.clone();
        let ep_srv = guest_endpoint.clone();
        let mock_arca = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let st = Arc::clone(&st_srv);
                let sse_tx = sse_srv.clone();
                let ep = ep_srv.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 32 * 1024];
                    let mut total = 0usize;
                    let header_end = loop {
                        let n = stream.read(&mut buf[total..]).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        total += n;
                        if let Some(p) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                            break p;
                        }
                    };
                    let hdr = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let mut lines = hdr.lines();
                    let first = lines.next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
                    let mut content_len = 0usize;
                    let mut req_session_handle: Option<String> = None;
                    for l in lines {
                        if let Some((k, v)) = l.split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse().unwrap_or(0);
                            } else if k.eq_ignore_ascii_case(CX_SESSION_HANDLE_HEADER) {
                                req_session_handle = Some(v.trim().to_string());
                            }
                        }
                    }
                    let mut body = buf[header_end + 4..total].to_vec();
                    while body.len() < content_len {
                        let mut chunk = vec![0u8; 4096];
                        let n = stream.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&chunk[..n]);
                    }
                    body.truncate(content_len);

                    if method == "GET" && path.starts_with("/v1/microvms/events") {
                        let mut rx = sse_tx.subscribe();
                        let _ = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n: keepalive\n\n")
                            .await;
                        let _ = stream.flush().await;
                        while let Ok(frame) = rx.recv().await {
                            if stream.write_all(frame.as_bytes()).await.is_err() {
                                break;
                            }
                            let _ = stream.flush().await;
                        }
                        return;
                    }

                    let (code, resp_val) = if method == "POST" && path == "/v1/microvms/spawn" {
                        let req: MicroVmSpawnRequest = serde_json::from_slice(&body).unwrap();
                        req.validate().unwrap();
                        let mut g = st.lock().await;
                        g.next_seq += 1;
                        let seq = g.next_seq;
                        g.spawns.push(req);
                        (
                            201u16,
                            json!({
                                "vm_id": format!("fc-vm-{seq}"),
                                "boot_id": format!("boot-{seq}"),
                                "state": "ready",
                                "endpoint": ep,
                                "daemon_token": "guest-tok-0123456789abcdef",
                                "session_handle": format!("cx1.eyJub2RlSWQiOiJnOSJ9.sig{seq}"),
                                "expires_at": "2026-12-08T15:00:00Z",
                                "boot_ms": 95
                            }),
                        )
                    } else if method == "POST" && path.ends_with("/touch") {
                        let fail = {
                            let mut g = st.lock().await;
                            g.touch_handles.push(req_session_handle);
                            g.fail_touch_503
                        };
                        if fail {
                            (503u16, json!({"error": "session_lost"}))
                        } else {
                            let vm_id = path
                                .trim_start_matches("/v1/microvms/")
                                .trim_end_matches("/touch");
                            (200u16, json!({"vm_id": vm_id, "expires_at": "2026-12-08T15:10:00Z"}))
                        }
                    } else {
                        (404u16, json!({"error": "not_found"}))
                    };
                    let bytes = serde_json::to_vec(&resp_val).unwrap();
                    let hdr = format!(
                        "HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        bytes.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes()).await;
                    let _ = stream.write_all(&bytes).await;
                });
            }
        });

        let disp = FractalCxDispatcher::new(FractalCxConfig {
            arca_endpoint: format!("unix://{}", arca_sock.display()),
            arca_token: arca_token.into(),
            tenant_id: "tenant-demo".into(),
            pool: Some("cx-default".into()),
            rootfs_ref: "ghcr.io/automagik-si/alex@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            evolution_dir: evo_dir,
            fallback_gen_id: "gen-0000".into(),
            fallback_gen_sha256: format!("sha256:{}", "a".repeat(64)),
            hmac_pepper: b"pepper-bytes".to_vec(),
            resources: MicroVmResources::default(),
            network_policy: MicroVmNetworkPolicy::EgressAllowlist,
            secret_names: vec![],
            request_timeout: Duration::from_secs(5),
        })
        .unwrap();

        let (sse_stop_tx, sse_stop_rx) = watch::channel(false);
        let sse_task = disp.spawn_sse_listener(sse_stop_rx);
        tokio::time::sleep(Duration::from_millis(60)).await;

        // Turn 1: spawns with PoolAdmission `pool: Some("cx-default")` + `role: Cx` and forwards signed handle.
        let r1 = disp.route_http("person-1", "GET", "/v1/status", None).await.unwrap();
        assert_eq!(r1.vm_id, "fc-vm-1");
        {
            let st = state.lock().await;
            assert_eq!(st.spawns.len(), 1);
            assert_eq!(st.spawns[0].pool.as_deref(), Some("cx-default"));
            assert_eq!(st.spawns[0].role, MicroVmRole::Cx);
        }
        assert_eq!(
            seen_handles.lock().await.as_slice(),
            &[Some("cx1.eyJub2RlSWQiOiJnOSJ9.sig1".to_string())]
        );

        // Turn 2: simulate pinned node partition (`touch` -> HTTP 503).
        // §5.6 invariant: MUST fail closed with `session_lost` and MUST NOT spawn a duplicate second VM!
        state.lock().await.fail_touch_503 = true;
        let err = disp
            .route_http("person-1", "GET", "/v1/status", None)
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("session_lost:"),
            "expected session_lost on unreachable pinned node, got: {err:#}"
        );
        assert_eq!(
            state.lock().await.spawns.len(),
            1,
            "must NOT silently re-place duplicate VM on unreachable signed-handle node"
        );
        assert_eq!(
            state.lock().await.touch_handles.as_slice(),
            &[Some("cx1.eyJub2RlSWQiOiJnOSJ9.sig1".to_string())],
            "touch MUST forward X-Arca-Session-Handle to Arca for §5.6 fencing"
        );

        // Turn 3: after recovery/fresh session, spawn fc-vm-2, then evict it via §5.8 `event: instance.lifecycle` `draining`.
        state.lock().await.fail_touch_503 = false;
        let r2 = disp.route_http("person-1", "GET", "/v1/status", None).await.unwrap();
        assert_eq!(r2.vm_id, "fc-vm-2");
        assert_eq!(disp.list_sessions().await.len(), 1);

        let _ = raw_sse_tx.send(
            "id: 77\nevent: instance.lifecycle\ndata: {\"nodeId\":\"g9\",\"pool\":\"cx-default\",\"instanceId\":\"fc-vm-2\",\"state\":\"draining\",\"bootMs\":95,\"ramMib\":64,\"atMs\":1796750000000}\n\n"
                .to_string(),
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            disp.list_sessions().await.is_empty(),
            "§5.8 instance.lifecycle draining event must auto-evict cached VM"
        );

        let _ = sse_stop_tx.send(true);
        let _ = sse_task.await;
        mock_arca.abort();
        guest_server.abort();
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
