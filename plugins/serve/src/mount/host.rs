//! Zero-TOCTOU Linux `openat2` -> sealed `memfd` -> `execveat(AT_EMPTY_PATH)` launcher,
//! framed 64 KiB NDJSON JSON-RPC 2.0 client (`MountRpcClient`), and `OrganHost` implementation
//! (`MountOrganHost`) integrating directly with `alex_organ::lifecycle::OrganManager`.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alex_mount_abi::frame::error_codes;
use alex_mount_abi::{
    BlobReadRequest, BlobReadResponse, CancelParams, HostHttpRequest, HostHttpResponse,
    HostMediaFetchRequest, HostMediaFetchResponse, RpcEnvelope, RpcError, RpcId, RpcOrigin,
    encode_rpc_frame, read_rpc_frame,
};
use alex_organ::lifecycle::OrganHost;
use alex_organ::manifest::{ExpertSliceSpec, OrganSubscription, VerifiedAssetSnapshot};
#[cfg(target_os = "linux")]
use anyhow::anyhow;
use anyhow::{Result, bail};
use serde_json::{Value, json};
#[cfg(target_os = "linux")]
use tokio::io::BufReader;
use tokio::io::{AsyncBufRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex, Semaphore, mpsc, oneshot};

pub const MAX_MOUNT_BINARY_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB hard cap
pub const MAX_MOUNT_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_RPC_INFLIGHT_LIMIT: usize = 64;

/// Configuration for launching a verified static Rust mount binary.
#[derive(Debug, Clone)]
pub struct MountLaunchConfig {
    /// Enforce OS-level socket denial (Linux seccomp BPF rejecting AF_INET/AF_INET6/AF_NETLINK/AF_PACKET).
    pub deny_direct_sockets: bool,
    /// Maximum concurrent in-flight JSON-RPC calls over the private stdio pipes.
    pub max_inflight: usize,
    /// Optional extra CLI subcommand (defaults to `"serve-rpc"`).
    pub subcommand: String,
}

impl Default for MountLaunchConfig {
    fn default() -> Self {
        Self {
            deny_direct_sockets: true,
            max_inflight: DEFAULT_RPC_INFLIGHT_LIMIT,
            subcommand: "serve-rpc".into(),
        }
    }
}

/// Metadata recorded after a zero-TOCTOU sealed launch.
#[derive(Debug, Clone)]
pub struct SealedLaunchOutcome {
    pub pid: u32,
    pub verified_sha256: String,
    pub byte_len: u64,
    pub socket_sandbox_enforced: bool,
}

/// Callback used when a mounted plugin initiates a `p:` `host.http.send` request.
pub type HostHttpCallback = Arc<
    dyn Fn(
            String,
            u64,
            HostHttpRequest,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<HostHttpResponse, RpcError>> + Send>>
        + Send
        + Sync,
>;

/// Callback used when a mounted plugin initiates a `p:` `host.media.fetch` request.
pub type HostMediaFetchCallback = Arc<
    dyn Fn(
            String,
            u64,
            HostMediaFetchRequest,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<HostMediaFetchResponse, RpcError>> + Send>,
        >
        + Send
        + Sync,
>;

/// Callback used when a mounted plugin initiates a `p:` `blob.read` request.
pub type BlobReadCallback = Arc<
    dyn Fn(
            String,
            u64,
            BlobReadRequest,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<BlobReadResponse, RpcError>> + Send>>
        + Send
        + Sync,
>;

/// Host-mediated callbacks wired into [`MountRpcClient`] for plugin-initiated `p:` RPC calls.
#[derive(Clone, Default)]
pub struct MountHostCallbacks {
    pub http_send: Option<HostHttpCallback>,
    pub media_fetch: Option<HostMediaFetchCallback>,
    pub blob_read: Option<BlobReadCallback>,
}

type PendingMap = HashMap<String, oneshot::Sender<Result<Value, RpcError>>>;

/// Framed 64 KiB NDJSON JSON-RPC 2.0 client to one sandboxed mount child process (or stream pair).
///
/// Uses a dedicated bounded writer task (`write_tx`) that exclusively owns the pipe so caller
/// timeouts/cancellations can NEVER leave a half-written NDJSON frame on the stream, and the
/// stdout reader loop never blocks awaiting writes or plugin callbacks.
pub struct MountRpcClient {
    mount_id: String,
    generation: u64,
    write_tx: mpsc::Sender<RpcEnvelope>,
    pending: Arc<Mutex<PendingMap>>,
    seq: AtomicU64,
    inflight: Arc<AtomicUsize>,
    sem: Arc<Semaphore>,
    alive: Arc<AtomicBool>,
    child_pid: StdMutex<Option<i32>>,
    reader_task: StdMutex<Option<tokio::task::JoinHandle<()>>>,
    writer_task: StdMutex<Option<tokio::task::JoinHandle<()>>>,
}

impl std::fmt::Debug for MountRpcClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MountRpcClient")
            .field("mount_id", &self.mount_id)
            .field("generation", &self.generation)
            .field("alive", &self.is_alive())
            .field("inflight", &self.inflight_count())
            .finish()
    }
}

impl MountRpcClient {
    /// Construct a client over any async stream pair (used by both sealed Linux pipes & E2E tests).
    pub fn from_streams<R, W>(
        mount_id: impl Into<String>,
        generation: u64,
        reader: R,
        writer: W,
        child_pid: Option<i32>,
        max_inflight: usize,
        host_http_cb: Option<HostHttpCallback>,
    ) -> Arc<Self>
    where
        R: AsyncBufRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        Self::from_streams_with_callbacks(
            mount_id,
            generation,
            reader,
            writer,
            child_pid,
            max_inflight,
            MountHostCallbacks {
                http_send: host_http_cb,
                media_fetch: None,
                blob_read: None,
            },
        )
    }

    /// Construct a client with full host-mediated callbacks (`host.http.send`,
    /// `host.media.fetch`, and `blob.read`).
    pub fn from_streams_with_callbacks<R, W>(
        mount_id: impl Into<String>,
        generation: u64,
        reader: R,
        writer: W,
        child_pid: Option<i32>,
        max_inflight: usize,
        callbacks: MountHostCallbacks,
    ) -> Arc<Self>
    where
        R: AsyncBufRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let mount_id_str = mount_id.into();
        let (write_tx, mut write_rx) = mpsc::channel::<RpcEnvelope>(max_inflight.max(1) * 4);
        let pending: Arc<Mutex<PendingMap>> = Arc::new(Mutex::new(HashMap::new()));
        let alive = Arc::new(AtomicBool::new(true));

        let writer_alive = Arc::clone(&alive);
        let writer_pending = Arc::clone(&pending);
        let writer_task = tokio::spawn(async move {
            let mut w = writer;
            while let Some(env) = write_rx.recv().await {
                // Separate per-frame encoding/size errors from transport pipe I/O errors so a single
                // malformed/oversized frame can never tear down unrelated in-flight calls.
                let Ok(encoded) = encode_rpc_frame(&env) else {
                    continue;
                };
                if w.write_all(&encoded).await.is_err() || w.flush().await.is_err() {
                    writer_alive.store(false, Ordering::SeqCst);
                    let mut map = writer_pending.lock().await;
                    for (_, tx) in map.drain() {
                        let _ = tx.send(Err(RpcError::new(
                            error_codes::INTERNAL_ERROR,
                            "mount child stdin write failed; closing IPC transport",
                        )));
                    }
                    break;
                }
            }
        });

        let reader_pending = Arc::clone(&pending);
        let reader_alive = Arc::clone(&alive);
        let reader_write_tx = write_tx.clone();
        let reader_mount = mount_id_str.clone();
        let cb_sem = Arc::new(Semaphore::new(max_inflight.max(1)));
        let cb_cancels: Arc<Mutex<HashMap<String, oneshot::Sender<()>>>> =
            Arc::new(Mutex::new(HashMap::new()));

        let task = tokio::spawn(async move {
            let mut r = reader;
            let mut buf = Vec::new();
            #[allow(clippy::while_let_loop)]
            loop {
                match read_rpc_frame(&mut r, &mut buf).await {
                    Ok(Some(env)) => {
                        if env.is_response() {
                            if let Some(id) = env.id.clone()
                                && let Some(tx) = reader_pending.lock().await.remove(&id)
                            {
                                let res = if env.generation != generation {
                                    Err(RpcError::new(
                                        error_codes::STALE_GENERATION,
                                        format!(
                                            "reply generation {} != expected mount generation {generation}",
                                            env.generation
                                        ),
                                    ))
                                } else if let Some(err) = env.error {
                                    Err(err)
                                } else {
                                    Ok(env.result.unwrap_or(Value::Null))
                                };
                                let _ = tx.send(res);
                            }
                        } else if env.is_notification() {
                            // Plugin-initiated cancellation notification for in-flight `p:` callbacks.
                            if env.method.as_deref() == Some("rpc.cancel")
                                && env.generation == generation
                                && let Some(params) = env.params
                                && let Ok(cancel) = serde_json::from_value::<CancelParams>(params)
                                && let Some(tx) = cb_cancels.lock().await.remove(&cancel.id)
                            {
                                let _ = tx.send(());
                            }
                        } else if env.is_request() {
                            // Plugin-initiated request: enforce `p:` origin and dispatch off-reader!
                            let req_id = env.id.clone().unwrap_or_default();
                            if !matches!(RpcId::parse(&req_id).map(|r| r.origin), Ok(RpcOrigin::Plugin)) {
                                let _ = reader_write_tx.try_send(RpcEnvelope::response_err(
                                    req_id,
                                    generation,
                                    RpcError::new(
                                        error_codes::INVALID_REQUEST,
                                        "plugin-initiated request id must carry `p:` origin prefix",
                                    ),
                                ));
                                continue;
                            }
                            let method = env.method.clone().unwrap_or_default();
                            let req_gen = env.generation;
                            // Bind plugin-initiated requests strictly to the originating transport's
                            // assigned generation BEFORE dispatching callbacks (fail-closed!).
                            if req_gen != generation {
                                let _ = reader_write_tx.try_send(RpcEnvelope::response_err(
                                    req_id,
                                    generation,
                                    RpcError::new(
                                        error_codes::STALE_GENERATION,
                                        format!(
                                            "plugin request generation {req_gen} != transport generation {generation}"
                                        ),
                                    ),
                                ));
                                continue;
                            }
                            let params = env.params.clone().unwrap_or_else(|| json!({}));
                            let cb_deadline_ms = env.deadline_ms;
                            let Ok(permit) = Arc::clone(&cb_sem).try_acquire_owned() else {
                                let _ = reader_write_tx.try_send(RpcEnvelope::response_err(
                                    req_id,
                                    generation,
                                    RpcError::new(
                                        error_codes::QUEUE_FULL,
                                        "host plugin-callback queue full",
                                    ),
                                ));
                                continue;
                            };
                            let (cancel_tx, cancel_rx) = oneshot::channel();
                            cb_cancels.lock().await.insert(req_id.clone(), cancel_tx);
                            let cb_cancels_c = Arc::clone(&cb_cancels);
                            let cbs = callbacks.clone();
                            let tx_c = reader_write_tx.clone();
                            let mount_c = reader_mount.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                let encode_or_err = |req_id_s: String, val: Value, cap_msg: &str| {
                                    let candidate = RpcEnvelope::response_ok(
                                        req_id_s.clone(),
                                        generation,
                                        val,
                                    );
                                    if encode_rpc_frame(&candidate).is_ok() {
                                        candidate
                                    } else {
                                        RpcEnvelope::response_err(
                                            req_id_s,
                                            generation,
                                            RpcError::new(error_codes::INVALID_PARAMS, cap_msg),
                                        )
                                    }
                                };
                                let req_id_exec = req_id.clone();
                                let cb_fut = async move {
                                    match method.as_str() {
                                        "host.http.send" => {
                                            if let Some(cb) = &cbs.http_send {
                                                match serde_json::from_value::<HostHttpRequest>(params) {
                                                    Ok(hreq) => match cb(mount_c, req_gen, hreq).await {
                                                        Ok(hresp) => encode_or_err(
                                                            req_id_exec,
                                                            serde_json::to_value(hresp)
                                                                .unwrap_or_else(|_| json!({})),
                                                            "host.http.send response exceeds 64 KiB RPC frame cap",
                                                        ),
                                                        Err(err) => RpcEnvelope::response_err(
                                                            req_id_exec,
                                                            generation,
                                                            err,
                                                        ),
                                                    },
                                                    Err(e) => RpcEnvelope::response_err(
                                                        req_id_exec,
                                                        generation,
                                                        RpcError::new(
                                                            error_codes::INVALID_PARAMS,
                                                            format!("invalid host.http.send params: {e}"),
                                                        ),
                                                    ),
                                                }
                                            } else {
                                                RpcEnvelope::response_err(
                                                    req_id_exec,
                                                    generation,
                                                    RpcError::new(
                                                        error_codes::EGRESS_DENIED,
                                                        "host egress broker not configured (fail-closed)",
                                                    ),
                                                )
                                            }
                                        }
                                        "host.media.fetch" => {
                                            if let Some(cb) = &cbs.media_fetch {
                                                match serde_json::from_value::<HostMediaFetchRequest>(params) {
                                                    Ok(mreq) => match cb(mount_c, req_gen, mreq).await {
                                                        Ok(mresp) => encode_or_err(
                                                            req_id_exec,
                                                            serde_json::to_value(mresp)
                                                                .unwrap_or_else(|_| json!({})),
                                                            "host.media.fetch response exceeds 64 KiB RPC frame cap",
                                                        ),
                                                        Err(err) => RpcEnvelope::response_err(
                                                            req_id_exec,
                                                            generation,
                                                            err,
                                                        ),
                                                    },
                                                    Err(e) => RpcEnvelope::response_err(
                                                        req_id_exec,
                                                        generation,
                                                        RpcError::new(
                                                            error_codes::INVALID_PARAMS,
                                                            format!("invalid host.media.fetch params: {e}"),
                                                        ),
                                                    ),
                                                }
                                            } else {
                                                RpcEnvelope::response_err(
                                                    req_id_exec,
                                                    generation,
                                                    RpcError::new(
                                                        error_codes::EGRESS_DENIED,
                                                        "host media fetch broker not configured (fail-closed)",
                                                    ),
                                                )
                                            }
                                        }
                                        "blob.read" => {
                                            if let Some(cb) = &cbs.blob_read {
                                                match serde_json::from_value::<BlobReadRequest>(params) {
                                                    Ok(breq) => match cb(mount_c, req_gen, breq).await {
                                                        Ok(bresp) => encode_or_err(
                                                            req_id_exec,
                                                            serde_json::to_value(bresp)
                                                                .unwrap_or_else(|_| json!({})),
                                                            "blob.read response exceeds 64 KiB RPC frame cap",
                                                        ),
                                                        Err(err) => RpcEnvelope::response_err(
                                                            req_id_exec,
                                                            generation,
                                                            err,
                                                        ),
                                                    },
                                                    Err(e) => RpcEnvelope::response_err(
                                                        req_id_exec,
                                                        generation,
                                                        RpcError::new(
                                                            error_codes::INVALID_PARAMS,
                                                            format!("invalid blob.read params: {e}"),
                                                        ),
                                                    ),
                                                }
                                            } else {
                                                RpcEnvelope::response_err(
                                                    req_id_exec,
                                                    generation,
                                                    RpcError::new(
                                                        error_codes::METHOD_NOT_FOUND,
                                                        "host blob store not configured (fail-closed)",
                                                    ),
                                                )
                                            }
                                        }
                                        _ => RpcEnvelope::response_err(
                                            req_id_exec,
                                            generation,
                                            RpcError::new(
                                                error_codes::METHOD_NOT_FOUND,
                                                format!("unsupported plugin->host method `{method}`"),
                                            ),
                                        ),
                                    }
                                };

                                let resp = if let Some(dl) = cb_deadline_ms {
                                    let now = now_unix_ms();
                                    if now >= dl {
                                        RpcEnvelope::response_err(
                                            req_id.clone(),
                                            generation,
                                            RpcError::new(
                                                error_codes::DEADLINE_EXCEEDED,
                                                "plugin callback deadline already expired",
                                            ),
                                        )
                                    } else {
                                        let wait = Duration::from_millis(dl - now);
                                        tokio::select! {
                                            r = tokio::time::timeout(wait, cb_fut) => match r {
                                                Ok(env) => env,
                                                Err(_) => RpcEnvelope::response_err(
                                                    req_id.clone(),
                                                    generation,
                                                    RpcError::new(
                                                        error_codes::DEADLINE_EXCEEDED,
                                                        "plugin callback deadline exceeded",
                                                    ),
                                                ),
                                            },
                                            _ = cancel_rx => RpcEnvelope::response_err(
                                                req_id.clone(),
                                                generation,
                                                RpcError::new(
                                                    error_codes::CANCELLED,
                                                    "plugin callback cancelled by rpc.cancel",
                                                ),
                                            ),
                                        }
                                    }
                                } else {
                                    tokio::select! {
                                        env = cb_fut => env,
                                        _ = cancel_rx => RpcEnvelope::response_err(
                                            req_id.clone(),
                                            generation,
                                            RpcError::new(
                                                error_codes::CANCELLED,
                                                "plugin callback cancelled by rpc.cancel",
                                            ),
                                        ),
                                    }
                                };
                                cb_cancels_c.lock().await.remove(&req_id);
                                let _ = tx_c.send(resp).await;
                            });
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }
            for (_, tx) in cb_cancels.lock().await.drain() {
                let _ = tx.send(());
            }
            reader_alive.store(false, Ordering::SeqCst);
            let mut map = reader_pending.lock().await;
            for (_, tx) in map.drain() {
                let _ = tx.send(Err(RpcError::new(
                    error_codes::INTERNAL_ERROR,
                    "mount child process IPC stream closed",
                )));
            }
        });

        Arc::new(Self {
            mount_id: mount_id_str,
            generation,
            write_tx,
            pending,
            seq: AtomicU64::new(1),
            inflight: Arc::new(AtomicUsize::new(0)),
            sem: Arc::new(Semaphore::new(max_inflight.max(1))),
            alive,
            child_pid: StdMutex::new(child_pid),
            reader_task: StdMutex::new(Some(task)),
            writer_task: StdMutex::new(Some(writer_task)),
        })
    }

    pub fn mount_id(&self) -> &str {
        &self.mount_id
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    pub fn inflight_count(&self) -> usize {
        self.inflight.load(Ordering::SeqCst)
    }

    /// Execute one bounded JSON-RPC 2.0 request (`h:<seq>`) with deadline and `rpc.cancel` on timeout.
    pub async fn call(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, RpcError> {
        self.call_with_generation(method, params, self.generation, timeout)
            .await
    }

    /// Execute a JSON-RPC request with an explicit generation header (also used for stale-fence tests).
    ///
    /// Bounds the ENTIRE call lifecycle (pipe write + response wait) under one absolute deadline
    /// and installs a Drop-safe `PendingCallGuard` so turn cancellation never leaks pending state
    /// or blocks the caller waiting on a slow `rpc.cancel` write.
    pub async fn call_with_generation(
        &self,
        method: &str,
        params: Value,
        generation_override: u64,
        timeout: Duration,
    ) -> Result<Value, RpcError> {
        if !self.is_alive() {
            return Err(RpcError::new(
                error_codes::INTERNAL_ERROR,
                format!("mount `{}` child process is not alive", self.mount_id),
            ));
        }
        let permit = Arc::clone(&self.sem).try_acquire_owned().map_err(|_| {
            RpcError::new(
                error_codes::QUEUE_FULL,
                format!("mount `{}` host->plugin queue full", self.mount_id),
            )
        })?;

        struct PendingCallGuard {
            id_str: String,
            generation: u64,
            pending: Arc<Mutex<PendingMap>>,
            write_tx: mpsc::Sender<RpcEnvelope>,
            inflight: Arc<AtomicUsize>,
            completed: bool,
            cancel_reason: Option<&'static str>,
        }
        impl Drop for PendingCallGuard {
            fn drop(&mut self) {
                self.inflight.fetch_sub(1, Ordering::SeqCst);
                if !self.completed {
                    let id = self.id_str.clone();
                    let gen_val = self.generation;
                    let pending = Arc::clone(&self.pending);
                    let write_tx = self.write_tx.clone();
                    let reason = self.cancel_reason.unwrap_or("caller_future_dropped");
                    let cancel_env = RpcEnvelope::notification(
                        gen_val,
                        "rpc.cancel",
                        serde_json::to_value(CancelParams {
                            id: id.clone(),
                            reason: Some(reason.into()),
                        })
                        .unwrap_or_else(|_| json!({})),
                    );
                    let _ = write_tx.try_send(cancel_env);
                    if let Ok(rt) = tokio::runtime::Handle::try_current() {
                        rt.spawn(async move {
                            pending.lock().await.remove(&id);
                        });
                    }
                }
            }
        }

        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let rpc_id = RpcId::host(seq);
        let id_str = rpc_id.to_string();
        let deadline_instant = tokio::time::Instant::now() + timeout;
        let deadline_ms = now_unix_ms().saturating_add(timeout.as_millis() as u64);

        let (tx, rx) = oneshot::channel();
        self.pending.lock().await.insert(id_str.clone(), tx);
        self.inflight.fetch_add(1, Ordering::SeqCst);

        let mut guard = PendingCallGuard {
            id_str: id_str.clone(),
            generation: self.generation,
            pending: Arc::clone(&self.pending),
            write_tx: self.write_tx.clone(),
            inflight: Arc::clone(&self.inflight),
            completed: false,
            cancel_reason: None,
        };

        let env = RpcEnvelope::request(rpc_id, generation_override, Some(deadline_ms), method, params);
        // Validate both envelope structure AND serialized <= 64 KiB frame size BEFORE enqueuing
        // so oversized payloads fail per-call without ever disrupting the shared IPC writer.
        if let Err(err) = encode_rpc_frame(&env) {
            guard.completed = true;
            self.pending.lock().await.remove(&id_str);
            return Err(RpcError::new(
                error_codes::INVALID_PARAMS,
                format!("RPC frame rejected before send: {err:#}"),
            ));
        }
        let full_call = async {
            self.write_tx.send(env).await.map_err(|_| {
                RpcError::new(
                    error_codes::INTERNAL_ERROR,
                    "mount child writer task closed",
                )
            })?;
            match rx.await {
                Ok(inner) => inner,
                Err(_) => Err(RpcError::new(
                    error_codes::INTERNAL_ERROR,
                    "mount child closed pipe before replying",
                )),
            }
        };

        let res = match tokio::time::timeout_at(deadline_instant, full_call).await {
            Ok(inner) => {
                guard.completed = true;
                self.pending.lock().await.remove(&id_str);
                inner
            }
            Err(_) => {
                guard.cancel_reason = Some("host_deadline_exceeded");
                Err(RpcError::new(
                    error_codes::DEADLINE_EXCEEDED,
                    format!("RPC `{method}` timed out after {}ms", timeout.as_millis()),
                ))
            }
        };

        drop(guard);
        drop(permit);
        res
    }

    /// Graceful `shutdown` up to `drain_timeout` (hard-capped at 5s), followed by forced reap.
    pub async fn shutdown_and_reap(&self, drain_timeout: Duration) {
        let capped = drain_timeout.min(MAX_MOUNT_DRAIN_TIMEOUT);
        if self.is_alive() {
            let _ = self
                .call(
                    "shutdown",
                    json!({ "drain_ms": capped.as_millis() as u64 }),
                    capped,
                )
                .await;
        }
        self.alive.store(false, Ordering::SeqCst);
        if let Some(handle) = self.reader_task.lock().expect("reader_task").take() {
            handle.abort();
        }
        if let Some(handle) = self.writer_task.lock().expect("writer_task").take() {
            handle.abort();
        }
        self.reap_child_process();
    }

    /// Force-kill the child immediately (used by crash-recovery tests and emergency teardown).
    pub fn force_kill(&self) {
        self.alive.store(false, Ordering::SeqCst);
        self.reap_child_process();
    }

    fn reap_child_process(&self) {
        #[cfg(unix)]
        {
            if let Some(pid) = self.child_pid.lock().expect("child_pid").take() {
                unsafe {
                    let _ = libc::kill(pid, libc::SIGKILL);
                    let mut status: libc::c_int = 0;
                    let _ = libc::waitpid(pid, &mut status, 0);
                }
            }
        }
    }
}

impl Drop for MountRpcClient {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::SeqCst);
        if let Some(handle) = self.reader_task.get_mut().ok().and_then(|h| h.take()) {
            handle.abort();
        }
        if let Some(handle) = self.writer_task.get_mut().ok().and_then(|h| h.take()) {
            handle.abort();
        }
        self.reap_child_process();
    }
}

/// Zero-TOCTOU binary verifier & launcher (`openat2` -> single-read sealed `memfd` -> SHA-256 verify
/// BEFORE ANY exec -> `execveat(sealed_fd, "", AT_EMPTY_PATH)`).
#[cfg(target_os = "linux")]
pub fn launch_verified_mount_binary(
    organ_root: &Path,
    rel_binary_path: &str,
    expected_artifact_sha256: &str,
    mount_id: &str,
    generation: u64,
    cfg: &MountLaunchConfig,
    host_http_cb: Option<HostHttpCallback>,
) -> Result<(Arc<MountRpcClient>, SealedLaunchOutcome)> {
    launch_verified_mount_binary_with_callbacks(
        organ_root,
        rel_binary_path,
        expected_artifact_sha256,
        mount_id,
        generation,
        cfg,
        MountHostCallbacks {
            http_send: host_http_cb,
            media_fetch: None,
            blob_read: None,
        },
    )
}

/// Zero-TOCTOU launcher with full host callbacks (`host.http.send`, `host.media.fetch`, `blob.read`).
#[cfg(target_os = "linux")]
pub fn launch_verified_mount_binary_with_callbacks(
    organ_root: &Path,
    rel_binary_path: &str,
    expected_artifact_sha256: &str,
    mount_id: &str,
    generation: u64,
    cfg: &MountLaunchConfig,
    callbacks: MountHostCallbacks,
) -> Result<(Arc<MountRpcClient>, SealedLaunchOutcome)> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    use alex_mount_abi::{sha256_prefixed, validate_relative_path};
    use sha2::{Digest, Sha256};

    validate_relative_path("binary_path", rel_binary_path)?;

    // Linux `struct open_how` for `SYS_openat2`.
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    const RESOLVE_NO_XDEV: u64 = 0x01;
    const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    const RESOLVE_BENEATH: u64 = 0x08;

    let root_c = CString::new(organ_root.as_os_str().as_bytes())
        .map_err(|_| anyhow!("organ root path contains NUL"))?;
    let raw_dirfd = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw_dirfd < 0 {
        bail!(
            "failed to open organ root {}: {}",
            organ_root.display(),
            std::io::Error::last_os_error()
        );
    }
    let dirfd = unsafe { OwnedFd::from_raw_fd(raw_dirfd) };

    let rel_c = CString::new(rel_binary_path.as_bytes())
        .map_err(|_| anyhow!("binary_path contains NUL"))?;
    let how = OpenHow {
        flags: (libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV,
    };
    let raw_bin_fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dirfd.as_raw_fd(),
            rel_c.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if raw_bin_fd < 0 {
        bail!(
            "openat2(BENEATH|NO_SYMLINKS|NO_MAGICLINKS|NO_XDEV) refused `{rel_binary_path}`: {}",
            std::io::Error::last_os_error()
        );
    }
    let bin_fd = unsafe { OwnedFd::from_raw_fd(raw_bin_fd as libc::c_int) };

    // Require regular file with nlink == 1 (reject FIFOs, symlinks, hardlink substitution).
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(bin_fd.as_raw_fd(), &mut st) } != 0 {
        bail!(
            "fstat failed on `{rel_binary_path}`: {}",
            std::io::Error::last_os_error()
        );
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        bail!("refusing non-regular file `{rel_binary_path}`");
    }
    if st.st_nlink != 1 {
        bail!(
            "refusing hardlinked mount binary `{rel_binary_path}` (nlink={}, expected 1)",
            st.st_nlink
        );
    }
    if (st.st_size as u64) > MAX_MOUNT_BINARY_BYTES {
        bail!(
            "mount binary `{rel_binary_path}` exceeds MAX_MOUNT_BINARY_BYTES ({} > {MAX_MOUNT_BINARY_BYTES})",
            st.st_size
        );
    }

    // Create anonymous executable memfd with sealing enabled.
    let mfd_name = CString::new("alex-mount-bin").unwrap();
    let raw_memfd = unsafe {
        libc::memfd_create(
            mfd_name.as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if raw_memfd < 0 {
        bail!(
            "memfd_create failed: {}",
            std::io::Error::last_os_error()
        );
    }
    let memfd = unsafe { OwnedFd::from_raw_fd(raw_memfd) };

    // Stream ONCE from bin_fd into memfd while incrementally hashing SHA-256.
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = unsafe {
            libc::read(
                bin_fd.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            bail!("reading mount binary `{rel_binary_path}` failed: {err}");
        }
        if n == 0 {
            break;
        }
        let n = n as usize;
        total = total.saturating_add(n as u64);
        if total > MAX_MOUNT_BINARY_BYTES {
            bail!("mount binary stream exceeded {MAX_MOUNT_BINARY_BYTES} bytes");
        }
        hasher.update(&buf[..n]);
        let mut written = 0usize;
        while written < n {
            let w = unsafe {
                libc::write(
                    memfd.as_raw_fd(),
                    buf[written..n].as_ptr().cast(),
                    n - written,
                )
            };
            if w < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                bail!("writing sealed memfd failed: {err}");
            }
            written += w as usize;
        }
    }
    drop(bin_fd);
    drop(dirfd);

    // Verify SHA-256 BEFORE sealing or ANY exec!
    let actual_digest = format!(
        "sha256:{}",
        crate::mount::attest::encode_hex(&hasher.finalize())
    );
    let _ = sha256_prefixed; // keep import explicit for parity
    if actual_digest != expected_artifact_sha256 {
        bail!(
            "mount binary `{rel_binary_path}` SHA-256 mismatch before exec: expected `{expected_artifact_sha256}`, got `{actual_digest}`"
        );
    }

    // Kernel-seal memfd immutable BEFORE execveat.
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
    if unsafe { libc::fcntl(memfd.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0 {
        bail!(
            "failed to seal mount memfd: {}",
            std::io::Error::last_os_error()
        );
    }

    // Prepare private stdin/stdout pipes (`O_CLOEXEC`).
    let mut stdin_fds = [0 as libc::c_int; 2];
    let mut stdout_fds = [0 as libc::c_int; 2];
    if unsafe { libc::pipe2(stdin_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        bail!("pipe2(stdin) failed: {}", std::io::Error::last_os_error());
    }
    if unsafe { libc::pipe2(stdout_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        unsafe {
            libc::close(stdin_fds[0]);
            libc::close(stdin_fds[1]);
        }
        bail!("pipe2(stdout) failed: {}", std::io::Error::last_os_error());
    }

    let argv0 = CString::new(mount_id).map_err(|_| anyhow!("mount_id contains NUL"))?;
    let argv1 = CString::new(cfg.subcommand.as_str())
        .map_err(|_| anyhow!("subcommand contains NUL"))?;
    let empty_path = CString::new("").unwrap();
    let argv: [*const libc::c_char; 3] = [argv0.as_ptr(), argv1.as_ptr(), std::ptr::null()];
    // Zero ambient credentials in child environment!
    let envp: [*const libc::c_char; 1] = [std::ptr::null()];
    let deny_sockets = cfg.deny_direct_sockets;
    let sealed_raw = memfd.as_raw_fd();

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        unsafe {
            for fd in [stdin_fds[0], stdin_fds[1], stdout_fds[0], stdout_fds[1]] {
                if fd > 2 {
                    libc::close(fd);
                }
            }
        }
        bail!("fork() failed: {}", std::io::Error::last_os_error());
    }
    if pid == 0 {
        // Child process: strictly async-signal-safe syscalls only!
        unsafe {
            let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
            if libc::dup2(stdin_fds[0], libc::STDIN_FILENO) < 0 {
                libc::_exit(126);
            }
            if libc::dup2(stdout_fds[1], libc::STDOUT_FILENO) < 0 {
                libc::_exit(126);
            }
            let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY);
            if devnull >= 0 {
                let _ = libc::dup2(devnull, libc::STDERR_FILENO);
                if devnull > 2 {
                    libc::close(devnull);
                }
            }
            for fd in [stdin_fds[0], stdin_fds[1], stdout_fds[0], stdout_fds[1]] {
                if fd > 2 {
                    libc::close(fd);
                }
            }

            let _ = libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
            if deny_sockets && !install_seccomp_deny_network_sockets() {
                libc::_exit(125);
            }
            libc::syscall(
                libc::SYS_execveat,
                sealed_raw,
                empty_path.as_ptr(),
                argv.as_ptr(),
                envp.as_ptr(),
                libc::AT_EMPTY_PATH,
            );
            libc::_exit(127);
        }
    }

    // Parent process: immediately install RAII PID reap guard before any fallible setup!
    struct ChildPidGuard(Option<i32>);
    impl Drop for ChildPidGuard {
        fn drop(&mut self) {
            if let Some(p) = self.0.take() {
                unsafe {
                    let _ = libc::kill(p, libc::SIGKILL);
                    let mut st: libc::c_int = 0;
                    let _ = libc::waitpid(p, &mut st, 0);
                }
            }
        }
    }
    let mut pid_guard = ChildPidGuard(Some(pid));

    unsafe {
        libc::close(stdin_fds[0]);
        libc::close(stdout_fds[1]);
    }
    drop(memfd);

    let parent_stdin = unsafe { OwnedFd::from_raw_fd(stdin_fds[1]) };
    let parent_stdout = unsafe { OwnedFd::from_raw_fd(stdout_fds[0]) };

    set_nonblocking(parent_stdin.as_raw_fd())?;
    set_nonblocking(parent_stdout.as_raw_fd())?;

    let tx = tokio::net::unix::pipe::Sender::from_owned_fd(parent_stdin)
        .map_err(|e| anyhow!("wrapping mount stdin pipe: {e}"))?;
    let rx = tokio::net::unix::pipe::Receiver::from_owned_fd(parent_stdout)
        .map_err(|e| anyhow!("wrapping mount stdout pipe: {e}"))?;

    let owned_pid = pid_guard.0.take();
    let client = MountRpcClient::from_streams_with_callbacks(
        mount_id,
        generation,
        BufReader::new(rx),
        tx,
        owned_pid,
        cfg.max_inflight,
        callbacks,
    );

    Ok((
        client,
        SealedLaunchOutcome {
            pid: pid as u32,
            verified_sha256: actual_digest,
            byte_len: total,
            socket_sandbox_enforced: cfg.deny_direct_sockets,
        },
    ))
}

#[cfg(target_os = "linux")]
fn set_nonblocking(fd: libc::c_int) -> Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        bail!("fcntl(F_GETFL) failed: {}", std::io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } != 0 {
        bail!("fcntl(F_SETFL) failed: {}", std::io::Error::last_os_error());
    }
    Ok(())
}

/// Kernel seccomp-BPF filter installed in the child before `execveat`:
/// 1. Validates `seccomp_data.arch` (offset 4) strictly against `AUDIT_ARCH_X86_64` /
///    `AUDIT_ARCH_AARCH64` (killing foreign/compat ABIs such as 32-bit `ia32` `SYS_socketcall`).
/// 2. Denies `SYS_socket` unconditionally with `EACCES` across ALL address families (`AF_INET`,
///    `AF_INET6`, `AF_UNIX`, `AF_VSOCK`, `AF_NETLINK`, `AF_PACKET`, etc.) because `serve-rpc`
///    communicates strictly over pre-inherited stdio pipes.
#[cfg(target_os = "linux")]
unsafe fn install_seccomp_deny_network_sockets() -> bool {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        #[repr(C)]
        struct SockFilter {
            code: u16,
            jt: u8,
            jf: u8,
            k: u32,
        }
        #[repr(C)]
        struct SockFprog {
            len: u16,
            filter: *const SockFilter,
        }

        const BPF_LD: u16 = 0x00;
        const BPF_W: u16 = 0x00;
        const BPF_ABS: u16 = 0x20;
        const BPF_JMP: u16 = 0x05;
        const BPF_JEQ: u16 = 0x10;
        #[cfg(target_arch = "x86_64")]
        const BPF_JGE: u16 = 0x30;
        const BPF_K: u16 = 0x00;
        const BPF_RET: u16 = 0x06;

        const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
        const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
        const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
        const SECCOMP_SET_MODE_FILTER: libc::c_ulong = 1;

        #[cfg(target_arch = "x86_64")]
        const EXPECTED_AUDIT_ARCH: u32 = 0xc000_003e; // AUDIT_ARCH_X86_64
        #[cfg(target_arch = "aarch64")]
        const EXPECTED_AUDIT_ARCH: u32 = 0xc000_00b7; // AUDIT_ARCH_AARCH64

        let nr_socket: u32 = libc::SYS_socket as u32;
        let nr_connect: u32 = libc::SYS_connect as u32;
        let deny_eacces: u32 = SECCOMP_RET_ERRNO | (libc::EACCES as u32);
        // `struct seccomp_data`: offset 0 = nr (u32), offset 4 = arch (u32)
        #[cfg(target_arch = "x86_64")]
        let mut prog_filters = [
            // 0: Load arch (offset 4)
            SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: 4 },
            // 1: If arch == AUDIT_ARCH_X86_64 -> jump to 3, else fall through to 2 (KILL)
            SockFilter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 1, jf: 0, k: EXPECTED_AUDIT_ARCH },
            // 2: Kill foreign / compat ABI (prevents 32-bit ia32 SYS_socketcall bypass)
            SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_KILL_PROCESS },
            // 3: Load syscall nr (offset 0)
            SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: 0 },
            // 4: Kill x32 ABI syscalls (share AUDIT_ARCH_X86_64 with __X32_SYSCALL_BIT 0x4000_0000)
            SockFilter { code: BPF_JMP | BPF_JGE | BPF_K, jt: 4, jf: 0, k: 0x4000_0000 },
            // 5: If nr == SYS_socket -> jump to 8 (EACCES), else fall through to 6
            SockFilter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 2, jf: 0, k: nr_socket },
            // 6: If nr == SYS_connect -> jump to 8 (EACCES), else fall through to 7 (ALLOW)
            SockFilter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 1, jf: 0, k: nr_connect },
            // 7: Allow native non-socket/non-connect syscalls
            SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ALLOW },
            // 8: Deny SYS_socket and SYS_connect unconditionally across all address families
            SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: deny_eacces },
            // 9: Kill x32 ABI syscalls
            SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_KILL_PROCESS },
        ];
        #[cfg(target_arch = "aarch64")]
        let mut prog_filters = [
            // 0: Load arch (offset 4)
            SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: 4 },
            // 1: If arch == AUDIT_ARCH_AARCH64 -> jump to 3, else fall through to 2 (KILL)
            SockFilter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 1, jf: 0, k: EXPECTED_AUDIT_ARCH },
            // 2: Kill foreign / compat ABI
            SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_KILL_PROCESS },
            // 3: Load syscall nr (offset 0)
            SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: 0 },
            // 4: If nr == SYS_socket -> jump to 7 (EACCES), else fall through to 5
            SockFilter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 2, jf: 0, k: nr_socket },
            // 5: If nr == SYS_connect -> jump to 7 (EACCES), else fall through to 6 (ALLOW)
            SockFilter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 1, jf: 0, k: nr_connect },
            // 6: Allow native non-socket/non-connect syscalls
            SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ALLOW },
            // 7: Deny SYS_socket and SYS_connect unconditionally across all address families
            SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: deny_eacces },
        ];
        let prog = SockFprog {
            len: prog_filters.len() as u16,
            filter: prog_filters.as_mut_ptr(),
        };
        unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                0 as libc::c_ulong,
                &prog as *const SockFprog,
            ) == 0
        }
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

#[cfg(not(target_os = "linux"))]
pub fn launch_verified_mount_binary(
    _organ_root: &Path,
    _rel_binary_path: &str,
    _expected_artifact_sha256: &str,
    _mount_id: &str,
    _generation: u64,
    _cfg: &MountLaunchConfig,
    _host_http_cb: Option<HostHttpCallback>,
) -> Result<(Arc<MountRpcClient>, SealedLaunchOutcome)> {
    bail!(
        "zero-TOCTOU openat2 + sealed memfd + execveat(AT_EMPTY_PATH) mount launch requires Linux (fail-closed; never falling back to a weaker path-based loader)"
    );
}

#[cfg(not(target_os = "linux"))]
pub fn launch_verified_mount_binary_with_callbacks(
    _organ_root: &Path,
    _rel_binary_path: &str,
    _expected_artifact_sha256: &str,
    _mount_id: &str,
    _generation: u64,
    _cfg: &MountLaunchConfig,
    _callbacks: MountHostCallbacks,
) -> Result<(Arc<MountRpcClient>, SealedLaunchOutcome)> {
    bail!(
        "zero-TOCTOU openat2 + sealed memfd + execveat(AT_EMPTY_PATH) mount launch requires Linux (fail-closed; never falling back to a weaker path-based loader)"
    );
}

/// `OrganHost` implementation (`alex_organ::lifecycle::OrganHost`) bridging `OrganManager`
/// verify/attach/LIFO-teardown directly into stateful host registries inside `alex-serve`.
#[derive(Debug, Default)]
pub struct MountOrganHost {
    events: StdMutex<Vec<String>>,
    expert_slices: StdMutex<BTreeMap<String, String>>,
    workflows: StdMutex<BTreeMap<String, PathBuf>>,
    #[allow(clippy::type_complexity)]
    prompts_and_tools: StdMutex<BTreeMap<String, (Option<PathBuf>, Option<PathBuf>)>>,
    routes: StdMutex<BTreeMap<String, Vec<OrganSubscription>>>,
    subscriptions: StdMutex<BTreeMap<String, Vec<String>>>,
}

impl MountOrganHost {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn recorded_events(&self) -> Vec<String> {
        self.events.lock().expect("organ host events").clone()
    }

    pub fn active_organ_ids(&self) -> Vec<String> {
        self.workflows
            .lock()
            .expect("active workflows")
            .keys()
            .cloned()
            .collect()
    }

    pub fn active_workflow_dir(&self, organ_id: &str) -> Option<PathBuf> {
        self.workflows
            .lock()
            .expect("active workflows")
            .get(organ_id)
            .cloned()
    }

    pub fn active_route_count(&self, organ_id: &str) -> usize {
        self.routes
            .lock()
            .expect("active routes")
            .get(organ_id)
            .map_or(0, Vec::len)
    }

    pub fn active_subscription_ids(&self, organ_id: &str) -> Vec<String> {
        self.subscriptions
            .lock()
            .expect("active subscriptions")
            .get(organ_id)
            .cloned()
            .unwrap_or_default()
    }

    fn record(&self, event: impl Into<String>) {
        self.events.lock().expect("organ host events").push(event.into());
    }
}

impl OrganHost for MountOrganHost {
    fn mount_expert_slice(
        &self,
        organ_id: &str,
        spec: &ExpertSliceSpec,
        _assets: &VerifiedAssetSnapshot,
    ) -> Result<()> {
        let mut map = self.expert_slices.lock().expect("expert slices");
        if map.contains_key(organ_id) {
            bail!("expert slice already mounted for organ `{organ_id}`");
        }
        map.insert(organ_id.to_string(), spec.adapter.clone());
        self.record(format!("mount_expert_slice:{organ_id}:{}", spec.adapter));
        Ok(())
    }

    fn rollback_expert_slice(
        &self,
        organ_id: &str,
        adapter: &str,
        _release_dir: &Path,
    ) -> Result<()> {
        let mut map = self.expert_slices.lock().expect("expert slices");
        if let Some(prev) = map.remove(organ_id)
            && prev != adapter
        {
            bail!(
                "expert slice rollback mismatch for `{organ_id}`: mounted `{prev}`, requested `{adapter}`"
            );
        }
        self.record(format!("rollback_expert_slice:{organ_id}:{adapter}"));
        Ok(())
    }

    fn register_workflows(
        &self,
        organ_id: &str,
        workflows_dir: &Path,
        _assets: &VerifiedAssetSnapshot,
    ) -> Result<()> {
        let mut map = self.workflows.lock().expect("workflows");
        if map.contains_key(organ_id) {
            bail!("workflows already registered for organ `{organ_id}`");
        }
        map.insert(organ_id.to_string(), workflows_dir.to_path_buf());
        self.record(format!("register_workflows:{organ_id}"));
        Ok(())
    }

    fn unregister_workflows(&self, organ_id: &str, _workflows_dir: &Path) -> Result<()> {
        self.workflows.lock().expect("workflows").remove(organ_id);
        self.record(format!("unregister_workflows:{organ_id}"));
        Ok(())
    }

    fn register_prompts_and_tools(
        &self,
        organ_id: &str,
        prompts_dir: Option<&Path>,
        tools_manifest: Option<&Path>,
        _assets: &VerifiedAssetSnapshot,
    ) -> Result<()> {
        let mut map = self.prompts_and_tools.lock().expect("prompts_and_tools");
        if map.contains_key(organ_id) {
            bail!("prompts/tools already registered for organ `{organ_id}`");
        }
        map.insert(
            organ_id.to_string(),
            (
                prompts_dir.map(Path::to_path_buf),
                tools_manifest.map(Path::to_path_buf),
            ),
        );
        self.record(format!("register_prompts_and_tools:{organ_id}"));
        Ok(())
    }

    fn unregister_prompts_and_tools(&self, organ_id: &str) -> Result<()> {
        self.prompts_and_tools
            .lock()
            .expect("prompts_and_tools")
            .remove(organ_id);
        self.record(format!("unregister_prompts_and_tools:{organ_id}"));
        Ok(())
    }

    fn register_routes(&self, organ_id: &str, subscribes: &[OrganSubscription]) -> Result<()> {
        let mut map = self.routes.lock().expect("routes");
        if map.contains_key(organ_id) {
            bail!("routes already registered for organ `{organ_id}`");
        }
        map.insert(organ_id.to_string(), subscribes.to_vec());
        self.record(format!("register_routes:{organ_id}:{}", subscribes.len()));
        Ok(())
    }

    fn unregister_routes(&self, organ_id: &str) -> Result<()> {
        self.routes.lock().expect("routes").remove(organ_id);
        self.record(format!("unregister_routes:{organ_id}"));
        Ok(())
    }

    fn bind_subscriptions(&self, organ_id: &str, subscribes: &[OrganSubscription]) -> Result<()> {
        let mut map = self.subscriptions.lock().expect("subscriptions");
        if map.contains_key(organ_id) {
            bail!("subscriptions already bound for organ `{organ_id}`");
        }
        let ids: Vec<String> = subscribes.iter().map(|s| s.id.clone()).collect();
        map.insert(organ_id.to_string(), ids);
        self.record(format!("bind_subscriptions:{organ_id}:{}", subscribes.len()));
        Ok(())
    }

    fn unbind_subscriptions(&self, organ_id: &str, subscription_ids: &[String]) -> Result<()> {
        let mut map = self.subscriptions.lock().expect("subscriptions");
        if let Some(active) = map.get_mut(organ_id) {
            if subscription_ids.is_empty() {
                active.clear();
            } else {
                active.retain(|id| !subscription_ids.contains(id));
            }
            if active.is_empty() {
                map.remove(organ_id);
            }
        }
        self.record(format!(
            "unbind_subscriptions:{organ_id}:{}",
            subscription_ids.len()
        ));
        Ok(())
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
