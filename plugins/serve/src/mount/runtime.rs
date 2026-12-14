//! Production runtime wiring for `alex.mount.v1` / `alex.organ.rpc.v1`:
//! - [`ToolsJsExecutor`]: live QuickJS-NG (`alex-tools-js`) executor auto-wired in stock `alex-serve`
//! - [`spawn_worker_supervisor`]: generation-leased periodic `worker.start` / `worker.tick` timer loops
//! - [`StimulusSource`] + [`NatsJetStreamSource`] + [`spawn_stimulus_supervisor`]: durable JetStream
//!   stimulus pull consumer driving `MountRegistry::deliver_stimulus` with strict ACK-after-dedup.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::Duration;

use alex_agentd::alex_llm::ToolDef;
use alex_harness::tools::ToolOutcome;
use alex_mount_abi::{HostIdentity, NatsSubjectSpec};
use alex_tools_js::contract::HostSessionContext;
use alex_tools_js::runtime::{
    DEFAULT_TOOL_TIMEOUT_MS, ReloadReport, ToolExecutionOutcome, ToolRegistry,
    execute_tool_js_with_context,
};
use alex_tools_js::transport::{
    HttpTransport, LiveHttpTransport, SecretResolver, ShadowNetworkPolicy,
};
use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Semaphore, watch};
use tokio::task::JoinHandle;

use crate::mount::registry::{JsToolExecutor, MountRegistry};

/// Live QuickJS-NG (`alex-tools-js`) implementation of [`JsToolExecutor`] wired into stock
/// `alex-serve` so JS-only `tools/*.js` execute seamlessly alongside mounted native tools under
/// the shared [`crate::mount::DualToolDispatcher`].
pub struct ToolsJsExecutor {
    registry: StdRwLock<ToolRegistry>,
    transport: Arc<dyn HttpTransport>,
    timeout: Duration,
}

impl ToolsJsExecutor {
    /// Load `tools/*.js` from `root_dir` using PQ TLS 1.3 [`LiveHttpTransport`].
    pub fn load_from_dir(root_dir: &Path, locked_only: bool, shadow_mode: bool) -> Result<Arc<Self>> {
        let shadow_policy = if shadow_mode {
            ShadowNetworkPolicy::block_all_non_get()
        } else {
            ShadowNetworkPolicy::default()
        };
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

impl JsToolExecutor for ToolsJsExecutor {
    fn list_js_tools(&self) -> Vec<ToolDef> {
        let reg = self.registry.read().expect("tools-js read");
        reg.list()
            .into_iter()
            .map(|t| ToolDef {
                name: t.meta.name.clone(),
                description: t.meta.description.clone(),
                parameters: t.meta.parameters.clone(),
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
            let args: Value = match serde_json::from_str(args_json) {
                Ok(v) => v,
                Err(e) => return ToolOutcome::err(format!("INVALID_ARGS_JSON: {e}")),
            };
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

/// Spawn the generation-aware periodic worker timer supervisor driving `worker.start` +
/// `MountRegistry::tick_worker` for every active mounted worker.
///
/// Automatically respects `shadow_mode` / `WorkerSpec::enabled_in_shadow`, cancels superseded
/// generation loops on hot-swap or unmount, and exits cleanly when `shutdown_rx` turns `true`.
pub fn spawn_worker_supervisor(
    registry: Arc<MountRegistry>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut gen_rx = registry.subscribe_generation();
        let mut active_tasks: Vec<JoinHandle<()>> = Vec::new();

        let abort_all = |tasks: &mut Vec<JoinHandle<()>>| {
            for h in tasks.drain(..) {
                h.abort();
            }
        };

        loop {
            abort_all(&mut active_tasks);
            if *shutdown_rx.borrow() {
                break;
            }

            let snap = registry.snapshot();
            let shadow = registry.is_shadow_mode();
            for (mount_id, entry) in &snap.mounts {
                if entry.draining {
                    continue;
                }
                for worker in &entry.spec.workers {
                    if shadow && !worker.enabled_in_shadow {
                        continue;
                    }
                    let reg_c = Arc::clone(&registry);
                    let mid = mount_id.clone();
                    let wid = worker.id.clone();
                    let expected_gen = entry.generation;
                    let interval_ms = worker.interval_ms.max(25);
                    let mut stop_c = shutdown_rx.clone();

                    active_tasks.push(tokio::spawn(async move {
                        // Best-effort worker.start before entering the periodic tick loop.
                        let _ = reg_c.start_worker(&mid, &wid).await;
                        let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
                        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                        loop {
                            tokio::select! {
                                _ = stop_c.changed() => {
                                    if *stop_c.borrow() {
                                        break;
                                    }
                                }
                                _ = ticker.tick() => {
                                    let cur = reg_c.snapshot();
                                    let still_same = cur
                                        .mounts
                                        .get(&mid)
                                        .is_some_and(|m| m.generation == expected_gen && !m.draining && m.client.is_alive());
                                    if !still_same {
                                        break;
                                    }
                                    let _ = reg_c.tick_worker(&mid, &wid).await;
                                }
                            }
                        }
                    }));
                }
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

        abort_all(&mut active_tasks);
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
/// `MountRegistry::deliver_stimulus` commits durable dedup.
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
/// `MountRegistry::deliver_stimulus` for every declared `NatsSubjectSpec`.
///
/// Guarantees:
/// - Respects per-subject `max_inflight` backpressure.
/// - Calls `delivery.ack()` STRICTLY ONLY when `res.ack && res.dedup_committed`.
/// - Calls `delivery.nak()` on any error, timeout, or uncommitted dedup response.
/// - Automatically re-subscribes on hot-swap / unmount and stops cleanly on `shutdown_rx`.
pub fn spawn_stimulus_supervisor(
    registry: Arc<MountRegistry>,
    source: Arc<dyn StimulusSource>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut gen_rx = registry.subscribe_generation();
        let mut active_tasks: Vec<JoinHandle<()>> = Vec::new();

        let abort_all = |tasks: &mut Vec<JoinHandle<()>>| {
            for h in tasks.drain(..) {
                h.abort();
            }
        };

        loop {
            abort_all(&mut active_tasks);
            if *shutdown_rx.borrow() {
                break;
            }

            let snap = registry.snapshot();
            for (mount_id, entry) in &snap.mounts {
                if entry.draining {
                    continue;
                }
                for subj_spec in &entry.spec.subjects {
                    let reg_c = Arc::clone(&registry);
                    let src_c = Arc::clone(&source);
                    let spec_c = subj_spec.clone();
                    let mid = mount_id.clone();
                    let expected_gen = entry.generation;
                    let mut stop_c = shutdown_rx.clone();

                    active_tasks.push(tokio::spawn(async move {
                        let max_inflight = spec_c.max_inflight.max(1) as usize;
                        let sem = Arc::new(Semaphore::new(max_inflight));
                        loop {
                            if *stop_c.borrow() {
                                break;
                            }
                            let cur = reg_c.snapshot();
                            let still_same = cur
                                .mounts
                                .get(&mid)
                                .is_some_and(|m| m.generation == expected_gen && !m.draining && m.client.is_alive());
                            if !still_same {
                                break;
                            }

                            let available = sem.available_permits().max(1).min(max_inflight);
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
                                    tokio::select! {
                                        _ = stop_c.changed() => {
                                            if *stop_c.borrow() { break; }
                                        }
                                        _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                                    }
                                    continue;
                                }
                                Err(_) => {
                                    tokio::select! {
                                        _ = stop_c.changed() => {
                                            if *stop_c.borrow() { break; }
                                        }
                                        _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                                    }
                                    continue;
                                }
                            };

                            for delivery in deliveries {
                                let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                                    break;
                                };
                                let reg_d = Arc::clone(&reg_c);
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let env = delivery.envelope.clone();
                                    match reg_d
                                        .deliver_stimulus(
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
                    }));
                }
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

        abort_all(&mut active_tasks);
    })
}

/// Zero-dependency NATS JetStream TCP pull consumer client (`ALEX_NATS_URL`, `ALEX_NATS_STREAM`).
///
/// Speaks the standard NATS text wire protocol (`INFO` / `CONNECT` / `PING`->`PONG` / `SUB` /
/// `PUB $JS.API.CONSUMER.MSG.NEXT.<stream>.<durable>` / `MSG` / `HMSG` / `+ACK` / `-NAK`).
pub struct NatsJetStreamSource {
    addr: String,
    stream: String,
    auth_token: Option<String>,
    conn: Arc<Mutex<Option<BufReader<TcpStream>>>>,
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
            conn: Arc::new(Mutex::new(None)),
        })
    }

    async fn ensure_connected<'a>(
        &self,
        slot: &'a mut Option<BufReader<TcpStream>>,
    ) -> Result<&'a mut BufReader<TcpStream>> {
        if slot.is_none() {
            let tcp = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(&self.addr))
                .await
                .map_err(|_| anyhow!("timed out connecting to NATS `{}`", self.addr))?
                .with_context(|| format!("connecting to NATS `{}`", self.addr))?;
            let mut reader = BufReader::new(tcp);
            let mut line = String::new();
            reader.read_line(&mut line).await?;
            if !line.starts_with("INFO ") {
                bail!("unexpected NATS greeting: `{}`", line.trim());
            }
            let connect_json = if let Some(tok) = &self.auth_token {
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
            reader.get_mut().write_all(cmd.as_bytes()).await?;
            reader.get_mut().flush().await?;
            line.clear();
            reader.read_line(&mut line).await?;
            if !line.starts_with("PONG") {
                bail!("NATS handshake rejected: `{}`", line.trim());
            }
            *slot = Some(reader);
        }
        Ok(slot.as_mut().expect("connected"))
    }

    async fn publish_ack_signal(&self, reply_to: String, ack: bool) -> Result<()> {
        let mut guard = self.conn.lock().await;
        let reader = self.ensure_connected(&mut guard).await?;
        let payload = if ack { "+ACK" } else { "-NAK" };
        let frame = format!("PUB {reply_to} {}\r\n{payload}\r\n", payload.len());
        if let Err(err) = reader.get_mut().write_all(frame.as_bytes()).await {
            *guard = None;
            return Err(err.into());
        }
        if let Err(err) = reader.get_mut().flush().await {
            *guard = None;
            return Err(err.into());
        }
        Ok(())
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

            let mut guard = self.conn.lock().await;
            let reader = self.ensure_connected(&mut guard).await?;
            let sub_and_pub = format!(
                "SUB {inbox} {sid}\r\nUNSUB {sid} {batch}\r\nPUB {next_subj} {inbox} {}\r\n{req_body}\r\n",
                req_body.len()
            );
            if let Err(err) = reader.get_mut().write_all(sub_and_pub.as_bytes()).await {
                *guard = None;
                return Err(err.into());
            }
            if let Err(err) = reader.get_mut().flush().await {
                *guard = None;
                return Err(err.into());
            }

            let mut results = Vec::new();
            let deadline = tokio::time::Instant::now() + Duration::from_millis(350);
            while results.len() < batch && tokio::time::Instant::now() < deadline {
                let mut line = String::new();
                let read_res =
                    tokio::time::timeout_at(deadline, reader.read_line(&mut line)).await;
                let Ok(Ok(n)) = read_res else {
                    break;
                };
                if n == 0 {
                    *guard = None;
                    break;
                }
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed == "PING" {
                    let _ = reader.get_mut().write_all(b"PONG\r\n").await;
                    let _ = reader.get_mut().flush().await;
                    continue;
                }
                if trimmed.starts_with("HMSG ") || trimmed.starts_with("MSG ") {
                    let is_hmsg = trimmed.starts_with("HMSG ");
                    let parts: Vec<&str> = trimmed.split_whitespace().collect();
                    let (msg_subj, reply_to, hdr_bytes, total_bytes) = if is_hmsg {
                        // HMSG <subject> <sid> [reply-to] <#header-bytes> <#total-bytes>
                        match parts.len() {
                            5 => (
                                parts[1].to_string(),
                                None,
                                parts[3].parse::<usize>().unwrap_or(0),
                                parts[4].parse::<usize>().unwrap_or(0),
                            ),
                            6 => (
                                parts[1].to_string(),
                                Some(parts[3].to_string()),
                                parts[4].parse::<usize>().unwrap_or(0),
                                parts[5].parse::<usize>().unwrap_or(0),
                            ),
                            _ => continue,
                        }
                    } else {
                        // MSG <subject> <sid> [reply-to] <#bytes>
                        match parts.len() {
                            4 => (
                                parts[1].to_string(),
                                None,
                                0,
                                parts[3].parse::<usize>().unwrap_or(0),
                            ),
                            5 => (
                                parts[1].to_string(),
                                Some(parts[3].to_string()),
                                0,
                                parts[4].parse::<usize>().unwrap_or(0),
                            ),
                            _ => continue,
                        }
                    };
                    if total_bytes > 1024 * 1024 {
                        *guard = None;
                        bail!("NATS JetStream message exceeded 1 MiB cap");
                    }
                    let mut raw = vec![0u8; total_bytes + 2];
                    reader.read_exact(&mut raw).await?;
                    let body_slice = &raw[..total_bytes];
                    let mut headers = BTreeMap::new();
                    let payload_bytes = if is_hmsg && hdr_bytes <= total_bytes {
                        let hdr_str = String::from_utf8_lossy(&body_slice[..hdr_bytes]);
                        let mut lines = hdr_str.lines();
                        if let Some(status_line) = lines.next()
                            && status_line.contains(" 404")
                        {
                            // JetStream `no_wait` empty queue status response (`NATS/1.0 404 No Messages`).
                            break;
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

                    // Parse sequence from JetStream `$JS.ACK.<stream>.<consumer>.<delivered>.<stream_seq>...`
                    let seq = reply_to
                        .as_deref()
                        .and_then(|r| r.split('.').nth(5))
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                    let message_id = headers
                        .get("Nats-Msg-Id")
                        .cloned()
                        .unwrap_or_else(|| format!("js-seq-{seq}"));
                    let payload: Value = serde_json::from_slice(payload_bytes)
                        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(payload_bytes).into_owned()));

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
                    let conn_c = Arc::clone(&self.conn);
                    let addr_c = self.addr.clone();
                    let stream_c = self.stream.clone();
                    let auth_c = self.auth_token.clone();
                    let reply_c = reply_to.clone();
                    let delivery = StimulusDelivery::new(env, move |ack| async move {
                        if let Some(r) = reply_c {
                            let helper = NatsJetStreamSource {
                                addr: addr_c,
                                stream: stream_c,
                                auth_token: auth_c,
                                conn: conn_c,
                            };
                            helper.publish_ack_signal(r, ack).await?;
                        }
                        Ok(())
                    });
                    results.push(delivery);
                }
            }

            Ok(results)
        })
    }
}
