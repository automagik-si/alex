//! Hardened HTTP/TLS transport for `POST /api/pii/reveal` (`alex-dataguard pii serve-reveal`,
//! RFC 0005 Gate B enabling transport):
//! - **Disabled by default:** inherits [`RevealEndpointConfig::default()`] (`enabled == false`),
//!   returning opaque `503 {"error":"reveal_endpoint_disabled"}` with `Cache-Control: no-store`.
//! - **Bind & TLS fail-closed:** requires TLS (`--tls-cert` + `--tls-key`, with optional mTLS
//!   `--tls-client-ca`) by default, refuses plaintext on any non-loopback bind address even if
//!   `--allow-insecure-loopback-http` is passed, and refuses TLS private keys inside `store_dir`.
//! - **Non-rotatable `client_key`:** derived exclusively from the verified mTLS client leaf
//!   certificate SHA-256 fingerprint (`mtls:sha256:<hex>`) when mTLS is active, or the canonical
//!   TCP peer IP (`peer:<ip>`, port stripped, IPv4-mapped IPv6 normalized) — NEVER from spoofable
//!   HTTP headers (`X-Forwarded-For`, `X-Real-IP`, `Forwarded`, etc.).
//! - **Streaming 64 KiB body cap:** enforces [`MAX_REVEAL_HTTP_BODY_BYTES`] while reading the
//!   wire stream (rejecting `Content-Length > 64 KiB` before reading any body bytes and aborting
//!   `Transfer-Encoding: chunked` mid-stream with `413` before buffering > 64 KiB).
//! - **Zero error echo:** responses are drawn from a closed set of static JSON bodies (or `200`
//!   reveal JSON) with mandatory `Cache-Control: no-store`, `Pragma: no-cache`,
//!   `X-Content-Type-Options: nosniff`, and `Connection: close`; internal errors and untrusted
//!   request fields are never echoed to clients or logs.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use aws_lc_rs::digest;
use rustls::RootCertStore;
use rustls::server::WebPkiClientVerifier;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Semaphore};
use tokio_rustls::TlsAcceptor;

use crate::pii_store::{
    MAX_REVEAL_HTTP_BODY_BYTES, PiiRevealService, RevealEndpointConfig, RevealHttpResponse,
    ensure_key_file_outside_store_dir, now_unix,
};

/// Exact HTTP route served by the reveal transport.
pub const REVEAL_ROUTE_PATH: &str = "/api/pii/reveal";
/// Maximum request head size (request line + headers) read before aborting with `431`.
pub const MAX_HTTP_HEADER_BYTES: usize = 8 * 1024;
/// Maximum total wire bytes accepted for chunked framing + trailers beyond the 64 KiB body cap.
const MAX_CHUNKED_OVERHEAD_BYTES: usize = 4 * 1024;
/// Maximum length of a single chunk-size line in `Transfer-Encoding: chunked`.
const MAX_CHUNK_SIZE_LINE_BYTES: usize = 64;
/// Fixed incremental read buffer size so no untrusted header can drive pre-allocation.
const READ_CHUNK_BYTES: usize = 4 * 1024;
/// Default bind address (loopback only).
pub const DEFAULT_REVEAL_BIND: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8443);
/// Initial exponential backoff after a transient resource-exhaustion `accept()` error (R7-7).
const ACCEPT_BACKOFF_INITIAL: Duration = Duration::from_millis(5);
/// Maximum bounded backoff after repeated transient `accept()` errors (R7-7).
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_millis(250);

#[derive(Debug, Clone)]
pub struct RevealTlsConfig {
    pub cert_pem_path: PathBuf,
    pub key_pem_path: PathBuf,
    pub client_ca_pem_path: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct RevealTransportConfig {
    pub bind_addr: SocketAddr,
    pub tls: Option<RevealTlsConfig>,
    pub allow_insecure_loopback_http: bool,
    pub endpoint: RevealEndpointConfig,
    /// Post-handshake HTTP request I/O timeout.
    pub io_timeout: Duration,
    /// Tighter pre-auth TLS handshake timeout isolated from `io_timeout` (R7-5).
    pub tls_handshake_timeout: Duration,
    /// Maximum concurrent post-handshake authenticated HTTP request slots.
    pub max_concurrent_connections: usize,
    /// Maximum concurrent pre-handshake TLS slots isolated from `max_concurrent_connections` (R7-5).
    pub max_concurrent_handshakes: usize,
    /// Maximum failed TLS handshakes per peer IP/prefix within `failed_tls_handshake_window` (R7-10).
    pub max_failed_tls_handshakes_per_window: u32,
    /// Sliding window for per-peer failed TLS handshake throttling (R7-10).
    pub failed_tls_handshake_window: Duration,
    /// Maximum distinct peer keys tracked in the failed-handshake throttle table (R7-10).
    pub max_tracked_handshake_peers: usize,
}

impl Default for RevealTransportConfig {
    fn default() -> Self {
        Self {
            bind_addr: DEFAULT_REVEAL_BIND,
            tls: None,
            allow_insecure_loopback_http: false,
            endpoint: RevealEndpointConfig::default(),
            io_timeout: Duration::from_secs(10),
            tls_handshake_timeout: Duration::from_secs(3),
            max_concurrent_connections: 64,
            max_concurrent_handshakes: 32,
            max_failed_tls_handshakes_per_window: 16,
            failed_tls_handshake_window: Duration::from_secs(60),
            max_tracked_handshake_peers: 4096,
        }
    }
}

/// Active transport mode constructed after fail-closed startup validation.
pub enum RevealTlsAcceptor {
    Tls { acceptor: TlsAcceptor, mtls: bool },
    InsecureLoopbackHttp,
}

impl RevealTlsAcceptor {
    pub fn mode_label(&self) -> &'static str {
        match self {
            Self::Tls { mtls: true, .. } => "mtls",
            Self::Tls { mtls: false, .. } => "tls",
            Self::InsecureLoopbackHttp => "loopback-http",
        }
    }
}

/// Validate bind/TLS policy fail-closed and build the rustls `TlsAcceptor` (when TLS is enabled).
pub fn build_tls_acceptor(
    store_dir: &Path,
    cfg: &RevealTransportConfig,
) -> Result<RevealTlsAcceptor> {
    let Some(ref tls) = cfg.tls else {
        if cfg.endpoint.enabled {
            bail!(
                "--enable-reveal-endpoint requires mTLS (--tls-cert, --tls-key, and \
                 --tls-client-ca); plaintext loopback HTTP cannot enable POST /api/pii/reveal"
            );
        }
        if !cfg.allow_insecure_loopback_http {
            bail!(
                "TLS is required (--tls-cert PEM and --tls-key PEM); pass \
                 --allow-insecure-loopback-http ONLY for local loopback testing"
            );
        }
        if !cfg.bind_addr.ip().is_loopback() {
            bail!(
                "refusing plaintext HTTP on non-loopback bind address {}; configure \
                 --tls-cert and --tls-key",
                cfg.bind_addr
            );
        }
        return Ok(RevealTlsAcceptor::InsecureLoopbackHttp);
    };

    // B7-3: Require mTLS (--tls-client-ca) whenever the reveal endpoint is enabled OR on any
    // non-loopback bind, so client_key is cryptographically bound to a verified client cert.
    if (cfg.endpoint.enabled || !cfg.bind_addr.ip().is_loopback())
        && tls.client_ca_pem_path.is_none()
    {
        bail!(
            "mTLS (--tls-client-ca PEM) is required whenever --enable-reveal-endpoint is set \
             or when binding non-loopback address {}",
            cfg.bind_addr
        );
    }

    // Refuse storing the TLS private key inside store_dir (or via symlink/hardlink).
    ensure_key_file_outside_store_dir(store_dir, &tls.key_pem_path)
        .map_err(|e| anyhow!("invalid --tls-key path: {e}"))?;

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&tls.cert_pem_path)
        .with_context(|| format!("failed reading --tls-cert {}", tls.cert_pem_path.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("failed parsing PEM certs in {}", tls.cert_pem_path.display()))?;
    if certs.is_empty() {
        bail!("--tls-cert {} contains no PEM certificates", tls.cert_pem_path.display());
    }

    let key = PrivateKeyDer::from_pem_file(&tls.key_pem_path)
        .with_context(|| format!("failed reading PEM private key {}", tls.key_pem_path.display()))?;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    // R7-10: Restrict ServerConfig strictly to TLS 1.3 (zero TLS 1.2 downgrade surface).
    let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("failed configuring TLS 1.3 protocol version")?;

    let (server_cfg, mtls) = if let Some(ref ca_path) = tls.client_ca_pem_path {
        let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(ca_path)
            .with_context(|| format!("failed reading --tls-client-ca {}", ca_path.display()))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .with_context(|| format!("failed parsing PEM CA certs in {}", ca_path.display()))?;
        if ca_certs.is_empty() {
            bail!("--tls-client-ca {} contains no PEM certificates", ca_path.display());
        }
        let mut roots = RootCertStore::empty();
        for cert in ca_certs {
            roots.add(cert).context("failed adding client CA certificate to trust store")?;
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .context("failed building mTLS client certificate verifier")?;
        let sc = builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .context("failed configuring mTLS server certificate")?;
        (sc, true)
    } else {
        let sc = builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .context("failed configuring TLS server certificate")?;
        (sc, false)
    };

    Ok(RevealTlsAcceptor::Tls {
        acceptor: TlsAcceptor::from(Arc::new(server_cfg)),
        mtls,
    })
}

/// Canonical peer IP/prefix rate-limit key (port stripped; IPv4-mapped IPv6 normalized;
/// `127.0.0.0/8` loopback masked to `peer:127.0.0.0/8` per R7-4; non-loopback IPv6 masked to `/64`).
pub fn derive_peer_ip_key(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) if v4.is_loopback() => "peer:127.0.0.0/8".to_string(),
        IpAddr::V4(v4) => format!("peer:{v4}"),
        IpAddr::V6(v6) if v6.is_loopback() => "peer:::1".to_string(),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let prefix = std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0);
            format!("peer:{prefix}/64")
        }
    }
}

/// Derive a non-rotatable rate-limit key strictly from authenticated transport identity:
/// - When mTLS is active: SHA-256 hex digest of the verified leaf client certificate DER bytes.
/// - Otherwise: canonical TCP peer IP/prefix via [`derive_peer_ip_key`] (`127.0.0.0/8` collapsed
///   to `peer:127.0.0.0/8`, non-loopback IPv6 masked to `/64`).
///
/// HTTP headers (`X-Forwarded-For`, `X-Real-IP`, etc.) are NEVER consulted.
pub fn derive_client_key(
    peer_addr: SocketAddr,
    peer_certs: Option<&[CertificateDer<'_>]>,
) -> String {
    if let Some(leaf) = peer_certs.and_then(|chain| chain.first()) {
        let d = digest::digest(&digest::SHA256, leaf.as_ref());
        let mut hex = String::with_capacity(64);
        for b in d.as_ref() {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{b:02x}");
        }
        format!("mtls:sha256:{hex}")
    } else {
        derive_peer_ip_key(peer_addr.ip())
    }
}

/// Bounded per-peer failed TLS handshake accounting & throttling table (R7-10).
struct TlsHandshakeThrottle {
    max_failures: u32,
    window: Duration,
    max_tracked_peers: usize,
    /// peer_key -> (window_start, failure_count)
    peers: BTreeMap<String, (Instant, u32)>,
}

impl TlsHandshakeThrottle {
    fn new(max_failures: u32, window: Duration, max_tracked_peers: usize) -> Self {
        Self {
            max_failures: max_failures.max(1),
            window: window.max(Duration::from_millis(50)),
            max_tracked_peers: max_tracked_peers.max(1),
            peers: BTreeMap::new(),
        }
    }

    fn is_throttled(&mut self, now: Instant, peer_key: &str) -> bool {
        if let Some((start, count)) = self.peers.get(peer_key).copied() {
            if now.saturating_duration_since(start) >= self.window {
                self.peers.remove(peer_key);
                false
            } else {
                count >= self.max_failures
            }
        } else {
            false
        }
    }

    fn record_failure(&mut self, now: Instant, peer_key: &str) {
        if self.peers.len() >= self.max_tracked_peers && !self.peers.contains_key(peer_key) {
            let win = self.window;
            self.peers
                .retain(|_, (start, _)| now.saturating_duration_since(*start) < win);
            // Never evict active tracked/throttled peers when the table is saturated.
            if self.peers.len() >= self.max_tracked_peers {
                return;
            }
        }
        let entry = self
            .peers
            .entry(peer_key.to_string())
            .or_insert((now, 0));
        if now.saturating_duration_since(entry.0) >= self.window {
            *entry = (now, 1);
        } else {
            entry.1 = entry.1.saturating_add(1);
        }
    }
}

/// Eagerly install OS daemon shutdown signal handlers (`SIGTERM` on Unix, alongside `SIGINT` /
/// Ctrl-C) BEFORE advertising listener readiness, returning a future that resolves on the first
/// received shutdown signal (R7-7).
pub fn install_shutdown_signal() -> impl std::future::Future<Output = ()> {
    #[cfg(unix)]
    let sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();

    async move {
        #[cfg(unix)]
        {
            if let Some(mut sigterm) = sigterm {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            } else {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

fn is_per_connection_accept_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::Interrupted
    )
}

fn next_accept_backoff(current: Duration) -> Duration {
    if current.is_zero() {
        ACCEPT_BACKOFF_INITIAL
    } else {
        current.saturating_mul(2).min(ACCEPT_BACKOFF_MAX)
    }
}

/// Bound reveal HTTP server ready to accept connections.
pub struct RevealHttpServer {
    listener: TcpListener,
    acceptor: Arc<RevealTlsAcceptor>,
    service: Arc<Mutex<PiiRevealService>>,
    endpoint_enabled: bool,
    io_timeout: Duration,
    handshake_timeout: Duration,
    conn_sem: Arc<Semaphore>,
    handshake_sem: Arc<Semaphore>,
    handshake_throttle: Arc<StdMutex<TlsHandshakeThrottle>>,
}

impl RevealHttpServer {
    pub async fn bind(
        store_dir: &Path,
        service: PiiRevealService,
        cfg: &RevealTransportConfig,
    ) -> Result<Self> {
        let acceptor = build_tls_acceptor(store_dir, cfg)?;
        let endpoint_enabled = service.is_enabled();
        if endpoint_enabled && !matches!(acceptor, RevealTlsAcceptor::Tls { mtls: true, .. }) {
            bail!(
                "POST /api/pii/reveal cannot be enabled without mTLS \
                 (--tls-cert, --tls-key, and --tls-client-ca)"
            );
        }
        let listener = TcpListener::bind(cfg.bind_addr)
            .await
            .with_context(|| format!("failed binding reveal listener on {}", cfg.bind_addr))?;
        let max_conns = cfg.max_concurrent_connections.max(1);
        let max_handshakes = cfg.max_concurrent_handshakes.max(1);
        let io_timeout = cfg.io_timeout.max(Duration::from_secs(1));
        let handshake_timeout = cfg
            .tls_handshake_timeout
            .max(Duration::from_millis(50))
            .min(io_timeout);
        Ok(Self {
            listener,
            acceptor: Arc::new(acceptor),
            service: Arc::new(Mutex::new(service)),
            endpoint_enabled,
            io_timeout,
            handshake_timeout,
            conn_sem: Arc::new(Semaphore::new(max_conns)),
            handshake_sem: Arc::new(Semaphore::new(max_handshakes)),
            handshake_throttle: Arc::new(StdMutex::new(TlsHandshakeThrottle::new(
                cfg.max_failed_tls_handshakes_per_window,
                cfg.failed_tls_handshake_window,
                cfg.max_tracked_handshake_peers,
            ))),
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.listener.local_addr().context("read bound reveal local_addr")
    }

    pub fn tls_mode(&self) -> &'static str {
        self.acceptor.mode_label()
    }

    #[cfg(test)]
    fn permit_handles(&self) -> (Arc<Semaphore>, Arc<Semaphore>) {
        (Arc::clone(&self.conn_sem), Arc::clone(&self.handshake_sem))
    }

    /// Run the accept loop until `shutdown` resolves, with bounded backoff on transient
    /// `TcpListener::accept()` errors (R7-7), pre-handshake slot isolation (R7-5), and per-peer
    /// failed TLS handshake throttling (R7-10).
    pub async fn serve_until<F>(self, shutdown: F) -> Result<()>
    where
        F: std::future::Future<Output = ()>,
    {
        tokio::pin!(shutdown);
        let mut accept_backoff = Duration::ZERO;
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                accepted = self.listener.accept() => {
                    let (tcp, peer_addr) = match accepted {
                        Ok(pair) => {
                            accept_backoff = Duration::ZERO;
                            pair
                        }
                        Err(err) => {
                            if is_per_connection_accept_error(&err) {
                                continue;
                            }
                            accept_backoff = next_accept_backoff(accept_backoff);
                            tokio::select! {
                                _ = &mut shutdown => break,
                                _ = tokio::time::sleep(accept_backoff) => continue,
                            }
                        }
                    };
                    match self.acceptor.as_ref() {
                        RevealTlsAcceptor::Tls { .. } => {
                            let peer_key = derive_peer_ip_key(peer_addr.ip());
                            let throttled = self
                                .handshake_throttle
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .is_throttled(Instant::now(), &peer_key);
                            if throttled {
                                drop(tcp);
                                continue;
                            }
                            let Ok(hs_permit) = Arc::clone(&self.handshake_sem).try_acquire_owned() else {
                                drop(tcp);
                                continue;
                            };
                            let acceptor = Arc::clone(&self.acceptor);
                            let service = Arc::clone(&self.service);
                            let conn_sem = Arc::clone(&self.conn_sem);
                            let throttle = Arc::clone(&self.handshake_throttle);
                            let endpoint_enabled = self.endpoint_enabled;
                            let hs_timeout = self.handshake_timeout;
                            let io_timeout = self.io_timeout;
                            tokio::spawn(async move {
                                handle_tls_connection(
                                    tcp,
                                    peer_addr,
                                    peer_key,
                                    hs_permit,
                                    conn_sem,
                                    throttle,
                                    acceptor,
                                    service,
                                    endpoint_enabled,
                                    hs_timeout,
                                    io_timeout,
                                )
                                .await;
                            });
                        }
                        RevealTlsAcceptor::InsecureLoopbackHttp => {
                            let Ok(conn_permit) = Arc::clone(&self.conn_sem).try_acquire_owned() else {
                                drop(tcp);
                                continue;
                            };
                            let service = Arc::clone(&self.service);
                            let endpoint_enabled = self.endpoint_enabled;
                            let io_timeout = self.io_timeout;
                            tokio::spawn(async move {
                                let _conn_permit = conn_permit;
                                let _ = tcp.set_nodelay(true);
                                let mut tcp = tcp;
                                let client_key = derive_client_key(peer_addr, None);
                                serve_one_http_request(
                                    &mut tcp,
                                    &client_key,
                                    service,
                                    endpoint_enabled,
                                    io_timeout,
                                )
                                .await;
                                let _ = tokio::time::timeout(io_timeout, tcp.shutdown()).await;
                            });
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_tls_connection(
    tcp: tokio::net::TcpStream,
    peer_addr: SocketAddr,
    peer_key: String,
    handshake_permit: tokio::sync::OwnedSemaphorePermit,
    conn_sem: Arc<Semaphore>,
    handshake_throttle: Arc<StdMutex<TlsHandshakeThrottle>>,
    acceptor: Arc<RevealTlsAcceptor>,
    service: Arc<Mutex<PiiRevealService>>,
    endpoint_enabled: bool,
    handshake_timeout: Duration,
    io_timeout: Duration,
) {
    let _ = tcp.set_nodelay(true);
    let RevealTlsAcceptor::Tls { acceptor, mtls } = acceptor.as_ref() else {
        return;
    };
    let handshake_res = tokio::time::timeout(handshake_timeout, acceptor.accept(tcp)).await;
    let mut tls_stream = match handshake_res {
        Ok(Ok(stream)) => stream,
        _ => {
            handshake_throttle
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_failure(Instant::now(), &peer_key);
            drop(handshake_permit);
            return;
        }
    };
    let peer_certs = tls_stream.get_ref().1.peer_certificates();
    if *mtls && peer_certs.is_none_or(|c| c.is_empty()) {
        handshake_throttle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_failure(Instant::now(), &peer_key);
        drop(handshake_permit);
        return;
    }
    let client_key = derive_client_key(peer_addr, peer_certs);
    // R7-5: Release pre-handshake slot immediately before acquiring a post-mTLS request slot.
    drop(handshake_permit);

    let Ok(_conn_permit) = conn_sem.try_acquire_owned() else {
        let _ = tokio::time::timeout(io_timeout, tls_stream.shutdown()).await;
        return;
    };
    serve_one_http_request(
        &mut tls_stream,
        &client_key,
        service,
        endpoint_enabled,
        io_timeout,
    )
    .await;
    let _ = tokio::time::timeout(io_timeout, tls_stream.shutdown()).await;
}

enum Framing {
    ContentLength(usize),
    Chunked,
}

enum ParseError {
    Status(u16, &'static str, Option<&'static str>),
}

impl ParseError {
    fn into_response(self) -> (RevealHttpResponse, Option<&'static str>) {
        let Self::Status(status, body, extra_allow) = self;
        (
            RevealHttpResponse {
                status,
                headers: vec![
                    ("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0"),
                    ("Pragma", "no-cache"),
                ],
                body_json: body.to_string(),
            },
            extra_allow,
        )
    }
}

async fn serve_one_http_request<S>(
    stream: &mut S,
    client_key: &str,
    service: Arc<Mutex<PiiRevealService>>,
    endpoint_enabled: bool,
    timeout: Duration,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (resp, extra_allow) = match tokio::time::timeout(
        timeout,
        read_and_dispatch(stream, client_key, &service, endpoint_enabled),
    )
    .await
    {
        Ok(Ok(r)) => (r, None),
        Ok(Err(e)) => e.into_response(),
        Err(_) => ParseError::Status(408, r#"{"error":"request_timeout"}"#, None).into_response(),
    };
    let _ = tokio::time::timeout(timeout, write_http_response(stream, &resp, extra_allow)).await;
}

async fn read_and_dispatch<S>(
    stream: &mut S,
    client_key: &str,
    service: &Arc<Mutex<PiiRevealService>>,
    endpoint_enabled: bool,
) -> std::result::Result<RevealHttpResponse, ParseError>
where
    S: AsyncRead + Unpin,
{
    // 1. Read request head incrementally with strict 8 KiB cap.
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let mut scratch = [0u8; READ_CHUNK_BYTES];
    let head_end = loop {
        if let Some(pos) = find_crlf_crlf(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(ParseError::Status(
                431,
                r#"{"error":"request_header_fields_too_large"}"#,
                None,
            ));
        }
        let max_read = (MAX_HTTP_HEADER_BYTES - buf.len()).min(scratch.len());
        let n = stream
            .read(&mut scratch[..max_read])
            .await
            .map_err(|_| ParseError::Status(400, r#"{"error":"invalid_request"}"#, None))?;
        if n == 0 {
            return Err(ParseError::Status(400, r#"{"error":"invalid_request"}"#, None));
        }
        buf.extend_from_slice(&scratch[..n]);
    };

    let head_bytes = &buf[..head_end];
    let leftover = &buf[head_end + 4..];

    let head_str = std::str::from_utf8(head_bytes)
        .map_err(|_| ParseError::Status(400, r#"{"error":"invalid_request"}"#, None))?;
    let mut lines = head_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or(ParseError::Status(400, r#"{"error":"invalid_request"}"#, None))?;
    // Reject bare CR/LF and any ASCII CTL / DEL bytes in the request line (RFC 9112 smuggling guard).
    if request_line.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ParseError::Status(400, r#"{"error":"invalid_request"}"#, None));
    }

    let mut parts = request_line.split(' ');
    let method = parts
        .next()
        .ok_or(ParseError::Status(400, r#"{"error":"invalid_request"}"#, None))?;
    let target = parts
        .next()
        .ok_or(ParseError::Status(400, r#"{"error":"invalid_request"}"#, None))?;
    let version = parts
        .next()
        .ok_or(ParseError::Status(400, r#"{"error":"invalid_request"}"#, None))?;
    if parts.next().is_some() || (version != "HTTP/1.1" && version != "HTTP/1.0") {
        return Err(ParseError::Status(400, r#"{"error":"invalid_request"}"#, None));
    }

    // 2. Strict route & method check (exact match, no query string smuggling).
    if target != REVEAL_ROUTE_PATH {
        return Err(ParseError::Status(404, r#"{"error":"not_found"}"#, None));
    }
    if method != "POST" {
        return Err(ParseError::Status(
            405,
            r#"{"error":"method_not_allowed"}"#,
            Some("POST"),
        ));
    }

    // 3. Parse framing headers strictly (anti-smuggling: reject CL+TE, duplicate CL, unknown TE).
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut has_te = false;
    let mut has_host = false;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        // Reject bare CR/LF and all CTL/DEL bytes except HTAB (0x09) inside header lines.
        if line
            .bytes()
            .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err(ParseError::Status(400, r#"{"error":"invalid_request"}"#, None));
        }
        let Some((raw_name, raw_val)) = line.split_once(':') else {
            return Err(ParseError::Status(400, r#"{"error":"invalid_request"}"#, None));
        };
        if raw_name.is_empty() || !raw_name.bytes().all(is_http_token_byte) {
            return Err(ParseError::Status(400, r#"{"error":"invalid_request"}"#, None));
        }
        let val = raw_val.trim();
        if raw_name.eq_ignore_ascii_case("host") {
            if has_host || val.is_empty() {
                return Err(ParseError::Status(400, r#"{"error":"invalid_request"}"#, None));
            }
            has_host = true;
        } else if raw_name.eq_ignore_ascii_case("content-length") {
            if !val.bytes().all(|b| b.is_ascii_digit()) || val.is_empty() {
                return Err(ParseError::Status(400, r#"{"error":"invalid_request"}"#, None));
            }
            let parsed = val
                .parse::<usize>()
                .map_err(|_| ParseError::Status(413, r#"{"error":"payload_too_large"}"#, None))?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err(ParseError::Status(400, r#"{"error":"invalid_request"}"#, None));
            }
            content_length = Some(parsed);
        } else if raw_name.eq_ignore_ascii_case("transfer-encoding") {
            has_te = true;
            if !val.eq_ignore_ascii_case("chunked") || is_chunked {
                return Err(ParseError::Status(400, r#"{"error":"invalid_request"}"#, None));
            }
            is_chunked = true;
        }
    }

    if version == "HTTP/1.1" && !has_host {
        return Err(ParseError::Status(400, r#"{"error":"invalid_request"}"#, None));
    }
    if has_te && content_length.is_some() {
        return Err(ParseError::Status(400, r#"{"error":"invalid_request"}"#, None));
    }

    let framing = if is_chunked {
        Framing::Chunked
    } else {
        let cl = content_length.unwrap_or(0);
        if cl > MAX_REVEAL_HTTP_BODY_BYTES {
            // Immediate streaming cap rejection BEFORE reading any body bytes!
            return Err(ParseError::Status(413, r#"{"error":"payload_too_large"}"#, None));
        }
        Framing::ContentLength(cl)
    };

    // Short-circuit disabled endpoint BEFORE reading body bytes (saves memory, zero lock contention).
    if !endpoint_enabled {
        return Err(ParseError::Status(
            503,
            r#"{"error":"reveal_endpoint_disabled"}"#,
            None,
        ));
    }

    // 4. Stream body with strict 64 KiB cap while reading!
    let body_bytes = match framing {
        Framing::ContentLength(cl) => read_fixed_body(stream, leftover, cl).await?,
        Framing::Chunked => read_chunked_body_bounded(stream, leftover).await?,
    };

    // Invalid UTF-8 collapses via E1 through `handle_http_reveal_at` (counts against rate limit,
    // returns identical opaque `401 {"error":"unauthorized"}`).
    let body_owned = String::from_utf8(body_bytes).unwrap_or_default();
    let client_key_owned = client_key.to_string();

    // R7-6: Offload synchronous disk I/O, flock, and ML-DSA-87 signing onto Tokio's blocking pool
    // so reveal calls never stall async reactor worker threads.
    let mut guard = Arc::clone(service).lock_owned().await;
    tokio::task::spawn_blocking(move || {
        guard.handle_http_reveal_at(now_unix(), &client_key_owned, &body_owned)
    })
    .await
    .map_err(|_| ParseError::Status(503, r#"{"error":"service_unavailable"}"#, None))
}

async fn read_fixed_body<S>(
    stream: &mut S,
    leftover: &[u8],
    content_length: usize,
) -> std::result::Result<Vec<u8>, ParseError>
where
    S: AsyncRead + Unpin,
{
    if content_length > MAX_REVEAL_HTTP_BODY_BYTES {
        return Err(ParseError::Status(413, r#"{"error":"payload_too_large"}"#, None));
    }
    let mut body = Vec::with_capacity(content_length.min(READ_CHUNK_BYTES));
    let take_leftover = leftover.len().min(content_length);
    body.extend_from_slice(&leftover[..take_leftover]);

    let mut scratch = [0u8; READ_CHUNK_BYTES];
    while body.len() < content_length {
        let remaining = content_length - body.len();
        let to_read = remaining.min(scratch.len());
        let n = stream
            .read(&mut scratch[..to_read])
            .await
            .map_err(|_| ParseError::Status(400, r#"{"error":"invalid_request"}"#, None))?;
        if n == 0 {
            return Err(ParseError::Status(400, r#"{"error":"invalid_request"}"#, None));
        }
        body.extend_from_slice(&scratch[..n]);
    }
    Ok(body)
}

struct StreamCursor<'a, S> {
    stream: &'a mut S,
    buf: Vec<u8>,
    pos: usize,
    total_wire_bytes: usize,
    max_wire_bytes: usize,
}

impl<'a, S: AsyncRead + Unpin> StreamCursor<'a, S> {
    fn new(stream: &'a mut S, initial: &[u8], max_wire_bytes: usize) -> Self {
        Self {
            stream,
            buf: initial.to_vec(),
            pos: 0,
            total_wire_bytes: initial.len(),
            max_wire_bytes,
        }
    }

    async fn fill_more(&mut self) -> std::result::Result<usize, ParseError> {
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        if self.total_wire_bytes >= self.max_wire_bytes {
            return Err(ParseError::Status(413, r#"{"error":"payload_too_large"}"#, None));
        }
        let mut scratch = [0u8; READ_CHUNK_BYTES];
        let max_read = (self.max_wire_bytes - self.total_wire_bytes).min(scratch.len());
        let n = self
            .stream
            .read(&mut scratch[..max_read])
            .await
            .map_err(|_| ParseError::Status(400, r#"{"error":"invalid_request"}"#, None))?;
        if n == 0 {
            return Err(ParseError::Status(400, r#"{"error":"invalid_request"}"#, None));
        }
        self.total_wire_bytes += n;
        self.buf.extend_from_slice(&scratch[..n]);
        Ok(n)
    }

    async fn read_crlf_line(&mut self, max_len: usize) -> std::result::Result<Vec<u8>, ParseError> {
        loop {
            let avail = &self.buf[self.pos..];
            if let Some(idx) = find_crlf(avail) {
                if idx > max_len {
                    return Err(ParseError::Status(400, r#"{"error":"invalid_request"}"#, None));
                }
                let line = avail[..idx].to_vec();
                self.pos += idx + 2;
                return Ok(line);
            }
            if avail.len() > max_len + 2 {
                return Err(ParseError::Status(400, r#"{"error":"invalid_request"}"#, None));
            }
            self.fill_more().await?;
        }
    }

    async fn read_exact_into(
        &mut self,
        out: &mut Vec<u8>,
        mut remaining: usize,
    ) -> std::result::Result<(), ParseError> {
        while remaining > 0 {
            let avail = self.buf.len() - self.pos;
            if avail == 0 {
                self.fill_more().await?;
                continue;
            }
            let take = avail.min(remaining);
            out.extend_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            remaining -= take;
        }
        Ok(())
    }

    async fn expect_crlf(&mut self) -> std::result::Result<(), ParseError> {
        while self.buf.len() - self.pos < 2 {
            self.fill_more().await?;
        }
        if &self.buf[self.pos..self.pos + 2] != b"\r\n" {
            return Err(ParseError::Status(400, r#"{"error":"invalid_request"}"#, None));
        }
        self.pos += 2;
        Ok(())
    }
}

/// Strict RFC 9112 §7.1.1 chunk-size line parser (R7-9):
/// requires strict `[0-9a-fA-F]+` immediately before optional `;chunk-ext` with ZERO leading or
/// trailing whitespace, zero non-canonical hex forms (`0x`, `+`, `-`, excess zero-padding), and
/// zero ASCII CTL/DEL bytes.
fn parse_chunk_size_line(size_line: &[u8]) -> std::result::Result<usize, ParseError> {
    let size_str = std::str::from_utf8(size_line)
        .map_err(|_| ParseError::Status(400, r#"{"error":"invalid_request"}"#, None))?;
    if size_str
        .bytes()
        .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
    {
        return Err(ParseError::Status(
            400,
            r#"{"error":"invalid_request"}"#,
            None,
        ));
    }
    let hex_part = match size_str.split_once(';') {
        Some((h, _ext)) => h,
        None => size_str,
    };
    if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ParseError::Status(
            400,
            r#"{"error":"invalid_request"}"#,
            None,
        ));
    }
    // Reject non-canonical oversized zero-padded hex strings (e.g. >16 hex digits starting with '0').
    if hex_part.len() > 16 && hex_part.starts_with('0') {
        return Err(ParseError::Status(
            400,
            r#"{"error":"invalid_request"}"#,
            None,
        ));
    }
    usize::from_str_radix(hex_part, 16)
        .map_err(|_| ParseError::Status(413, r#"{"error":"payload_too_large"}"#, None))
}

async fn read_chunked_body_bounded<S>(
    stream: &mut S,
    leftover: &[u8],
) -> std::result::Result<Vec<u8>, ParseError>
where
    S: AsyncRead + Unpin,
{
    let max_wire = MAX_REVEAL_HTTP_BODY_BYTES + MAX_CHUNKED_OVERHEAD_BYTES;
    if leftover.len() > max_wire {
        return Err(ParseError::Status(413, r#"{"error":"payload_too_large"}"#, None));
    }
    let mut cur = StreamCursor::new(stream, leftover, max_wire);
    let mut body = Vec::new();

    loop {
        let size_line = cur.read_crlf_line(MAX_CHUNK_SIZE_LINE_BYTES).await?;
        let chunk_len = parse_chunk_size_line(&size_line)?;
        if chunk_len == 0 {
            // Consume optional trailer headers until final empty CRLF line (bounded by max_wire).
            loop {
                let trailer = cur.read_crlf_line(1024).await?;
                if trailer.is_empty() {
                    break;
                }
            }
            return Ok(body);
        }
        // Check 64 KiB streaming cap BEFORE reading/allocating the chunk!
        let Some(new_len) = body.len().checked_add(chunk_len) else {
            return Err(ParseError::Status(413, r#"{"error":"payload_too_large"}"#, None));
        };
        if new_len > MAX_REVEAL_HTTP_BODY_BYTES {
            return Err(ParseError::Status(413, r#"{"error":"payload_too_large"}"#, None));
        }
        cur.read_exact_into(&mut body, chunk_len).await?;
        cur.expect_crlf().await?;
    }
}

fn is_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_'
                | b'`' | b'|' | b'~'
        )
}

fn find_crlf_crlf(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(bytes: &[u8]) -> Option<usize> {
    bytes.windows(2).position(|w| w == b"\r\n")
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Service Unavailable",
    }
}

async fn write_http_response<S>(
    stream: &mut S,
    resp: &RevealHttpResponse,
    extra_allow: Option<&'static str>,
) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    let body = resp.body_json.as_bytes();
    let mut head = format!(
        "HTTP/1.1 {} {}\r\n\
         Content-Type: application/json; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n",
        resp.status,
        reason_phrase(resp.status),
        body.len(),
    );
    for (k, v) in &resp.headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    if let Some(allow) = extra_allow {
        head.push_str("Allow: ");
        head.push_str(allow);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use alex_vault::canon::CanonEncoder;
    use alex_vault::crypto::SigDomain;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
    use base64::{Engine, engine::general_purpose::STANDARD as B64};
    use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair as RcKeyPair};
    use rustls_pki_types::ServerName;
    use tokio::net::TcpStream;
    use tokio::sync::oneshot;
    use tokio_rustls::TlsConnector;
    use zeroize::Zeroizing;

    use crate::pii_store::{PiiStore, SignedRevealRequest, ViewerKeyAlg};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(label: &str) -> PathBuf {
        let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "alex-dg-reveal-http-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct MtlsFixture {
        ca_pem_path: PathBuf,
        server_cert_pem_path: PathBuf,
        server_key_pem_path: PathBuf,
        ca_der: CertificateDer<'static>,
        client1_cert: CertificateDer<'static>,
        client1_key: PrivateKeyDer<'static>,
        client2_cert: CertificateDer<'static>,
        client2_key: PrivateKeyDer<'static>,
    }

    fn build_mtls_fixture(dir: &Path) -> MtlsFixture {
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.distinguished_name.push(DnType::CommonName, "alex-test-ca");
        let ca_kp = RcKeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_kp).unwrap();

        let mut srv_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let srv_kp = RcKeyPair::generate().unwrap();
        let srv_cert = srv_params.signed_by(&srv_kp, &ca_cert, &ca_kp).unwrap();

        let make_client = |cn: &str| {
            let mut cp = CertificateParams::new(vec![cn.to_string()]).unwrap();
            cp.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
            cp.distinguished_name.push(DnType::CommonName, cn);
            let ckp = RcKeyPair::generate().unwrap();
            let ccert = cp.signed_by(&ckp, &ca_cert, &ca_kp).unwrap();
            let key_der = PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(
                ckp.serialize_der(),
            ));
            (ccert.der().clone(), key_der)
        };

        let (client1_cert, client1_key) = make_client("operator-1");
        let (client2_cert, client2_key) = make_client("operator-2");

        let encode_pem = |label: &str, der: &[u8]| {
            let b64 = B64.encode(der);
            let mut out = format!("-----BEGIN {label}-----\n");
            for chunk in b64.as_bytes().chunks(64) {
                out.push_str(std::str::from_utf8(chunk).unwrap());
                out.push('\n');
            }
            out.push_str(&format!("-----END {label}-----\n"));
            out
        };
        let ca_pem_path = dir.join("ca.pem");
        let server_cert_pem_path = dir.join("server.crt");
        let server_key_pem_path = dir.join("server.key");
        fs::write(&ca_pem_path, encode_pem("CERTIFICATE", ca_cert.der().as_ref())).unwrap();
        fs::write(&server_cert_pem_path, encode_pem("CERTIFICATE", srv_cert.der().as_ref())).unwrap();
        fs::write(&server_key_pem_path, encode_pem("PRIVATE KEY", &srv_kp.serialize_der())).unwrap();

        MtlsFixture {
            ca_pem_path,
            server_cert_pem_path,
            server_key_pem_path,
            ca_der: ca_cert.der().clone(),
            client1_cert,
            client1_key,
            client2_cert,
            client2_key,
        }
    }

    fn make_tls_connector(
        ca_der: CertificateDer<'static>,
        client_auth: Option<(CertificateDer<'static>, PrivateKeyDer<'static>)>,
    ) -> TlsConnector {
        let mut roots = RootCertStore::empty();
        roots.add(ca_der).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
        let cfg = match client_auth {
            Some((cert, key)) => builder.with_client_auth_cert(vec![cert], key).unwrap(),
            None => builder.with_no_client_auth(),
        };
        TlsConnector::from(Arc::new(cfg))
    }

    fn sign_reveal(
        kp: &Ed25519KeyPair,
        viewer_fp: &str,
        tenant: &str,
        conv: &str,
        tags: Vec<String>,
        nonce: &str,
        issued_at: u64,
    ) -> String {
        let reason = "INCIDENT:INC-9101 transport test reveal";
        let ttl = 60u64;
        let mode = "operator_inspection";
        let mut enc = CanonEncoder::new("alex-dataguard.v1.pii-reveal-grant");
        enc.field_str(1, viewer_fp);
        enc.field_str(2, tenant);
        enc.field_str(3, conv);
        enc.field_str_list(4, &tags);
        enc.field_str(5, reason);
        enc.field_u64(6, ttl);
        enc.field_str(7, mode);
        enc.field_str(8, nonce);
        enc.field_u64(9, issued_at);
        let payload = enc.into_bytes();
        let ctx = SigDomain::PiiRevealGrant.context();
        let mut msg = Vec::with_capacity(ctx.len() + 1 + payload.len());
        msg.extend_from_slice(ctx);
        msg.push(0x00);
        msg.extend_from_slice(&payload);
        let sig_b64 = B64.encode(kp.sign(&msg).as_ref());
        serde_json::to_string(&SignedRevealRequest {
            viewer_fingerprint: viewer_fp.to_string(),
            tenant_id: tenant.to_string(),
            conversation_hmac: conv.to_string(),
            tags,
            reason: reason.to_string(),
            ttl_secs: ttl,
            context_mode: mode.to_string(),
            nonce: nonce.to_string(),
            issued_at_unix: issued_at,
            signature_b64: sig_b64,
        })
        .unwrap()
    }

    fn setup_store(base: &Path) -> (PathBuf, PathBuf, Ed25519KeyPair, String, String, String, PiiStore) {
        let store_dir = base.join("store");
        let hwm_path = base.join("external").join("reveal.hwm.json");
        let key = Zeroizing::new([0x42u8; 32]);
        let conv = "conv_12121212121212121212121212121212".to_string();
        let mut store = PiiStore::init_with_master_key(&store_dir, key, Some("tenant-a")).unwrap();
        store.init_high_water_mark(&hwm_path).unwrap();
        let kp = Ed25519KeyPair::generate().unwrap();
        let pk_b64 = B64.encode(kp.public_key().as_ref());
        let viewer = store
            .register_viewer_at(
                now_unix(),
                "automagik|transport-viewer",
                ViewerKeyAlg::Ed25519,
                &pk_b64,
                vec!["tenant-a".into()],
                vec![],
                60,
            )
            .unwrap();
        let guard: HashSet<String> = ["cpf"].into_iter().map(String::from).collect();
        let scrub = store
            .scrub_text_at(
                now_unix(),
                "tenant-a",
                &conv,
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                3600,
                None,
                false,
            )
            .unwrap();
        (store_dir, hwm_path, kp, viewer.viewer_fingerprint, conv, scrub.tags[0].clone(), store)
    }

    async fn exchange_raw_tls(
        addr: SocketAddr,
        connector: &TlsConnector,
        raw_req: &[u8],
    ) -> String {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        tls.write_all(raw_req).await.unwrap();
        tls.flush().await.unwrap();
        let mut resp = Vec::new();
        let _ = tls.read_to_end(&mut resp).await;
        String::from_utf8(resp).unwrap()
    }

    #[tokio::test]
    async fn transport_bind_and_tls_guards_fail_closed_and_default_disabled() {
        let base = temp_dir("bind-tls-guards");
        let (store_dir, hwm_path, _, _, _, _, store) = setup_store(&base);
        let pki_dir = base.join("pki");
        fs::create_dir_all(&pki_dir).unwrap();
        let pki = build_mtls_fixture(&pki_dir);

        // 1. Plaintext without explicit opt-in MUST fail closed.
        let cfg_no_tls = RevealTransportConfig::default();
        assert!(!cfg_no_tls.endpoint.enabled);
        assert!(build_tls_acceptor(&store_dir, &cfg_no_tls).is_err());

        // 2. Plaintext on non-loopback MUST fail closed even with --allow-insecure-loopback-http!
        let cfg_non_loopback = RevealTransportConfig {
            bind_addr: "0.0.0.0:8443".parse().unwrap(),
            tls: None,
            allow_insecure_loopback_http: true,
            ..Default::default()
        };
        assert!(build_tls_acceptor(&store_dir, &cfg_non_loopback).is_err());

        // 2b. Non-loopback TLS WITHOUT mTLS (--tls-client-ca) MUST fail closed!
        let cfg_non_loopback_no_mtls = RevealTransportConfig {
            bind_addr: "0.0.0.0:8443".parse().unwrap(),
            tls: Some(RevealTlsConfig {
                cert_pem_path: pki.server_cert_pem_path.clone(),
                key_pem_path: pki.server_key_pem_path.clone(),
                client_ca_pem_path: None,
            }),
            ..Default::default()
        };
        assert!(build_tls_acceptor(&store_dir, &cfg_non_loopback_no_mtls).is_err());

        // 2b-ii. B7-3: enabled=true MUST fail closed without mTLS (both plain TLS and loopback HTTP)!
        let cfg_enabled_plain_tls = RevealTransportConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: Some(RevealTlsConfig {
                cert_pem_path: pki.server_cert_pem_path.clone(),
                key_pem_path: pki.server_key_pem_path.clone(),
                client_ca_pem_path: None,
            }),
            endpoint: RevealEndpointConfig { enabled: true, ..Default::default() },
            ..Default::default()
        };
        assert!(build_tls_acceptor(&store_dir, &cfg_enabled_plain_tls).is_err());
        let cfg_enabled_loopback_http = RevealTransportConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: None,
            allow_insecure_loopback_http: true,
            endpoint: RevealEndpointConfig { enabled: true, ..Default::default() },
            ..Default::default()
        };
        assert!(build_tls_acceptor(&store_dir, &cfg_enabled_loopback_http).is_err());

        // 2c. Non-loopback IPv6 peers in the same /64 collapse to one rate-limit key, while
        //     loopback ::1 and IPv4-mapped IPv6 normalize cleanly.
        assert_eq!(
            derive_client_key("[2001:db8:abcd:1234::1]:40001".parse().unwrap(), None),
            "peer:2001:db8:abcd:1234::/64"
        );
        assert_eq!(
            derive_client_key("[2001:db8:abcd:1234:feed:face:cafe:beef]:50002".parse().unwrap(), None),
            "peer:2001:db8:abcd:1234::/64"
        );
        assert_eq!(
            derive_client_key("[::1]:51234".parse().unwrap(), None),
            "peer:::1"
        );
        assert_eq!(
            derive_client_key("[::ffff:192.0.2.10]:51234".parse().unwrap(), None),
            "peer:192.0.2.10"
        );

        // 3. TLS key placed inside store_dir MUST fail closed!
        let key_inside_store = store_dir.join("server.key");
        fs::copy(&pki.server_key_pem_path, &key_inside_store).unwrap();
        let cfg_inside_key = RevealTransportConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: Some(RevealTlsConfig {
                cert_pem_path: pki.server_cert_pem_path.clone(),
                key_pem_path: key_inside_store,
                client_ca_pem_path: None,
            }),
            ..Default::default()
        };
        assert!(build_tls_acceptor(&store_dir, &cfg_inside_key).is_err());

        // 4. Default endpoint config (enabled=false) over real TLS returns 503 with no-store!
        let default_cfg = RevealTransportConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: Some(RevealTlsConfig {
                cert_pem_path: pki.server_cert_pem_path.clone(),
                key_pem_path: pki.server_key_pem_path.clone(),
                client_ca_pem_path: None,
            }),
            ..Default::default()
        };
        let svc = PiiRevealService::new(store, hwm_path, default_cfg.endpoint.clone()).unwrap();
        let server = RevealHttpServer::bind(&store_dir, svc, &default_cfg).await.unwrap();
        let addr = server.local_addr().unwrap();
        let (tx, rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let _ = server.serve_until(async { let _ = rx.await; }).await;
        });

        let connector = make_tls_connector(pki.ca_der, None);
        let raw = "POST /api/pii/reveal HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}";
        let resp = exchange_raw_tls(addr, &connector, raw.as_bytes()).await;
        assert!(resp.starts_with("HTTP/1.1 503 Service Unavailable\r\n"), "got: {resp}");
        assert!(resp.contains("Cache-Control: no-store"));
        assert!(resp.ends_with(r#"{"error":"reveal_endpoint_disabled"}"#));

        let _ = tx.send(());
        let _ = task.await;
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn transport_mtls_enforces_non_rotatable_client_key_ignores_headers_and_no_error_echo() {
        let base = temp_dir("mtls-client-key");
        let pki_dir = base.join("pki");
        fs::create_dir_all(&pki_dir).unwrap();
        let pki = build_mtls_fixture(&pki_dir);
        let (store_dir, hwm_path, kp, viewer_fp, conv, tag, store) = setup_store(&base);

        let cfg = RevealTransportConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: Some(RevealTlsConfig {
                cert_pem_path: pki.server_cert_pem_path.clone(),
                key_pem_path: pki.server_key_pem_path.clone(),
                client_ca_pem_path: Some(pki.ca_pem_path.clone()),
            }),
            endpoint: RevealEndpointConfig {
                enabled: true,
                rate_limit_max_requests: 3,
                rate_limit_window_secs: 60,
                max_tracked_clients: 16,
            },
            ..Default::default()
        };
        let svc = PiiRevealService::new(store, hwm_path, cfg.endpoint.clone()).unwrap();
        let server = RevealHttpServer::bind(&store_dir, svc, &cfg).await.unwrap();
        assert_eq!(server.tls_mode(), "mtls");
        let addr = server.local_addr().unwrap();
        let (tx, rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let _ = server.serve_until(async { let _ = rx.await; }).await;
        });

        // 1. TLS client WITHOUT client cert MUST fail at TLS handshake / close before HTTP!
        let no_cert_conn = make_tls_connector(pki.ca_der.clone(), None);
        let tcp = TcpStream::connect(addr).await.unwrap();
        let no_cert_res = no_cert_conn
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await;
        if let Ok(mut s) = no_cert_res {
            let _ = s.write_all(b"POST /api/pii/reveal HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}").await;
            let mut out = Vec::new();
            let read_res = s.read_to_end(&mut out).await;
            assert!(
                read_res.is_err() || out.is_empty(),
                "unauthenticated TLS client must never receive HTTP response under mTLS"
            );
        }

        // 2. Authenticated mTLS client 1 succeeds on valid reveal and gets 200 + no-store!
        let c1_conn = make_tls_connector(pki.ca_der.clone(), Some((pki.client1_cert, pki.client1_key)));
        let c2_conn = make_tls_connector(pki.ca_der.clone(), Some((pki.client2_cert, pki.client2_key)));

        let body1 = sign_reveal(&kp, &viewer_fp, "tenant-a", &conv, vec![tag], "nonce_mtls_ok_0001", now_unix());
        let req1 = format!(
            "POST /api/pii/reveal HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 198.51.100.1\r\nContent-Length: {}\r\n\r\n{}",
            body1.len(),
            body1
        );
        let resp1 = exchange_raw_tls(addr, &c1_conn, req1.as_bytes()).await;
        assert!(resp1.starts_with("HTTP/1.1 200 OK\r\n"), "got: {resp1}");
        assert!(resp1.contains("Cache-Control: no-store"));
        assert!(resp1.contains("X-Content-Type-Options: nosniff"));
        assert!(resp1.contains("529.982.247-25"));

        // 3. Rotating X-Forwarded-For / X-Real-IP headers on client 1 MUST NOT reset rate limit!
        //    Also verifies zero error echo for untrusted JSON/viewer fields!
        for i in 2..=3 {
            let bogus = format!(r#"{{"viewer_fingerprint":"SECRET_SENTINEL_{i}"}}"#);
            let req = format!(
                "POST /api/pii/reveal HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.{i}\r\nX-Real-IP: 192.0.2.{i}\r\nContent-Length: {}\r\n\r\n{}",
                bogus.len(),
                bogus
            );
            let r = exchange_raw_tls(addr, &c1_conn, req.as_bytes()).await;
            assert!(r.starts_with("HTTP/1.1 401 Unauthorized\r\n"), "got: {r}");
            assert!(r.ends_with(r#"{"error":"unauthorized"}"#));
            assert!(!r.contains("SECRET_SENTINEL"), "must never echo untrusted fields");
        }
        // 4th request from client 1 with ANOTHER spoofed X-Forwarded-For MUST hit 429!
        let req4 = "POST /api/pii/reveal HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 198.51.100.99\r\nContent-Length: 2\r\n\r\n{}";
        let r4 = exchange_raw_tls(addr, &c1_conn, req4.as_bytes()).await;
        assert!(r4.starts_with("HTTP/1.1 429 Too Many Requests\r\n"), "got: {r4}");
        assert!(r4.ends_with(r#"{"error":"rate_limited"}"#));

        // 4. Client 2 (distinct mTLS cert) has an independent bucket -> gets 401, not 429!
        let r_c2 = exchange_raw_tls(addr, &c2_conn, req4.as_bytes()).await;
        assert!(r_c2.starts_with("HTTP/1.1 401 Unauthorized\r\n"), "got: {r_c2}");

        let _ = tx.send(());
        let _ = task.await;
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn transport_streaming_64kib_cap_and_smuggling_guards_abort_before_buffering() {
        let base = temp_dir("streaming-cap");
        let pki_dir = base.join("pki");
        fs::create_dir_all(&pki_dir).unwrap();
        let pki = build_mtls_fixture(&pki_dir);
        let (store_dir, hwm_path, _, _, _, _, store) = setup_store(&base);

        let cfg = RevealTransportConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: Some(RevealTlsConfig {
                cert_pem_path: pki.server_cert_pem_path.clone(),
                key_pem_path: pki.server_key_pem_path.clone(),
                client_ca_pem_path: Some(pki.ca_pem_path.clone()),
            }),
            endpoint: RevealEndpointConfig {
                enabled: true,
                rate_limit_max_requests: 32,
                rate_limit_window_secs: 60,
                max_tracked_clients: 16,
            },
            ..Default::default()
        };
        let svc = PiiRevealService::new(store, hwm_path, cfg.endpoint.clone()).unwrap();
        let server = RevealHttpServer::bind(&store_dir, svc, &cfg).await.unwrap();
        assert_eq!(server.tls_mode(), "mtls");
        let addr = server.local_addr().unwrap();
        let (tx, rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let _ = server.serve_until(async { let _ = rx.await; }).await;
        });
        let connector = make_tls_connector(pki.ca_der, Some((pki.client1_cert, pki.client1_key)));

        // 1. Content-Length > 64 KiB rejected with 413 IMMEDIATELY without sending body!
        let big_cl = format!(
            "POST /api/pii/reveal HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
            MAX_REVEAL_HTTP_BODY_BYTES + 1
        );
        let r_cl = exchange_raw_tls(addr, &connector, big_cl.as_bytes()).await;
        assert!(r_cl.starts_with("HTTP/1.1 413 Payload Too Large\r\n"), "got: {r_cl}");
        assert!(r_cl.ends_with(r#"{"error":"payload_too_large"}"#));

        // 2. Chunked stream crossing 64 KiB aborts MID-STREAM with 413 (2nd chunk header pushes
        //    total to 66 KiB — server replies 413 BEFORE client even writes 2nd chunk payload!).
        {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let mut tls = connector
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap();
            let chunk1 = vec![b'a'; 33 * 1024];
            let mut req = b"POST /api/pii/reveal HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n8400\r\n".to_vec();
            req.extend_from_slice(&chunk1);
            // Declare 2nd 33 KiB chunk size line WITHOUT sending its payload!
            req.extend_from_slice(b"\r\n8400\r\n");
            tls.write_all(&req).await.unwrap();
            tls.flush().await.unwrap();
            let mut resp = Vec::new();
            let _ = tls.read_to_end(&mut resp).await;
            let resp_s = String::from_utf8(resp).unwrap();
            assert!(
                resp_s.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
                "streaming chunked cap must abort mid-stream with 413, got: {resp_s}"
            );
        }

        // 3. Anti-smuggling (CL + TE together, bare LF/CR or CTL bytes in headers) -> 400,
        //    wrong path -> 404, wrong method -> 405, oversized headers (> 8 KiB) -> 431, all opaque.
        let smuggle = "POST /api/pii/reveal HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert!(exchange_raw_tls(addr, &connector, smuggle.as_bytes()).await.starts_with("HTTP/1.1 400 "));
        let bare_lf = "POST /api/pii/reveal HTTP/1.1\r\nHost: localhost\nX-Injected: 1\r\nContent-Length: 0\r\n\r\n";
        assert!(exchange_raw_tls(addr, &connector, bare_lf.as_bytes()).await.starts_with("HTTP/1.1 400 "));
        let ctl_hdr = b"POST /api/pii/reveal HTTP/1.1\r\nHost: localhost\r\nX-Bad: a\x00b\r\nContent-Length: 0\r\n\r\n";
        assert!(exchange_raw_tls(addr, &connector, ctl_hdr).await.starts_with("HTTP/1.1 400 "));
        let wrong_path = "POST /api/pii/reveal?debug=1 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n";
        assert!(exchange_raw_tls(addr, &connector, wrong_path.as_bytes()).await.starts_with("HTTP/1.1 404 "));
        let wrong_method = "GET /api/pii/reveal HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let r_405 = exchange_raw_tls(addr, &connector, wrong_method.as_bytes()).await;
        assert!(r_405.starts_with("HTTP/1.1 405 ") && r_405.contains("Allow: POST"));
        let huge_hdr = format!("POST /api/pii/reveal HTTP/1.1\r\nHost: localhost\r\nX-Pad: {}\r\n\r\n", "z".repeat(MAX_HTTP_HEADER_BYTES + 128));
        assert!(exchange_raw_tls(addr, &connector, huge_hdr.as_bytes()).await.starts_with("HTTP/1.1 431 "));

        let _ = tx.send(());
        let _ = task.await;
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn transport_loopback_http_refuses_enabled_and_serves_503_when_disabled() {
        let base = temp_dir("loopback-b7-3");
        let (store_dir, hwm_path, _, _, _, _, store) = setup_store(&base);

        // Peer IP key strips ephemeral port (never rotates across connections).
        assert_eq!(
            derive_client_key("127.0.0.1:41001".parse().unwrap(), None),
            derive_client_key("127.0.0.1:59999".parse().unwrap(), None)
        );

        // B7-3: RevealHttpServer::bind MUST refuse service.is_enabled()==true on loopback HTTP
        // (even if transport_cfg.endpoint.enabled was left false!).
        let enabled_svc = PiiRevealService::new(
            store,
            hwm_path.clone(),
            RevealEndpointConfig {
                enabled: true,
                ..Default::default()
            },
        )
        .unwrap();
        let disabled_cfg = RevealTransportConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: None,
            allow_insecure_loopback_http: true,
            endpoint: RevealEndpointConfig::default(),
            ..Default::default()
        };
        assert!(
            RevealHttpServer::bind(&store_dir, enabled_svc, &disabled_cfg)
                .await
                .is_err(),
            "B7-3: bind() MUST refuse enabled service when transport is not mTLS"
        );

        // Disabled loopback HTTP (for local 503 health/smoke checks) binds and returns 503.
        let store2 =
            PiiStore::open_with_master_key(&store_dir, Zeroizing::new([0x42u8; 32])).unwrap();
        let disabled_svc =
            PiiRevealService::new(store2, hwm_path, RevealEndpointConfig::default()).unwrap();
        let server = RevealHttpServer::bind(&store_dir, disabled_svc, &disabled_cfg)
            .await
            .unwrap();
        assert_eq!(server.tls_mode(), "loopback-http");
        let addr = server.local_addr().unwrap();
        let (tx, rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let _ = server.serve_until(async { let _ = rx.await; }).await;
        });

        let mut tcp = TcpStream::connect(addr).await.unwrap();
        tcp.write_all(
            b"POST /api/pii/reveal HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}",
        )
        .await
        .unwrap();
        tcp.flush().await.unwrap();
        let mut resp = Vec::new();
        let _ = tcp.read_to_end(&mut resp).await;
        let s = String::from_utf8(resp).unwrap();
        assert!(s.starts_with("HTTP/1.1 503 Service Unavailable\r\n"), "got: {s}");
        assert!(s.ends_with(r#"{"error":"reveal_endpoint_disabled"}"#));

        let _ = tx.send(());
        let _ = task.await;
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn transport_r7_4_loopback_slash8_masking_and_r7_7_accept_backoff_and_r7_9_chunk_parser() {
        // R7-4: Entire 127.0.0.0/8 loopback range (including IPv4-mapped IPv6) collapses to ONE key.
        assert_eq!(
            derive_client_key("127.0.0.1:41001".parse().unwrap(), None),
            "peer:127.0.0.0/8"
        );
        assert_eq!(
            derive_client_key("127.0.0.2:59999".parse().unwrap(), None),
            "peer:127.0.0.0/8"
        );
        assert_eq!(
            derive_client_key("127.255.255.254:1234".parse().unwrap(), None),
            "peer:127.0.0.0/8"
        );
        assert_eq!(
            derive_client_key("[::ffff:127.0.0.42]:8080".parse().unwrap(), None),
            "peer:127.0.0.0/8"
        );
        assert_eq!(
            derive_client_key("192.0.2.10:8080".parse().unwrap(), None),
            "peer:192.0.2.10"
        );
        assert_eq!(
            derive_client_key("[::1]:51234".parse().unwrap(), None),
            "peer:::1"
        );

        // R7-7: Accept error classification & bounded exponential backoff progression.
        assert!(is_per_connection_accept_error(&std::io::Error::new(
            std::io::ErrorKind::ConnectionAborted,
            "aborted",
        )));
        assert!(is_per_connection_accept_error(&std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "reset",
        )));
        assert!(is_per_connection_accept_error(&std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "eintr",
        )));
        assert!(!is_per_connection_accept_error(&std::io::Error::other(
            "EMFILE",
        )));
        let b1 = next_accept_backoff(Duration::ZERO);
        let b2 = next_accept_backoff(b1);
        let b3 = next_accept_backoff(b2);
        assert_eq!(b1, ACCEPT_BACKOFF_INITIAL);
        assert_eq!(b2, ACCEPT_BACKOFF_INITIAL * 2);
        assert_eq!(b3, ACCEPT_BACKOFF_INITIAL * 4);
        assert_eq!(next_accept_backoff(Duration::from_secs(10)), ACCEPT_BACKOFF_MAX);

        // R7-9: Strict RFC 9112 §7.1.1 chunk-size line parser.
        assert_eq!(parse_chunk_size_line(b"0").ok(), Some(0));
        assert_eq!(parse_chunk_size_line(b"a").ok(), Some(10));
        assert_eq!(parse_chunk_size_line(b"1F").ok(), Some(31));
        assert_eq!(parse_chunk_size_line(b"2;ext=1").ok(), Some(2));
        assert_eq!(parse_chunk_size_line(b"0;last=yes").ok(), Some(0));
        for bad in [
            b" 2".as_slice(),
            b"2 ".as_slice(),
            b"\t2".as_slice(),
            b"2\t".as_slice(),
            b"2 ;ext=1".as_slice(),
            b"0x2".as_slice(),
            b"+2".as_slice(),
            b"-2".as_slice(),
            b"".as_slice(),
            b";ext=1".as_slice(),
            b"00000000000000002".as_slice(),
            b"2;ext=\x01".as_slice(),
        ] {
            let err = parse_chunk_size_line(bad);
            assert!(
                matches!(err, Err(ParseError::Status(400, _, _))),
                "expected 400 for chunk-size line {:?}, got {:?}",
                String::from_utf8_lossy(bad),
                err.ok()
            );
        }

        // R7-10: TlsHandshakeThrottle bounds tracking table without evicting throttled peers.
        let t0 = Instant::now();
        let mut throttle = TlsHandshakeThrottle::new(2, Duration::from_secs(60), 2);
        assert!(!throttle.is_throttled(t0, "peer:198.51.100.1"));
        throttle.record_failure(t0, "peer:198.51.100.1");
        assert!(!throttle.is_throttled(t0, "peer:198.51.100.1"));
        throttle.record_failure(t0, "peer:198.51.100.1");
        assert!(throttle.is_throttled(t0, "peer:198.51.100.1"));
        throttle.record_failure(t0, "peer:198.51.100.2");
        throttle.record_failure(t0, "peer:198.51.100.3"); // saturated: must NOT evict peer 1!
        assert!(throttle.is_throttled(t0, "peer:198.51.100.1"));
        // After window expires, throttle resets cleanly.
        assert!(!throttle.is_throttled(t0 + Duration::from_secs(61), "peer:198.51.100.1"));
    }

    #[tokio::test]
    async fn transport_r7_5_handshake_slot_isolation_and_tighter_timeout() {
        let base = temp_dir("r7-5-handshake-isolation");
        let pki_dir = base.join("pki");
        fs::create_dir_all(&pki_dir).unwrap();
        let pki = build_mtls_fixture(&pki_dir);
        let (store_dir, hwm_path, kp, viewer_fp, conv, tag, store) = setup_store(&base);

        let cfg = RevealTransportConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: Some(RevealTlsConfig {
                cert_pem_path: pki.server_cert_pem_path.clone(),
                key_pem_path: pki.server_key_pem_path.clone(),
                client_ca_pem_path: Some(pki.ca_pem_path.clone()),
            }),
            endpoint: RevealEndpointConfig {
                enabled: true,
                rate_limit_max_requests: 16,
                rate_limit_window_secs: 60,
                max_tracked_clients: 16,
            },
            io_timeout: Duration::from_secs(5),
            tls_handshake_timeout: Duration::from_millis(200),
            max_concurrent_connections: 8,
            max_concurrent_handshakes: 2,
            max_failed_tls_handshakes_per_window: 100, // don't throttle loopback during slot test
            ..Default::default()
        };
        let svc = PiiRevealService::new(store, hwm_path, cfg.endpoint.clone()).unwrap();
        let server = RevealHttpServer::bind(&store_dir, svc, &cfg).await.unwrap();
        let (conn_sem, hs_sem) = server.permit_handles();
        let addr = server.local_addr().unwrap();
        let (tx, rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let _ = server.serve_until(async { let _ = rx.await; }).await;
        });

        // Open 2 stalled raw TCP connections that NEVER start TLS handshake -> saturate handshake slots.
        let _stall1 = TcpStream::connect(addr).await.unwrap();
        let _stall2 = TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;

        assert_eq!(
            hs_sem.available_permits(),
            0,
            "both pre-handshake slots should be occupied by stalled peers"
        );
        assert_eq!(
            conn_sem.available_permits(),
            8,
            "R7-5: stalled pre-handshake peers MUST hold ZERO post-mTLS request permits"
        );

        // Wait past tighter `tls_handshake_timeout` (200ms << io_timeout 5s): stalled peers evicted!
        tokio::time::sleep(Duration::from_millis(260)).await;
        assert_eq!(
            hs_sem.available_permits(),
            2,
            "tighter TLS handshake timeout must evict stalled peers and free handshake slots"
        );

        // Legitimate mTLS client succeeds cleanly after stalled handshakers timed out.
        let c1 = make_tls_connector(pki.ca_der, Some((pki.client1_cert, pki.client1_key)));
        let body = sign_reveal(
            &kp,
            &viewer_fp,
            "tenant-a",
            &conv,
            vec![tag],
            "nonce_r75_after_timeout_0001",
            now_unix(),
        );
        let req = format!(
            "POST /api/pii/reveal HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let resp = exchange_raw_tls(addr, &c1, req.as_bytes()).await;
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "got: {resp}");
        assert!(resp.contains("529.982.247-25"));

        let _ = tx.send(());
        let _ = task.await;
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn transport_r7_6_spawn_blocking_r7_9_chunked_strict_and_r7_10_tls13_throttle() {
        let base = temp_dir("r7-6-9-10-hardening");
        let pki_dir = base.join("pki");
        fs::create_dir_all(&pki_dir).unwrap();
        let pki = build_mtls_fixture(&pki_dir);
        let (store_dir, hwm_path, kp, viewer_fp, conv, tag, store) = setup_store(&base);

        let cfg = RevealTransportConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: Some(RevealTlsConfig {
                cert_pem_path: pki.server_cert_pem_path.clone(),
                key_pem_path: pki.server_key_pem_path.clone(),
                client_ca_pem_path: Some(pki.ca_pem_path.clone()),
            }),
            endpoint: RevealEndpointConfig {
                enabled: true,
                rate_limit_max_requests: 32,
                rate_limit_window_secs: 60,
                max_tracked_clients: 16,
            },
            tls_handshake_timeout: Duration::from_secs(2),
            max_failed_tls_handshakes_per_window: 3,
            failed_tls_handshake_window: Duration::from_millis(450),
            ..Default::default()
        };
        let svc = PiiRevealService::new(store, hwm_path, cfg.endpoint.clone()).unwrap();
        let server = RevealHttpServer::bind(&store_dir, svc, &cfg).await.unwrap();
        let addr = server.local_addr().unwrap();
        let (tx, rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let _ = server.serve_until(async { let _ = rx.await; }).await;
        });

        let c1 = make_tls_connector(
            pki.ca_der.clone(),
            Some((pki.client1_cert.clone(), pki.client1_key.clone_key())),
        );

        // 1. R7-9: Over real mTLS, strict RFC 9112 chunk-size rejects whitespace & non-canonical hex
        //    with 400 while valid chunked body with `;chunk-ext` succeeds via R7-6 `spawn_blocking`!
        for bad_chunk_hdr in [" 2", "2 ", "0x2", "+2", "2 ;ext=1"] {
            let raw = format!(
                "POST /api/pii/reveal HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n{bad_chunk_hdr}\r\n{{}}\r\n0\r\n\r\n"
            );
            let r = exchange_raw_tls(addr, &c1, raw.as_bytes()).await;
            assert!(
                r.starts_with("HTTP/1.1 400 Bad Request\r\n"),
                "R7-9: chunk-size `{bad_chunk_hdr}` MUST return 400, got: {r}"
            );
        }

        // Valid chunked reveal with `;ext=1` (also exercises R7-6 `spawn_blocking` offload!)
        let body = sign_reveal(
            &kp,
            &viewer_fp,
            "tenant-a",
            &conv,
            vec![tag.clone()],
            "nonce_r76_r79_valid_chunk_0001",
            now_unix(),
        );
        let chunked_ok = format!(
            "POST /api/pii/reveal HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n{:x};ext=ok\r\n{}\r\n0\r\n\r\n",
            body.len(),
            body
        );
        let resp_ok = exchange_raw_tls(addr, &c1, chunked_ok.as_bytes()).await;
        assert!(resp_ok.starts_with("HTTP/1.1 200 OK\r\n"), "got: {resp_ok}");
        assert!(resp_ok.contains("529.982.247-25"));

        // 2. R7-10a: TLS 1.2-only client MUST be rejected by TLS 1.3-only ServerConfig!
        let tls12_connector = {
            let mut roots = RootCertStore::empty();
            roots.add(pki.ca_der.clone()).unwrap();
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let cfg12 = rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS12])
                .unwrap()
                .with_root_certificates(roots)
                .with_client_auth_cert(vec![pki.client1_cert.clone()], pki.client1_key.clone_key())
                .unwrap();
            TlsConnector::from(Arc::new(cfg12))
        };
        let tcp12 = TcpStream::connect(addr).await.unwrap();
        let res12 = tls12_connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp12)
            .await;
        assert!(
            res12.is_err(),
            "R7-10: TLS 1.2-only client MUST be rejected by TLS 1.3-only server"
        );

        // 3. R7-10b: Per-peer failed TLS handshake accounting/throttling!
        //    That TLS 1.2 attempt was failure #1. Send 2 more failed handshakes (garbage bytes) ->
        //    3 failures total hits `max_failed_tls_handshakes_per_window = 3`.
        for _ in 0..2 {
            let mut bad_tcp = TcpStream::connect(addr).await.unwrap();
            let _ = bad_tcp.write_all(b"NOT_A_TLS_CLIENT_HELLO\r\n").await;
            let _ = bad_tcp.shutdown().await;
            let mut sink = Vec::new();
            let _ = bad_tcp.read_to_end(&mut sink).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Next connection from loopback MUST be throttled BEFORE TLS handshake (immediate drop)!
        let tcp_throttled = TcpStream::connect(addr).await.unwrap();
        let throttled_res = c1
            .connect(ServerName::try_from("localhost").unwrap(), tcp_throttled)
            .await;
        assert!(
            throttled_res.is_err(),
            "R7-10: peer exceeding failed TLS handshake threshold MUST be throttled before handshake"
        );

        // After `failed_tls_handshake_window` (450ms) elapses, valid TLS 1.3 mTLS client succeeds!
        tokio::time::sleep(Duration::from_millis(500)).await;
        let req_after = "POST /api/pii/reveal HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}";
        let resp_after = exchange_raw_tls(addr, &c1, req_after.as_bytes()).await;
        assert!(
            resp_after.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
            "after throttle window expires, valid TLS 1.3 mTLS handshake must succeed again, got: {resp_after}"
        );

        let _ = tx.send(());
        let _ = task.await;
        let _ = fs::remove_dir_all(&base);
    }
}
