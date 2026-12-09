//! Observed wire-level TLS key-exchange group verification (`alex-serve doctor tls`, Lab Job 44 §2.5).
//!
//! `reqwest` hides the underlying `rustls::ClientConnection`, so checking feature flags alone
//! never proves that `X25519MLKEM768` (`0x11EC`) was actually negotiated on the wire. This module
//! dials each target with the exact `rustls::ClientConfig` used by Alex (`aws-lc-rs`, bundled
//! WebPKI + native roots, plus optional strict PQ-only mode) via `tokio-rustls` and reports the
//! observed `negotiated_key_exchange_group()` and TLS protocol version.

use std::sync::Arc;
use std::time::{Duration, Instant};

use alex_agentd::alex_llm::{
    build_root_cert_store, install_pq_provider, is_pq_kx_group, pq_only_crypto_provider,
};
use anyhow::{Context, Result, anyhow, bail};
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Outcome of dialing one TLS target and inspecting the negotiated wire parameters.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TlsProbeReport {
    pub target: String,
    pub host: String,
    pub port: u16,
    pub pq_only: bool,
    pub ok: bool,
    pub protocol_version: Option<String>,
    pub kx_group: Option<String>,
    pub kx_group_code: Option<String>,
    pub is_pq: bool,
    pub handshake_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Parse an `https://host[:port]/...` URL or bare `host[:port]` into `(host, port)`.
pub fn parse_tls_target(raw: &str) -> Result<(String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("TLS target must not be empty");
    }
    let without_scheme = if let Some(rest) = trimmed.strip_prefix("https://") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("wss://") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("tls://") {
        rest
    } else if trimmed.contains("://") {
        bail!("unsupported scheme in TLS target `{raw}` (expected https://, wss://, tls://, or host[:port])");
    } else {
        trimmed
    };
    let authority = without_scheme
        .split('/')
        .next()
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap_or("")
        .trim();
    if authority.is_empty() {
        bail!("missing host in TLS target `{raw}`");
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (ip, after) = rest
            .split_once(']')
            .ok_or_else(|| anyhow!("malformed IPv6 host in `{raw}`"))?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse::<u16>().with_context(|| format!("invalid port in `{raw}`"))?,
            None => 443,
        };
        return Ok((ip.to_string(), port));
    }
    match authority.rsplit_once(':') {
        Some((h, p)) => {
            if h.is_empty() {
                bail!("missing host before port in `{raw}`");
            }
            let port = p
                .parse::<u16>()
                .with_context(|| format!("invalid port in `{raw}`"))?;
            Ok((h.to_string(), port))
        }
        None => Ok((authority.to_string(), 443)),
    }
}

/// Build the Alex outbound `rustls::ClientConfig` (bundled WebPKI + native roots, `aws-lc-rs`).
/// When `pq_only` is `true`, only `X25519MLKEM768` (`0x11EC`) is offered (zero classical fallback).
pub fn build_probe_client_config(
    pq_only: bool,
    extra_roots: Option<rustls::RootCertStore>,
) -> Result<rustls::ClientConfig> {
    install_pq_provider();
    let provider = if pq_only {
        Arc::new(pq_only_crypto_provider())
    } else {
        Arc::new(rustls::crypto::aws_lc_rs::default_provider())
    };
    let roots = extra_roots.unwrap_or_else(build_root_cert_store);
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("configuring TLS protocol versions")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(cfg)
}

/// Dial `host:port` over TCP + `tokio-rustls`, complete the TLS handshake, and report the
/// observed protocol version and key-exchange group (e.g. `X25519MLKEM768` / `0x11EC`).
pub async fn probe_tls_endpoint(
    target: &str,
    pq_only: bool,
    timeout: Duration,
    extra_roots: Option<rustls::RootCertStore>,
) -> TlsProbeReport {
    let started = Instant::now();
    let (host, port) = match parse_tls_target(target) {
        Ok(hp) => hp,
        Err(e) => {
            return TlsProbeReport {
                target: target.to_string(),
                host: String::new(),
                port: 0,
                pq_only,
                ok: false,
                protocol_version: None,
                kx_group: None,
                kx_group_code: None,
                is_pq: false,
                handshake_ms: started.elapsed().as_millis() as u64,
                error: Some(format!("{e:#}")),
            };
        }
    };

    let res = probe_host_port(&host, port, &host, pq_only, timeout, extra_roots).await;
    match res {
        Ok(mut report) => {
            report.target = target.to_string();
            report
        }
        Err(e) => TlsProbeReport {
            target: target.to_string(),
            host,
            port,
            pq_only,
            ok: false,
            protocol_version: None,
            kx_group: None,
            kx_group_code: None,
            is_pq: false,
            handshake_ms: started.elapsed().as_millis() as u64,
            error: Some(format!("{e:#}")),
        },
    }
}

/// Dial `connect_host:port` with SNI `server_name_str`, returning the observed wire group.
pub async fn probe_host_port(
    connect_host: &str,
    port: u16,
    server_name_str: &str,
    pq_only: bool,
    timeout: Duration,
    extra_roots: Option<rustls::RootCertStore>,
) -> Result<TlsProbeReport> {
    let started = Instant::now();
    let client_cfg = build_probe_client_config(pq_only, extra_roots)?;
    let connector = TlsConnector::from(Arc::new(client_cfg));
    let server_name = ServerName::try_from(server_name_str.to_string())
        .map_err(|_| anyhow!("invalid TLS SNI server name `{server_name_str}`"))?;

    let addr = format!("{connect_host}:{port}");
    let tcp = tokio::time::timeout(timeout, TcpStream::connect(&addr))
        .await
        .with_context(|| format!("TCP connect to {addr} timed out after {}ms", timeout.as_millis()))?
        .with_context(|| format!("TCP connect to {addr} failed"))?;

    let tls = tokio::time::timeout(timeout, connector.connect(server_name, tcp))
        .await
        .with_context(|| format!("TLS handshake with {addr} timed out after {}ms", timeout.as_millis()))?
        .with_context(|| format!("TLS handshake with {addr} failed"))?;

    let conn = tls.get_ref().1;
    let protocol_version = conn.protocol_version().map(|v| format!("{v:?}"));
    let kx = conn.negotiated_key_exchange_group();
    let (kx_group, kx_group_code, is_pq) = match kx {
        Some(g) => {
            let ng = g.name();
            let code = u16::from(ng);
            (
                Some(format!("{ng:?}")),
                Some(format!("0x{code:04X}")),
                is_pq_kx_group(ng),
            )
        }
        None => (None, None, false),
    };

    Ok(TlsProbeReport {
        target: format!("{connect_host}:{port}"),
        host: server_name_str.to_string(),
        port,
        pq_only,
        ok: true,
        protocol_version,
        kx_group,
        kx_group_code,
        is_pq,
        handshake_ms: started.elapsed().as_millis() as u64,
        error: None,
    })
}

/// CLI entrypoint for `alex-serve doctor tls`.
pub async fn run_doctor_tls_cmd(raw: &[String]) -> Result<()> {
    install_pq_provider();
    let mut pq_only = false;
    let mut require_pq = false;
    let mut json_out = false;
    let mut timeout_ms: u64 = 10_000;
    let mut targets: Vec<String> = Vec::new();

    let mut i = 0;
    while i < raw.len() {
        match raw[i].as_str() {
            "-h" | "--help" => {
                println!(
                    "USAGE:\n  \
                       alex-serve doctor tls [OPTIONS] [HOST[:PORT]|https://URL ...]\n\n\
                     Dial one or more TLS endpoints with Alex's exact aws-lc-rs ClientConfig and\n\
                     report the observed wire-negotiated key-exchange group (e.g. X25519MLKEM768 / 0x11EC).\n\n\
                     OPTIONS:\n  \
                       --pq-only           Offer ONLY X25519MLKEM768 (zero classical fallback; fail closed)\n  \
                       --require-pq        Exit non-zero if any endpoint fails to negotiate a PQ group\n  \
                       --timeout-ms <MS>   Per-endpoint TCP + TLS handshake timeout (default: 10000)\n  \
                       --json              Emit machine-readable JSON output\n\n\
                     Default target when omitted: {}",
                    alex_agentd::alex_llm::DEFAULT_BASE_URL
                );
                return Ok(());
            }
            "--pq-only" => pq_only = true,
            "--require-pq" => require_pq = true,
            "--json" => json_out = true,
            "--timeout-ms" => {
                i += 1;
                let v = raw.get(i).context("--timeout-ms requires a value")?;
                timeout_ms = v.parse::<u64>().context("invalid --timeout-ms")?;
            }
            other if other.starts_with('-') => {
                bail!("unknown `alex-serve doctor tls` flag `{other}`");
            }
            target => targets.push(target.to_string()),
        }
        i += 1;
    }

    if targets.is_empty() {
        targets.push(alex_agentd::alex_llm::DEFAULT_BASE_URL.to_string());
    }

    let timeout = Duration::from_millis(timeout_ms.max(500));
    let mut reports = Vec::with_capacity(targets.len());
    for t in &targets {
        reports.push(probe_tls_endpoint(t, pq_only, timeout, None).await);
    }

    let all_ok = reports.iter().all(|r| r.ok);
    let all_pq = reports.iter().all(|r| r.ok && r.is_pq);
    let provider_first = rustls::crypto::CryptoProvider::get_default()
        .and_then(|p| p.kx_groups.first().map(|g| format!("{:?}", g.name())))
        .unwrap_or_else(|| "none".into());

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "provider_first_kx_group": provider_first,
                "pq_only": pq_only,
                "require_pq": require_pq,
                "all_ok": all_ok,
                "all_pq": all_pq,
                "results": reports,
            }))?
        );
    } else {
        println!("alex-serve doctor tls (provider[0]={provider_first}, pq_only={pq_only})");
        for r in &reports {
            if r.ok {
                println!(
                    "  [{}] {}:{} -> {} {} ({}) in {}ms",
                    if r.is_pq { "PQ" } else { "CLASSICAL" },
                    r.host,
                    r.port,
                    r.protocol_version.as_deref().unwrap_or("?"),
                    r.kx_group.as_deref().unwrap_or("none"),
                    r.kx_group_code.as_deref().unwrap_or("?"),
                    r.handshake_ms
                );
            } else {
                println!(
                    "  [FAIL] {} ({}ms): {}",
                    r.target,
                    r.handshake_ms,
                    r.error.as_deref().unwrap_or("unknown error")
                );
            }
        }
    }

    if !all_ok {
        bail!("one or more TLS probes failed");
    }
    if require_pq && !all_pq {
        bail!("--require-pq failed: at least one endpoint negotiated classical key exchange");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::crypto::aws_lc_rs;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    fn make_localhost_cert_and_roots() -> (
        Vec<rustls_pki_types::CertificateDer<'static>>,
        rustls_pki_types::PrivateKeyDer<'static>,
        rustls::RootCertStore,
    ) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("generate ephemeral localhost cert");
        let cert_der = cert.cert.der().clone();
        let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(
            rustls_pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
        );
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der.clone()).expect("add ephemeral root");
        (vec![cert_der], key_der, roots)
    }

    async fn spawn_test_tls_server(
        provider: rustls::crypto::CryptoProvider,
        certs: Vec<rustls_pki_types::CertificateDer<'static>>,
        key: rustls_pki_types::PrivateKeyDer<'static>,
    ) -> (u16, tokio::task::JoinHandle<()>) {
        let server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .expect("server TLS versions")
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("server cert");
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await {
                let _ = acceptor.accept(tcp).await;
            }
        });
        (port, handle)
    }

    #[test]
    fn parse_tls_target_handles_urls_ports_and_ipv6() {
        assert_eq!(
            parse_tls_target("https://llm.automagik.si/v1").unwrap(),
            ("llm.automagik.si".into(), 443)
        );
        assert_eq!(
            parse_tls_target("arca.internal:8443").unwrap(),
            ("arca.internal".into(), 8443)
        );
        assert_eq!(
            parse_tls_target("wss://api.example.com:9443/ws").unwrap(),
            ("api.example.com".into(), 9443)
        );
        assert_eq!(
            parse_tls_target("[::1]:7443").unwrap(),
            ("::1".into(), 7443)
        );
        assert!(parse_tls_target("http://example.com").is_err());
    }

    #[tokio::test]
    async fn loopback_pq_server_observes_x25519mlkem768_0x11ec() {
        install_pq_provider();
        let (certs, key, roots) = make_localhost_cert_and_roots();
        let (port, srv) =
            spawn_test_tls_server(aws_lc_rs::default_provider(), certs, key).await;

        let report = probe_host_port(
            "127.0.0.1",
            port,
            "localhost",
            false,
            Duration::from_secs(5),
            Some(roots),
        )
        .await
        .expect("PQ TLS handshake must succeed");
        let _ = srv.await;

        assert!(report.ok);
        assert!(report.is_pq);
        assert_eq!(report.protocol_version.as_deref(), Some("TLSv1_3"));
        assert_eq!(report.kx_group.as_deref(), Some("X25519MLKEM768"));
        assert_eq!(report.kx_group_code.as_deref(), Some("0x11EC"));
    }

    #[tokio::test]
    async fn loopback_pq_only_client_succeeds_against_pq_server() {
        install_pq_provider();
        let (certs, key, roots) = make_localhost_cert_and_roots();
        let (port, srv) = spawn_test_tls_server(pq_only_crypto_provider(), certs, key).await;

        let report = probe_host_port(
            "127.0.0.1",
            port,
            "localhost",
            true,
            Duration::from_secs(5),
            Some(roots),
        )
        .await
        .expect("PQ-only client <-> PQ server must succeed");
        let _ = srv.await;

        assert!(report.ok);
        assert!(report.is_pq);
        assert!(report.pq_only);
        assert_eq!(report.kx_group_code.as_deref(), Some("0x11EC"));
    }

    #[tokio::test]
    async fn loopback_pq_only_client_fails_closed_on_classical_downgrade() {
        install_pq_provider();
        let (certs, key, roots) = make_localhost_cert_and_roots();
        let mut classical_server_provider = aws_lc_rs::default_provider();
        classical_server_provider.kx_groups = vec![aws_lc_rs::kx_group::X25519];

        let (port, srv) =
            spawn_test_tls_server(classical_server_provider, certs, key).await;

        let err = probe_host_port(
            "127.0.0.1",
            port,
            "localhost",
            true,
            Duration::from_secs(5),
            Some(roots),
        )
        .await
        .expect_err("PQ-only client MUST fail closed against classical-only server");
        let _ = srv.await;
        assert!(
            format!("{err:#}").contains("TLS handshake"),
            "expected TLS handshake failure, got: {err:#}"
        );
    }

    #[tokio::test]
    async fn loopback_default_client_reports_classical_x25519_accurately() {
        install_pq_provider();
        let (certs, key, roots) = make_localhost_cert_and_roots();
        let mut classical_server_provider = aws_lc_rs::default_provider();
        classical_server_provider.kx_groups = vec![aws_lc_rs::kx_group::X25519];

        let (port, srv) =
            spawn_test_tls_server(classical_server_provider, certs, key).await;

        let report = probe_host_port(
            "127.0.0.1",
            port,
            "localhost",
            false,
            Duration::from_secs(5),
            Some(roots),
        )
        .await
        .expect("default client should fall back cleanly to classical X25519");
        let _ = srv.await;

        assert!(report.ok);
        assert!(!report.is_pq);
        assert_eq!(report.kx_group.as_deref(), Some("X25519"));
        assert_eq!(report.kx_group_code.as_deref(), Some("0x001D"));
    }
}
