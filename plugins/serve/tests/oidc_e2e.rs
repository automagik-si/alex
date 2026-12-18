use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use alex_serve::daemon::{DaemonConfig, start_daemon};
use alex_serve::oidc_auth::{
    DEFAULT_OIDC_CLIENT_ID, DEFAULT_OIDC_ISSUER, OIDC_CALLBACK_PATH, OIDC_FLOW_COOKIE_NAME,
    OIDC_OWNER_SCHEMA_V1, OIDC_PENDING_FILE_NAME, OIDC_START_PATH, OidcClient, OidcConfig,
};
use alex_serve::web_auth::{OwnerSessionStore, WEB_SESSION_KEY_BYTES, WEB_SESSION_KEY_FILE_NAME};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, watch};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ax-{tag}-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn gen_key() -> Ed25519KeyPair {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
}

fn sign_jwt(key: &Ed25519KeyPair, header: Value, payload: Value) -> String {
    let h = B64.encode(serde_json::to_vec(&header).unwrap());
    let p = B64.encode(serde_json::to_vec(&payload).unwrap());
    let signed = format!("{h}.{p}");
    let sig = B64.encode(key.sign(signed.as_bytes()).as_ref());
    format!("{signed}.{sig}")
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn pct_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16).unwrap();
                let lo = (bytes[i + 2] as char).to_digit(16).unwrap();
                out.push(((hi << 4) | lo) as u8);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).unwrap()
}

fn parse_query(q: &str) -> HashMap<String, String> {
    q.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (pct_decode(k), pct_decode(v))
        })
        .collect()
}

fn pct_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::new();
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

#[derive(Clone)]
struct PendingGrant {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    id_token: String,
}

struct MockIdpState {
    keys: Vec<(String, Ed25519KeyPair)>,
    grants: HashMap<String, PendingGrant>,
    jwks_fetches: u64,
    token_exchanges: u64,
}

struct MockIdp {
    addr: SocketAddr,
    state: Arc<Mutex<MockIdpState>>,
    _shutdown: watch::Sender<bool>,
}

impl MockIdp {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(MockIdpState {
            keys: vec![("key-1".into(), gen_key())],
            grants: HashMap::new(),
            jwks_fetches: 0,
            token_exchanges: 0,
        }));
        let (tx, mut rx) = watch::channel(false);
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = rx.changed() => break,
                    res = listener.accept() => {
                        let Ok((mut stream, _)) = res else { break };
                        let st_c = Arc::clone(&st);
                        tokio::spawn(async move {
                            let mut buf = Vec::new();
                            let mut chunk = [0u8; 4096];
                            let header_end = loop {
                                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    break pos;
                                }
                                let Ok(n) = stream.read(&mut chunk).await else { return };
                                if n == 0 { return; }
                                buf.extend_from_slice(&chunk[..n]);
                            };
                            let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                            let mut lines = head.split("\r\n");
                            let req_line = lines.next().unwrap_or("");
                            let mut parts = req_line.split_whitespace();
                            let method = parts.next().unwrap_or("");
                            let path = parts.next().unwrap_or("");
                            let mut content_len = 0usize;
                            for line in lines {
                                if let Some((k, v)) = line.split_once(':')
                                    && k.trim().eq_ignore_ascii_case("content-length")
                                {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                            let mut body = buf[header_end + 4..].to_vec();
                            while body.len() < content_len {
                                let Ok(n) = stream.read(&mut chunk).await else { return };
                                if n == 0 { break; }
                                body.extend_from_slice(&chunk[..n]);
                            }
                            body.truncate(content_len);

                            let (status, payload) = match (method, path) {
                                ("GET", "/api/auth/jwks") => {
                                    let mut g = st_c.lock().await;
                                    g.jwks_fetches += 1;
                                    let jwks_keys: Vec<Value> = g.keys.iter().map(|(kid, kp)| {
                                        json!({
                                            "kty": "OKP",
                                            "crv": "Ed25519",
                                            "use": "sig",
                                            "alg": "EdDSA",
                                            "kid": kid,
                                            "x": B64.encode(kp.public_key().as_ref()),
                                        })
                                    }).collect();
                                    (200, json!({ "keys": jwks_keys }))
                                }
                                ("POST", "/api/auth/oauth2/token") => {
                                    let form = parse_query(&String::from_utf8_lossy(&body));
                                    let mut g = st_c.lock().await;
                                    g.token_exchanges += 1;
                                    let code = form.get("code").cloned().unwrap_or_default();
                                    if form.get("grant_type").map(String::as_str) != Some("authorization_code") {
                                        (400, json!({ "error": "unsupported_grant_type" }))
                                    } else if let Some(grant) = g.grants.remove(&code) {
                                        let verifier = form.get("code_verifier").cloned().unwrap_or_default();
                                        let expected_challenge = B64.encode(Sha256::digest(verifier.as_bytes()));
                                        let client_ok = form.get("client_id") == Some(&grant.client_id);
                                        let redirect_ok = form.get("redirect_uri") == Some(&grant.redirect_uri);
                                        let pkce_ok = expected_challenge == grant.code_challenge;
                                        if client_ok && redirect_ok && pkce_ok {
                                            (200, json!({
                                                "access_token": "mock-access",
                                                "token_type": "Bearer",
                                                "id_token": grant.id_token,
                                            }))
                                        } else {
                                            (400, json!({ "error": "invalid_grant" }))
                                        }
                                    } else {
                                        (400, json!({ "error": "invalid_grant" }))
                                    }
                                }
                                _ => (404, json!({ "error": "not_found" })),
                            };

                            let bytes = serde_json::to_vec(&payload).unwrap();
                            let resp = format!(
                                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                bytes.len()
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                            let _ = stream.write_all(&bytes).await;
                            let _ = stream.shutdown().await;
                        });
                    }
                }
            }
        });
        Self {
            addr,
            state,
            _shutdown: tx,
        }
    }

    fn issuer(&self) -> String {
        format!("http://{}/api/auth", self.addr)
    }

    async fn issue_code(
        &self,
        code: &str,
        client_id: &str,
        redirect_uri: &str,
        code_challenge: &str,
        claims: Value,
    ) {
        let mut g = self.state.lock().await;
        let (kid, kp) = g.keys.last().unwrap();
        let id_token = sign_jwt(kp, json!({ "alg": "EdDSA", "kid": kid }), claims);
        g.grants.insert(
            code.to_string(),
            PendingGrant {
                client_id: client_id.to_string(),
                redirect_uri: redirect_uri.to_string(),
                code_challenge: code_challenge.to_string(),
                id_token,
            },
        );
    }

    async fn rotate_key(&self, new_kid: &str) {
        let mut g = self.state.lock().await;
        g.keys.push((new_kid.to_string(), gen_key()));
    }

    async fn jwks_fetches(&self) -> u64 {
        self.state.lock().await.jwks_fetches
    }
}

async fn http_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> (u16, String, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let payload = body.unwrap_or("").as_bytes();
    let has_host = headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host"));
    let mut req = format!("{method} {path} HTTP/1.1\r\n");
    if !has_host {
        req.push_str(&format!("Host: {addr}\r\n"));
    }
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !payload.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
    }
    req.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    ));
    s.write_all(req.as_bytes()).await.unwrap();
    if !payload.is_empty() {
        s.write_all(payload).await.unwrap();
    }
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head.to_string(), resp_body.to_string())
}

fn header_value(head: &str, name: &str) -> Option<String> {
    head.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().to_string())
    })
}

fn set_cookie_headers(head: &str) -> Vec<String> {
    head.lines()
        .skip(1)
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("set-cookie")
                .then(|| v.trim().to_string())
        })
        .collect()
}

fn find_set_cookie(head: &str, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    set_cookie_headers(head)
        .into_iter()
        .find(|sc| sc.starts_with(&prefix))
}

fn extract_cookie_pair(head: &str, name: &str) -> Option<String> {
    let sc = find_set_cookie(head, name)?;
    Some(sc.split(';').next()?.trim().to_string())
}

fn base_daemon_cfg(tmp: &TempDirGuard) -> DaemonConfig {
    let ws = tmp.0.join("w");
    let rt = tmp.0.join("r");
    std::fs::create_dir_all(&ws).unwrap();
    let mut cfg = DaemonConfig::from_defaults(rt, ws);
    cfg.alex_dir = tmp.0.join("a");
    cfg.listen_addr = Some("127.0.0.1:0".parse().unwrap());
    cfg.enable_tools = false;
    cfg.oidc = None;
    cfg.owner_token_login_enabled = true;
    cfg
}

async fn start_login_params(addr: SocketAddr) -> (String, HashMap<String, String>, String) {
    let (st, head, _) = http_req(addr, "GET", OIDC_START_PATH, &[], None).await;
    assert_eq!(st, 302, "expected 302 from /start, got head={head}");
    assert_eq!(
        header_value(&head, "Referrer-Policy").as_deref(),
        Some("no-referrer")
    );
    let flow_sc = find_set_cookie(&head, OIDC_FLOW_COOKIE_NAME)
        .expect("expected alex_oidc_flow Set-Cookie on /start");
    assert!(flow_sc.contains("HttpOnly"));
    assert!(flow_sc.contains("SameSite=Lax"));
    assert!(flow_sc.contains(&format!("Path={OIDC_CALLBACK_PATH}")));
    let flow_pair = flow_sc.split(';').next().unwrap().trim().to_string();
    let loc = header_value(&head, "Location").unwrap();
    let (_, q) = loc.split_once('?').unwrap();
    (loc.clone(), parse_query(q), flow_pair)
}

fn assert_flow_cleared(head: &str) {
    let sc = find_set_cookie(head, OIDC_FLOW_COOKIE_NAME)
        .expect("expected alex_oidc_flow clear cookie on /callback");
    assert!(sc.contains("Max-Age=0"), "expected Max-Age=0 in {sc}");
}

#[tokio::test]
async fn start_daemon_fails_fast_on_invalid_oidc_config() {
    let tmp = TempDirGuard::new("oidcfail");

    // Empty allowlists.
    let mut cfg1 = base_daemon_cfg(&tmp);
    cfg1.oidc = Some(OidcConfig {
        issuer: "http://127.0.0.1:9999/api/auth".into(),
        client_id: "alex-local".into(),
        allowed_subs: vec![],
        allowed_emails: vec![],
        public_origin: None,
        owner_claim_enabled: false,
    });
    let (_tx1, rx1) = watch::channel(false);
    assert!(start_daemon(cfg1, rx1).await.is_err());

    // Disabled owner token login without OIDC.
    let mut cfg2 = base_daemon_cfg(&tmp);
    cfg2.owner_token_login_enabled = false;
    let (_tx2, rx2) = watch::channel(false);
    assert!(start_daemon(cfg2, rx2).await.is_err());

    // @id.invalid in allowed_emails rejected.
    let mut cfg3 = base_daemon_cfg(&tmp);
    cfg3.oidc = Some(OidcConfig {
        issuer: "http://127.0.0.1:9999/api/auth".into(),
        client_id: "alex-local".into(),
        allowed_subs: vec!["sub-alice".into()],
        allowed_emails: vec!["fake@id.invalid".into()],
        public_origin: None,
        owner_claim_enabled: false,
    });
    let (_tx3, rx3) = watch::channel(false);
    assert!(start_daemon(cfg3, rx3).await.is_err());

    // Non-loopback listen_addr + OIDC without public_origin rejected.
    let mut cfg4 = base_daemon_cfg(&tmp);
    cfg4.listen_addr = Some("0.0.0.0:0".parse().unwrap());
    cfg4.allow_non_loopback = true;
    cfg4.oidc = Some(OidcConfig {
        issuer: "http://127.0.0.1:9999/api/auth".into(),
        client_id: "alex-local".into(),
        allowed_subs: vec!["sub-alice".into()],
        allowed_emails: vec![],
        public_origin: None,
        owner_claim_enabled: false,
    });
    let (_tx4, rx4) = watch::channel(false);
    assert!(start_daemon(cfg4, rx4).await.is_err());
}

#[tokio::test]
async fn oidc_disabled_reports_methods_and_returns_503() {
    let tmp = TempDirGuard::new("oidcdis");
    let cfg = base_daemon_cfg(&tmp);
    let (tx, rx) = watch::channel(false);
    let h = start_daemon(cfg, rx).await.unwrap();
    let addr = h.listen_addr.unwrap();

    let (st, _, body) = http_req(addr, "GET", "/_alex/auth/methods", &[], None).await;
    assert_eq!(st, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["automagik_id"]["enabled"], false);
    assert_eq!(v["automagik_id"]["claim_pending"], false);
    assert_eq!(v["automagik_id"]["issuer"], DEFAULT_OIDC_ISSUER);
    assert_eq!(v["automagik_id"]["client_id"], DEFAULT_OIDC_CLIENT_ID);
    assert!(v["automagik_id"].get("start_path").is_none());
    assert_eq!(v["owner_token"]["enabled"], true);

    let (st, _, body) = http_req(addr, "GET", OIDC_START_PATH, &[], None).await;
    assert_eq!(st, 503);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["code"], "oidc_disabled");

    // Cross-site methods check refused.
    let (st, _, _) = http_req(
        addr,
        "GET",
        "/_alex/auth/methods",
        &[("Sec-Fetch-Site", "cross-site")],
        None,
    )
    .await;
    assert_eq!(st, 403);

    let _ = tx.send(true);
    h.wait().await;
}

#[tokio::test]
async fn oidc_full_flow_security_and_rotation_e2e() {
    let idp = MockIdp::start().await;
    let issuer = idp.issuer();
    let tmp = TempDirGuard::new("oidce2e");
    let mut cfg = base_daemon_cfg(&tmp);
    cfg.oidc = Some(OidcConfig {
        issuer: issuer.clone(),
        client_id: "alex-local".into(),
        allowed_subs: vec!["sub-alice".into()],
        allowed_emails: vec!["bob@example.com".into()],
        public_origin: None,
        owner_claim_enabled: false,
    });
    cfg.owner_token_login_enabled = false;
    let (tx, rx) = watch::channel(false);
    let h = start_daemon(cfg, rx).await.unwrap();
    let addr = h.listen_addr.unwrap();
    let bearer = format!("Bearer {}", h.token);
    let expected_redirect = format!("http://{addr}{OIDC_CALLBACK_PATH}");

    // 1. /methods reports enabled + owner_token disabled; POST /login returns 403; Bearer still works.
    let (st, _, body) = http_req(addr, "GET", "/_alex/auth/methods", &[], None).await;
    assert_eq!(st, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["automagik_id"]["enabled"], true);
    assert_eq!(v["automagik_id"]["issuer"], issuer);
    assert_eq!(v["automagik_id"]["client_id"], "alex-local");
    assert_eq!(v["automagik_id"]["start_path"], OIDC_START_PATH);
    assert_eq!(v["owner_token"]["enabled"], false);

    let login_body = json!({ "token": h.token }).to_string();
    let (st, _, _) = http_req(addr, "POST", "/_alex/auth/login", &[], Some(&login_body)).await;
    assert_eq!(st, 403);

    let (st, _, body) = http_req(
        addr,
        "GET",
        "/_alex/auth/session",
        &[("Authorization", &bearer)],
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["auth_method"], "bearer");

    // Cross-site /start refused.
    let (st, _, _) = http_req(
        addr,
        "GET",
        OIDC_START_PATH,
        &[("Sec-Fetch-Site", "cross-site")],
        None,
    )
    .await;
    assert_eq!(st, 403);

    // 2. Accept: application/json returns 200 with authorize_url; arbitrary redirect_uri query param ignored.
    let (st, head, body) = http_req(
        addr,
        "GET",
        &format!("{OIDC_START_PATH}?redirect_uri=https://evil.test/cb&next=//evil.test"),
        &[("Accept", "application/json")],
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        header_value(&head, "Referrer-Policy").as_deref(),
        Some("no-referrer")
    );
    assert!(find_set_cookie(&head, OIDC_FLOW_COOKIE_NAME).is_some());
    let auth_url = serde_json::from_str::<Value>(&body).unwrap()["authorize_url"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(auth_url.starts_with(&format!("{issuer}/oauth2/authorize?")));
    let q_json = parse_query(auth_url.split_once('?').unwrap().1);
    assert_eq!(q_json["redirect_uri"], expected_redirect);
    assert_eq!(q_json["code_challenge_method"], "S256");
    assert_eq!(q_json["response_type"], "code");
    assert_eq!(q_json["scope"], "openid profile email");

    // 2a. Strict loopback Host validation when public_origin is None:
    // - non-loopback Host rejected
    // - mismatched loopback port rejected
    // - X-Forwarded-Proto: https ignored for redirect_uri scheme
    let (st, _, body) = http_req(
        addr,
        "GET",
        OIDC_START_PATH,
        &[("Host", "evil.example.test"), ("Accept", "application/json")],
        None,
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["code"], "invalid_origin");

    let bad_port_host = format!("127.0.0.1:{}", addr.port().wrapping_add(1).max(1));
    let (st, _, body) = http_req(
        addr,
        "GET",
        OIDC_START_PATH,
        &[("Host", &bad_port_host), ("Accept", "application/json")],
        None,
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["code"], "invalid_origin");

    let (st, _, body) = http_req(
        addr,
        "GET",
        OIDC_START_PATH,
        &[("X-Forwarded-Proto", "https"), ("Accept", "application/json")],
        None,
    )
    .await;
    assert_eq!(st, 200);
    let xfp_url = serde_json::from_str::<Value>(&body).unwrap()["authorize_url"]
        .as_str()
        .unwrap()
        .to_string();
    let xfp_q = parse_query(xfp_url.split_once('?').unwrap().1);
    assert_eq!(xfp_q["redirect_uri"], expected_redirect);

    // 2b. Happy path: 302 start -> callback (even with Sec-Fetch-Site: cross-site from IdP) -> cookie -> /session & /me.
    let (_, q1, flow1) = start_login_params(addr).await;
    assert_eq!(q1["redirect_uri"], expected_redirect);
    let now = now_secs();
    idp.issue_code(
        "code-alice-1",
        "alex-local",
        &expected_redirect,
        &q1["code_challenge"],
        json!({
            "iss": issuer,
            "aud": "alex-local",
            "nonce": q1["nonce"],
            "exp": now + 300,
            "sub": "sub-alice",
            "name": "Alice Owner",
        }),
    )
    .await;
    let cb1 = format!(
        "{OIDC_CALLBACK_PATH}?code=code-alice-1&state={}&iss={}",
        q1["state"],
        pct_encode(&issuer)
    );
    let (st, head, _) = http_req(
        addr,
        "GET",
        &cb1,
        &[("Sec-Fetch-Site", "cross-site"), ("Cookie", &flow1)],
        None,
    )
    .await;
    assert_eq!(st, 302);
    assert_eq!(header_value(&head, "Location").as_deref(), Some("/"));
    assert_eq!(
        header_value(&head, "Referrer-Policy").as_deref(),
        Some("no-referrer")
    );
    assert_flow_cleared(&head);
    let set_cookie = find_set_cookie(&head, "alex_session").unwrap();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Lax"));
    assert!(!set_cookie.contains("Secure"));
    let cookie1 = extract_cookie_pair(&head, "alex_session").unwrap();

    let (st, _, body) = http_req(
        addr,
        "GET",
        "/_alex/auth/session",
        &[("Cookie", &cookie1)],
        None,
    )
    .await;
    assert_eq!(st, 200);
    let sess: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(sess["authenticated"], true);
    assert_eq!(sess["auth_method"], "cookie");

    let (st, _, body) = http_req(
        addr,
        "GET",
        "/_alex/auth/me",
        &[("Cookie", &cookie1)],
        None,
    )
    .await;
    assert_eq!(st, 200);
    let me: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(me["role"], "owner");
    assert_eq!(me["display_name"], "Alice Owner");

    // 4. Replay rejection.
    let (st, head, _) = http_req(addr, "GET", &cb1, &[("Cookie", &flow1)], None).await;
    assert_eq!(st, 302);
    assert_eq!(
        header_value(&head, "Location").as_deref(),
        Some("/?auth_error=invalid_state")
    );
    assert!(find_set_cookie(&head, "alex_session").is_none());
    assert_flow_cleared(&head);

    // 4b. Login CSRF: missing and mismatched alex_oidc_flow cookie rejected, flow cleared, state consumed.
    let (_, q_csrf1, flow_csrf1) = start_login_params(addr).await;
    let (st, head, body) = http_req(
        addr,
        "GET",
        &format!("{OIDC_CALLBACK_PATH}?code=ignored&state={}", q_csrf1["state"]),
        &[("Accept", "application/json")],
        None,
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["code"], "invalid_state");
    assert!(find_set_cookie(&head, "alex_session").is_none());
    assert_flow_cleared(&head);
    // Even with the real flow cookie afterwards, the state was already consumed.
    let (st, head, body) = http_req(
        addr,
        "GET",
        &format!("{OIDC_CALLBACK_PATH}?code=ignored&state={}", q_csrf1["state"]),
        &[("Accept", "application/json"), ("Cookie", &flow_csrf1)],
        None,
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["code"], "invalid_state");
    assert!(find_set_cookie(&head, "alex_session").is_none());

    let (_, q_csrf2, _) = start_login_params(addr).await;
    let (st, head, body) = http_req(
        addr,
        "GET",
        &format!("{OIDC_CALLBACK_PATH}?code=ignored&state={}", q_csrf2["state"]),
        &[
            ("Accept", "application/json"),
            ("Cookie", &format!("{OIDC_FLOW_COOKIE_NAME}=wrong-value")),
        ],
        None,
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["code"], "invalid_state");
    assert!(find_set_cookie(&head, "alex_session").is_none());
    assert_flow_cleared(&head);

    // 3. Bad state rejection.
    let (st, head, body) = http_req(
        addr,
        "GET",
        &format!("{OIDC_CALLBACK_PATH}?code=abc&state=does-not-exist"),
        &[("Accept", "application/json")],
        None,
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["code"], "invalid_state");
    assert!(find_set_cookie(&head, "alex_session").is_none());
    assert_flow_cleared(&head);

    // 5. Bad nonce rejection.
    let (_, q_nonce, flow_nonce) = start_login_params(addr).await;
    idp.issue_code(
        "code-bad-nonce",
        "alex-local",
        &expected_redirect,
        &q_nonce["code_challenge"],
        json!({
            "iss": issuer,
            "aud": "alex-local",
            "nonce": "wrong-nonce",
            "exp": now + 300,
            "sub": "sub-alice",
        }),
    )
    .await;
    let (st, head, body) = http_req(
        addr,
        "GET",
        &format!("{OIDC_CALLBACK_PATH}?code=code-bad-nonce&state={}", q_nonce["state"]),
        &[("Accept", "application/json"), ("Cookie", &flow_nonce)],
        None,
    )
    .await;
    assert_eq!(st, 401);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["code"], "invalid_token");
    assert!(find_set_cookie(&head, "alex_session").is_none());
    assert_flow_cleared(&head);

    // 6. Wrong aud rejection.
    let (_, q_aud, flow_aud) = start_login_params(addr).await;
    idp.issue_code(
        "code-bad-aud",
        "alex-local",
        &expected_redirect,
        &q_aud["code_challenge"],
        json!({
            "iss": issuer,
            "aud": "other-client",
            "nonce": q_aud["nonce"],
            "exp": now + 300,
            "sub": "sub-alice",
        }),
    )
    .await;
    let (st, head, body) = http_req(
        addr,
        "GET",
        &format!("{OIDC_CALLBACK_PATH}?code=code-bad-aud&state={}", q_aud["state"]),
        &[("Accept", "application/json"), ("Cookie", &flow_aud)],
        None,
    )
    .await;
    assert_eq!(st, 401);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["code"], "invalid_token");
    assert!(find_set_cookie(&head, "alex_session").is_none());

    // 7a. Wrong iss in callback query (RFC 9207), even when paired with error=.
    let (_, q_iss_q, flow_iss_q) = start_login_params(addr).await;
    let (st, head, body) = http_req(
        addr,
        "GET",
        &format!(
            "{OIDC_CALLBACK_PATH}?error=access_denied&state={}&iss=https%3A%2F%2Fevil.test",
            q_iss_q["state"]
        ),
        &[("Accept", "application/json"), ("Cookie", &flow_iss_q)],
        None,
    )
    .await;
    assert_eq!(st, 401);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["code"], "invalid_token");
    assert!(find_set_cookie(&head, "alex_session").is_none());

    // 7b. Wrong iss in ID token claim.
    let (_, q_iss_t, flow_iss_t) = start_login_params(addr).await;
    idp.issue_code(
        "code-bad-iss",
        "alex-local",
        &expected_redirect,
        &q_iss_t["code_challenge"],
        json!({
            "iss": "https://evil.test/api/auth",
            "aud": "alex-local",
            "nonce": q_iss_t["nonce"],
            "exp": now + 300,
            "sub": "sub-alice",
        }),
    )
    .await;
    let (st, head, body) = http_req(
        addr,
        "GET",
        &format!("{OIDC_CALLBACK_PATH}?code=code-bad-iss&state={}", q_iss_t["state"]),
        &[("Accept", "application/json"), ("Cookie", &flow_iss_t)],
        None,
    )
    .await;
    assert_eq!(st, 401);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["code"], "invalid_token");
    assert!(find_set_cookie(&head, "alex_session").is_none());

    // 8. Unapproved subject -> 403 unauthorized_owner (and no alex_session).
    let (_, q_unauth, flow_unauth) = start_login_params(addr).await;
    idp.issue_code(
        "code-mallory",
        "alex-local",
        &expected_redirect,
        &q_unauth["code_challenge"],
        json!({
            "iss": issuer,
            "aud": "alex-local",
            "nonce": q_unauth["nonce"],
            "exp": now + 300,
            "sub": "sub-mallory",
            "name": "Mallory",
        }),
    )
    .await;
    let (st, head, body) = http_req(
        addr,
        "GET",
        &format!("{OIDC_CALLBACK_PATH}?code=code-mallory&state={}", q_unauth["state"]),
        &[("Accept", "application/json"), ("Cookie", &flow_unauth)],
        None,
    )
    .await;
    assert_eq!(st, 403);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["code"],
        "unauthorized_owner"
    );
    assert!(find_set_cookie(&head, "alex_session").is_none());

    // 11a. Unverified email rejected.
    let (_, q_unver, flow_unver) = start_login_params(addr).await;
    idp.issue_code(
        "code-bob-unver",
        "alex-local",
        &expected_redirect,
        &q_unver["code_challenge"],
        json!({
            "iss": issuer,
            "aud": "alex-local",
            "nonce": q_unver["nonce"],
            "exp": now + 300,
            "sub": "sub-bob",
            "email": "bob@example.com",
            "email_verified": false,
        }),
    )
    .await;
    let (st, head, body) = http_req(
        addr,
        "GET",
        &format!("{OIDC_CALLBACK_PATH}?code=code-bob-unver&state={}", q_unver["state"]),
        &[("Accept", "application/json"), ("Cookie", &flow_unver)],
        None,
    )
    .await;
    assert_eq!(st, 403);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["code"],
        "unauthorized_owner"
    );
    assert!(find_set_cookie(&head, "alex_session").is_none());

    // 11b. @id.invalid email rejected even when email_verified is true.
    let (_, q_inv, flow_inv) = start_login_params(addr).await;
    idp.issue_code(
        "code-fake-inv",
        "alex-local",
        &expected_redirect,
        &q_inv["code_challenge"],
        json!({
            "iss": issuer,
            "aud": "alex-local",
            "nonce": q_inv["nonce"],
            "exp": now + 300,
            "sub": "sub-fake",
            "email": "fake@id.invalid",
            "email_verified": true,
        }),
    )
    .await;
    let (st, head, body) = http_req(
        addr,
        "GET",
        &format!("{OIDC_CALLBACK_PATH}?code=code-fake-inv&state={}", q_inv["state"]),
        &[("Accept", "application/json"), ("Cookie", &flow_inv)],
        None,
    )
    .await;
    assert_eq!(st, 403);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["code"],
        "unauthorized_owner"
    );
    assert!(find_set_cookie(&head, "alex_session").is_none());

    // 10 & 11c & 2c. Key rotation triggers JWKS refresh, verified allowed email succeeds,
    // and re-login revokes the previous session cookie (session fixation prevention).
    let fetches_before = idp.jwks_fetches().await;
    idp.rotate_key("key-2").await;
    let (_, q_rot, flow_rot) = start_login_params(addr).await;
    idp.issue_code(
        "code-bob-rot",
        "alex-local",
        &expected_redirect,
        &q_rot["code_challenge"],
        json!({
            "iss": issuer,
            "aud": "alex-local",
            "nonce": q_rot["nonce"],
            "exp": now + 300,
            "sub": "sub-bob",
            "email": "BOB@Example.com",
            "email_verified": true,
        }),
    )
    .await;
    let both_cookies = format!("{cookie1}; {flow_rot}");
    let (st, head, _) = http_req(
        addr,
        "GET",
        &format!("{OIDC_CALLBACK_PATH}?code=code-bob-rot&state={}", q_rot["state"]),
        &[("Cookie", &both_cookies)],
        None,
    )
    .await;
    assert_eq!(st, 302);
    assert_eq!(header_value(&head, "Location").as_deref(), Some("/"));
    assert_eq!(idp.jwks_fetches().await, fetches_before + 1);
    assert_flow_cleared(&head);
    let cookie2 = extract_cookie_pair(&head, "alex_session").unwrap();
    assert_ne!(cookie1, cookie2);

    // Old cookie1 MUST be revoked.
    let (st, _, body) = http_req(
        addr,
        "GET",
        "/_alex/auth/session",
        &[("Cookie", &cookie1)],
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["authenticated"], false);

    // New cookie2 is active with owner role and display_name = verified lowercase email.
    let (st, _, body) = http_req(
        addr,
        "GET",
        "/_alex/auth/me",
        &[("Cookie", &cookie2)],
        None,
    )
    .await;
    assert_eq!(st, 200);
    let me2: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(me2["role"], "owner");
    assert_eq!(me2["display_name"], "bob@example.com");

    // 12. Bearer token auth remains intact throughout.
    let (st, _, body) = http_req(
        addr,
        "GET",
        "/_alex/auth/me",
        &[("Authorization", &bearer)],
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["role"], "owner");

    let _ = tx.send(true);
    h.wait().await;
}

#[tokio::test]
async fn oidc_public_origin_overrides_host_and_forces_secure_cookies() {
    let idp = MockIdp::start().await;
    let issuer = idp.issuer();
    let tmp = TempDirGuard::new("oidcorig");
    let mut cfg = base_daemon_cfg(&tmp);
    cfg.oidc = Some(OidcConfig {
        issuer: issuer.clone(),
        client_id: "alex-local".into(),
        allowed_subs: vec!["sub-alice".into()],
        allowed_emails: vec![],
        public_origin: Some("https://alex.example.test/".into()),
        owner_claim_enabled: false,
    });
    let (tx, rx) = watch::channel(false);
    let h = start_daemon(cfg, rx).await.unwrap();
    let addr = h.listen_addr.unwrap();
    let expected_redirect = format!("https://alex.example.test{OIDC_CALLBACK_PATH}");

    // Loopback Host WITHOUT X-Forwarded-Proto still uses public_origin and sets Secure on cookies.
    let (st, head, body) = http_req(
        addr,
        "GET",
        OIDC_START_PATH,
        &[("Accept", "application/json"), ("Host", "127.0.0.1:7700")],
        None,
    )
    .await;
    assert_eq!(st, 200);
    let flow_sc = find_set_cookie(&head, OIDC_FLOW_COOKIE_NAME).unwrap();
    assert!(flow_sc.contains("Secure"), "expected Secure on flow cookie: {flow_sc}");
    let flow_pair = flow_sc.split(';').next().unwrap().trim().to_string();
    let url = serde_json::from_str::<Value>(&body).unwrap()["authorize_url"]
        .as_str()
        .unwrap()
        .to_string();
    let q = parse_query(url.split_once('?').unwrap().1);
    assert_eq!(q["redirect_uri"], expected_redirect);
    assert_eq!(q["scope"], "openid profile");

    idp.issue_code(
        "code-https-1",
        "alex-local",
        &expected_redirect,
        &q["code_challenge"],
        json!({
            "iss": issuer,
            "aud": "alex-local",
            "nonce": q["nonce"],
            "exp": now_secs() + 300,
            "sub": "sub-alice",
        }),
    )
    .await;
    let (st, head, _) = http_req(
        addr,
        "GET",
        &format!("{OIDC_CALLBACK_PATH}?code=code-https-1&state={}", q["state"]),
        &[("Host", "127.0.0.1:7700"), ("Cookie", &flow_pair)],
        None,
    )
    .await;
    assert_eq!(st, 302);
    let sess_sc = find_set_cookie(&head, "alex_session").unwrap();
    assert!(sess_sc.contains("Secure"), "expected Secure on session cookie: {sess_sc}");
    let clear_sc = find_set_cookie(&head, OIDC_FLOW_COOKIE_NAME).unwrap();
    assert!(clear_sc.contains("Secure"), "expected Secure on flow clear cookie: {clear_sc}");
    assert!(clear_sc.contains("Max-Age=0"));

    let _ = tx.send(true);
    h.wait().await;
}

#[tokio::test]
async fn oidc_first_login_owner_claim_and_restart_e2e() {
    let idp = MockIdp::start().await;
    let issuer = idp.issuer();
    let tmp = TempDirGuard::new("oidcclaim");
    let mut cfg = base_daemon_cfg(&tmp);
    let alex_dir = cfg.alex_dir.clone();
    cfg.oidc = Some(OidcConfig {
        issuer: issuer.clone(),
        client_id: "alex-local".into(),
        allowed_subs: vec![],
        allowed_emails: vec![],
        public_origin: None,
        owner_claim_enabled: true,
    });

    let (tx, rx) = watch::channel(false);
    let h = start_daemon(cfg.clone(), rx).await.unwrap();
    let addr = h.listen_addr.unwrap();
    let expected_redirect = format!("http://{addr}{OIDC_CALLBACK_PATH}");
    let owner_path = alex_dir.join("runtime").join("auth").join("oidc_owner.json");
    assert!(!owner_path.exists());

    // (a) Fresh unclaimed instance reports enabled: true, claim_pending: true.
    let (st, _, body) = http_req(addr, "GET", "/_alex/auth/methods", &[], None).await;
    assert_eq!(st, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["automagik_id"]["enabled"], true);
    assert_eq!(v["automagik_id"]["claim_pending"], true);

    // (b) First user completes full OIDC + PKCE + JWKS flow and claims ownership.
    let (_, q1, flow1) = start_login_params(addr).await;
    assert_eq!(q1["scope"], "openid profile");
    let now = now_secs();
    idp.issue_code(
        "code-claim-owner",
        "alex-local",
        &expected_redirect,
        &q1["code_challenge"],
        json!({
            "iss": issuer,
            "aud": "alex-local",
            "nonce": q1["nonce"],
            "exp": now + 300,
            "sub": "sub-owner",
            "name": "Alice Owner",
        }),
    )
    .await;
    let (st, head, _) = http_req(
        addr,
        "GET",
        &format!("{OIDC_CALLBACK_PATH}?code=code-claim-owner&state={}", q1["state"]),
        &[("Cookie", &flow1)],
        None,
    )
    .await;
    assert_eq!(st, 302);
    assert_eq!(header_value(&head, "Location").as_deref(), Some("/"));
    let cookie1 = extract_cookie_pair(&head, "alex_session").expect("expected alex_session");
    assert!(!cookie1.is_empty());

    assert!(owner_path.exists(), "expected oidc_owner.json to be created");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::symlink_metadata(&owner_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "expected oidc_owner.json mode 0600, got {mode:04o}");
    }
    let owner_bytes = std::fs::read(&owner_path).unwrap();
    let rec: Value = serde_json::from_slice(&owner_bytes).unwrap();
    assert_eq!(rec["schema"], OIDC_OWNER_SCHEMA_V1);
    assert_eq!(rec["issuer"], issuer);
    assert_eq!(rec["sub"], "sub-owner");
    assert_eq!(rec["display_name"], "Alice Owner");
    assert!(rec["claimed_at_ms"].as_u64().is_some_and(|ms| ms > 0));
    assert_eq!(rec.as_object().unwrap().len(), 5);

    // Ensure no leftover temp files remain.
    for entry in std::fs::read_dir(owner_path.parent().unwrap()).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(".oidc_owner.tmp."),
            "leftover temp file in runtime/auth: {name}"
        );
    }

    // (c) /methods now reports claim_pending: false.
    let (st, _, body) = http_req(addr, "GET", "/_alex/auth/methods", &[], None).await;
    assert_eq!(st, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["automagik_id"]["claim_pending"], false);

    // (d) Same user re-authenticates -> succeeds.
    let (_, q2, flow2) = start_login_params(addr).await;
    idp.issue_code(
        "code-claim-owner-2",
        "alex-local",
        &expected_redirect,
        &q2["code_challenge"],
        json!({
            "iss": issuer,
            "aud": "alex-local",
            "nonce": q2["nonce"],
            "exp": now + 300,
            "sub": "sub-owner",
            "name": "Alice Owner",
        }),
    )
    .await;
    let (st, head, _) = http_req(
        addr,
        "GET",
        &format!("{OIDC_CALLBACK_PATH}?code=code-claim-owner-2&state={}", q2["state"]),
        &[("Cookie", &flow2)],
        None,
    )
    .await;
    assert_eq!(st, 302);
    assert_eq!(header_value(&head, "Location").as_deref(), Some("/"));
    assert!(find_set_cookie(&head, "alex_session").is_some());

    // (e) Different user -> 403 unauthorized_owner (JSON) and 302 redirect (browser), file unchanged.
    let (_, q3, flow3) = start_login_params(addr).await;
    idp.issue_code(
        "code-intruder-1",
        "alex-local",
        &expected_redirect,
        &q3["code_challenge"],
        json!({
            "iss": issuer,
            "aud": "alex-local",
            "nonce": q3["nonce"],
            "exp": now + 300,
            "sub": "sub-intruder",
            "name": "Intruder",
        }),
    )
    .await;
    let (st, head, body) = http_req(
        addr,
        "GET",
        &format!("{OIDC_CALLBACK_PATH}?code=code-intruder-1&state={}", q3["state"]),
        &[("Accept", "application/json"), ("Cookie", &flow3)],
        None,
    )
    .await;
    assert_eq!(st, 403);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["code"], "unauthorized_owner");
    assert!(find_set_cookie(&head, "alex_session").is_none());
    assert_eq!(std::fs::read(&owner_path).unwrap(), owner_bytes);

    let (_, q4, flow4) = start_login_params(addr).await;
    idp.issue_code(
        "code-intruder-2",
        "alex-local",
        &expected_redirect,
        &q4["code_challenge"],
        json!({
            "iss": issuer,
            "aud": "alex-local",
            "nonce": q4["nonce"],
            "exp": now + 300,
            "sub": "sub-intruder",
        }),
    )
    .await;
    let (st, head, _) = http_req(
        addr,
        "GET",
        &format!("{OIDC_CALLBACK_PATH}?code=code-intruder-2&state={}", q4["state"]),
        &[("Cookie", &flow4)],
        None,
    )
    .await;
    assert_eq!(st, 302);
    assert_eq!(
        header_value(&head, "Location").as_deref(),
        Some("/?auth_error=unauthorized_owner")
    );
    assert!(find_set_cookie(&head, "alex_session").is_none());
    assert_eq!(std::fs::read(&owner_path).unwrap(), owner_bytes);

    // (j) Restart daemon on same alex_dir -> preserves claimed owner.
    let _ = tx.send(true);
    h.wait().await;

    let (tx2, rx2) = watch::channel(false);
    let h2 = start_daemon(cfg, rx2).await.unwrap();
    let addr2 = h2.listen_addr.unwrap();
    let expected_redirect2 = format!("http://{addr2}{OIDC_CALLBACK_PATH}");

    let (st, _, body) = http_req(addr2, "GET", "/_alex/auth/methods", &[], None).await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["automagik_id"]["claim_pending"],
        false
    );

    let (_, qr1, flowr1) = start_login_params(addr2).await;
    idp.issue_code(
        "code-restart-owner",
        "alex-local",
        &expected_redirect2,
        &qr1["code_challenge"],
        json!({
            "iss": issuer,
            "aud": "alex-local",
            "nonce": qr1["nonce"],
            "exp": now_secs() + 300,
            "sub": "sub-owner",
        }),
    )
    .await;
    let (st, head, _) = http_req(
        addr2,
        "GET",
        &format!("{OIDC_CALLBACK_PATH}?code=code-restart-owner&state={}", qr1["state"]),
        &[("Cookie", &flowr1)],
        None,
    )
    .await;
    assert_eq!(st, 302);
    assert_eq!(header_value(&head, "Location").as_deref(), Some("/"));
    assert!(find_set_cookie(&head, "alex_session").is_some());

    let (_, qr2, flowr2) = start_login_params(addr2).await;
    idp.issue_code(
        "code-restart-intruder",
        "alex-local",
        &expected_redirect2,
        &qr2["code_challenge"],
        json!({
            "iss": issuer,
            "aud": "alex-local",
            "nonce": qr2["nonce"],
            "exp": now_secs() + 300,
            "sub": "sub-intruder",
        }),
    )
    .await;
    let (st, head, body) = http_req(
        addr2,
        "GET",
        &format!("{OIDC_CALLBACK_PATH}?code=code-restart-intruder&state={}", qr2["state"]),
        &[("Accept", "application/json"), ("Cookie", &flowr2)],
        None,
    )
    .await;
    assert_eq!(st, 403);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["code"], "unauthorized_owner");
    assert!(find_set_cookie(&head, "alex_session").is_none());

    let _ = tx2.send(true);
    h2.wait().await;
}

#[tokio::test]
async fn oidc_owner_claim_corrupt_and_symlink_fail_closed_e2e() {
    let idp = MockIdp::start().await;
    let issuer = idp.issuer();
    let tmp = TempDirGuard::new("oidccorrupt");
    let mut cfg = base_daemon_cfg(&tmp);
    let alex_dir = cfg.alex_dir.clone();
    cfg.oidc = Some(OidcConfig {
        issuer: issuer.clone(),
        client_id: "alex-local".into(),
        allowed_subs: vec![],
        allowed_emails: vec![],
        public_origin: None,
        owner_claim_enabled: true,
    });
    let (tx, rx) = watch::channel(false);
    let h = start_daemon(cfg, rx).await.unwrap();
    let addr = h.listen_addr.unwrap();
    let expected_redirect = format!("http://{addr}{OIDC_CALLBACK_PATH}");
    let auth_dir = alex_dir.join("runtime").join("auth");
    std::fs::create_dir_all(&auth_dir).unwrap();
    let owner_path = auth_dir.join("oidc_owner.json");

    // 1. Invalid JSON.
    let bad_json = b"{not valid json";
    std::fs::write(&owner_path, bad_json).unwrap();
    let (st, _, body) = http_req(addr, "GET", "/_alex/auth/methods", &[], None).await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["automagik_id"]["claim_pending"],
        false
    );
    let (_, q1, flow1) = start_login_params(addr).await;
    idp.issue_code(
        "code-corrupt-1",
        "alex-local",
        &expected_redirect,
        &q1["code_challenge"],
        json!({
            "iss": issuer,
            "aud": "alex-local",
            "nonce": q1["nonce"],
            "exp": now_secs() + 300,
            "sub": "sub-owner",
        }),
    )
    .await;
    let (st, head, body) = http_req(
        addr,
        "GET",
        &format!("{OIDC_CALLBACK_PATH}?code=code-corrupt-1&state={}", q1["state"]),
        &[("Accept", "application/json"), ("Cookie", &flow1)],
        None,
    )
    .await;
    assert_eq!(st, 500);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["code"], "oidc_error");
    assert!(find_set_cookie(&head, "alex_session").is_none());
    assert_eq!(std::fs::read(&owner_path).unwrap(), bad_json);

    // 2. Wrong schema.
    let bad_schema = serde_json::to_vec(&json!({
        "schema": "alex.oidc_owner.v99",
        "issuer": issuer,
        "sub": "sub-owner",
        "display_name": "Alice",
        "claimed_at_ms": 1234567890u64,
    }))
    .unwrap();
    std::fs::write(&owner_path, &bad_schema).unwrap();
    let (st, _, body) = http_req(addr, "GET", "/_alex/auth/methods", &[], None).await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["automagik_id"]["claim_pending"],
        false
    );
    let (_, q2, flow2) = start_login_params(addr).await;
    idp.issue_code(
        "code-corrupt-2",
        "alex-local",
        &expected_redirect,
        &q2["code_challenge"],
        json!({
            "iss": issuer,
            "aud": "alex-local",
            "nonce": q2["nonce"],
            "exp": now_secs() + 300,
            "sub": "sub-owner",
        }),
    )
    .await;
    let (st, head, _) = http_req(
        addr,
        "GET",
        &format!("{OIDC_CALLBACK_PATH}?code=code-corrupt-2&state={}", q2["state"]),
        &[("Accept", "application/json"), ("Cookie", &flow2)],
        None,
    )
    .await;
    assert_eq!(st, 500);
    assert!(find_set_cookie(&head, "alex_session").is_none());
    assert_eq!(std::fs::read(&owner_path).unwrap(), bad_schema);

    // 3. Symlink to external file containing valid JSON.
    #[cfg(unix)]
    {
        let external = tmp.0.join("external_owner.json");
        let valid_external = serde_json::to_vec(&json!({
            "schema": OIDC_OWNER_SCHEMA_V1,
            "issuer": issuer,
            "sub": "sub-owner",
            "display_name": "Alice",
            "claimed_at_ms": 1234567890u64,
        }))
        .unwrap();
        std::fs::write(&external, &valid_external).unwrap();
        std::fs::remove_file(&owner_path).unwrap();
        std::os::unix::fs::symlink(&external, &owner_path).unwrap();

        let (st, _, body) = http_req(addr, "GET", "/_alex/auth/methods", &[], None).await;
        assert_eq!(st, 200);
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap()["automagik_id"]["claim_pending"],
            false
        );
        let (_, q3, flow3) = start_login_params(addr).await;
        idp.issue_code(
            "code-corrupt-3",
            "alex-local",
            &expected_redirect,
            &q3["code_challenge"],
            json!({
                "iss": issuer,
                "aud": "alex-local",
                "nonce": q3["nonce"],
                "exp": now_secs() + 300,
                "sub": "sub-owner",
            }),
        )
        .await;
        let (st, head, _) = http_req(
            addr,
            "GET",
            &format!("{OIDC_CALLBACK_PATH}?code=code-corrupt-3&state={}", q3["state"]),
            &[("Accept", "application/json"), ("Cookie", &flow3)],
            None,
        )
        .await;
        assert_eq!(st, 500);
        assert!(find_set_cookie(&head, "alex_session").is_none());
        assert!(std::fs::symlink_metadata(&owner_path).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read(&external).unwrap(), valid_external);
    }

    let _ = tx.send(true);
    h.wait().await;
}

#[tokio::test]
async fn oidc_owner_claim_concurrent_race_e2e() {
    const N: usize = 8;
    let idp = MockIdp::start().await;
    let issuer = idp.issuer();
    let tmp = TempDirGuard::new("oidcrace");
    let mut cfg = base_daemon_cfg(&tmp);
    let alex_dir = cfg.alex_dir.clone();
    cfg.oidc = Some(OidcConfig {
        issuer: issuer.clone(),
        client_id: "alex-local".into(),
        allowed_subs: vec![],
        allowed_emails: vec![],
        public_origin: None,
        owner_claim_enabled: true,
    });
    let (tx, rx) = watch::channel(false);
    let h = start_daemon(cfg, rx).await.unwrap();
    let addr = h.listen_addr.unwrap();
    let expected_redirect = format!("http://{addr}{OIDC_CALLBACK_PATH}");

    let mut prepared = Vec::with_capacity(N);
    let now = now_secs();
    for i in 0..N {
        let sub = format!("sub-racer-{i}");
        let code = format!("code-racer-{i}");
        let (_, q, flow) = start_login_params(addr).await;
        idp.issue_code(
            &code,
            "alex-local",
            &expected_redirect,
            &q["code_challenge"],
            json!({
                "iss": issuer,
                "aud": "alex-local",
                "nonce": q["nonce"],
                "exp": now + 300,
                "sub": sub,
                "name": format!("Racer {i}"),
            }),
        )
        .await;
        prepared.push((sub, code, q["state"].clone(), flow));
    }

    let barrier = Arc::new(tokio::sync::Barrier::new(N));
    let mut join_set = tokio::task::JoinSet::new();
    for (sub, code, state, flow) in prepared {
        let b = Arc::clone(&barrier);
        join_set.spawn(async move {
            b.wait().await;
            let (st, head, body) = http_req(
                addr,
                "GET",
                &format!("{OIDC_CALLBACK_PATH}?code={code}&state={state}"),
                &[("Accept", "application/json"), ("Cookie", &flow)],
                None,
            )
            .await;
            (sub, st, head, body)
        });
    }

    let mut winners = Vec::new();
    let mut losers = 0usize;
    while let Some(res) = join_set.join_next().await {
        let (sub, st, head, body) = res.unwrap();
        if st == 302 {
            assert_eq!(header_value(&head, "Location").as_deref(), Some("/"));
            assert!(
                find_set_cookie(&head, "alex_session").is_some(),
                "winner {sub} missing alex_session"
            );
            winners.push(sub);
        } else {
            assert_eq!(st, 403, "unexpected status for loser {sub}: {st} body={body}");
            assert_eq!(
                serde_json::from_str::<Value>(&body).unwrap()["code"],
                "unauthorized_owner"
            );
            assert!(find_set_cookie(&head, "alex_session").is_none());
            losers += 1;
        }
    }

    assert_eq!(winners.len(), 1, "expected exactly 1 winner, got {winners:?}");
    assert_eq!(losers, N - 1);

    let owner_path = alex_dir.join("runtime").join("auth").join("oidc_owner.json");
    let rec: Value = serde_json::from_slice(&std::fs::read(&owner_path).unwrap()).unwrap();
    assert_eq!(rec["sub"], winners[0]);

    let (st, _, body) = http_req(addr, "GET", "/_alex/auth/methods", &[], None).await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["automagik_id"]["claim_pending"],
        false
    );

    let _ = tx.send(true);
    h.wait().await;
}

#[tokio::test]
async fn oidc_owner_claim_static_allowlist_override_e2e() {
    let idp = MockIdp::start().await;
    let issuer = idp.issuer();
    let tmp = TempDirGuard::new("oidcstatic");
    let mut cfg = base_daemon_cfg(&tmp);
    let alex_dir = cfg.alex_dir.clone();
    cfg.oidc = Some(OidcConfig {
        issuer: issuer.clone(),
        client_id: "alex-local".into(),
        allowed_subs: vec!["sub-static".into()],
        allowed_emails: vec![],
        public_origin: None,
        owner_claim_enabled: true,
    });
    let (tx, rx) = watch::channel(false);
    let h = start_daemon(cfg, rx).await.unwrap();
    let addr = h.listen_addr.unwrap();
    let expected_redirect = format!("http://{addr}{OIDC_CALLBACK_PATH}");
    let owner_path = alex_dir.join("runtime").join("auth").join("oidc_owner.json");

    let (st, _, body) = http_req(addr, "GET", "/_alex/auth/methods", &[], None).await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["automagik_id"]["claim_pending"],
        false
    );

    // Allowed static user succeeds and does NOT create oidc_owner.json.
    let (_, q1, flow1) = start_login_params(addr).await;
    idp.issue_code(
        "code-static-ok",
        "alex-local",
        &expected_redirect,
        &q1["code_challenge"],
        json!({
            "iss": issuer,
            "aud": "alex-local",
            "nonce": q1["nonce"],
            "exp": now_secs() + 300,
            "sub": "sub-static",
        }),
    )
    .await;
    let (st, head, _) = http_req(
        addr,
        "GET",
        &format!("{OIDC_CALLBACK_PATH}?code=code-static-ok&state={}", q1["state"]),
        &[("Cookie", &flow1)],
        None,
    )
    .await;
    assert_eq!(st, 302);
    assert!(find_set_cookie(&head, "alex_session").is_some());
    assert!(!owner_path.exists());

    // Other user rejected with 403.
    let (_, q2, flow2) = start_login_params(addr).await;
    idp.issue_code(
        "code-static-no",
        "alex-local",
        &expected_redirect,
        &q2["code_challenge"],
        json!({
            "iss": issuer,
            "aud": "alex-local",
            "nonce": q2["nonce"],
            "exp": now_secs() + 300,
            "sub": "sub-other",
        }),
    )
    .await;
    let (st, head, body) = http_req(
        addr,
        "GET",
        &format!("{OIDC_CALLBACK_PATH}?code=code-static-no&state={}", q2["state"]),
        &[("Accept", "application/json"), ("Cookie", &flow2)],
        None,
    )
    .await;
    assert_eq!(st, 403);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["code"], "unauthorized_owner");
    assert!(find_set_cookie(&head, "alex_session").is_none());
    assert!(!owner_path.exists());

    let _ = tx.send(true);
    h.wait().await;
}

#[tokio::test]
async fn oidc_non_loopback_with_localhost_subdomain_public_origin_e2e() {
    let tmp = TempDirGuard::new("oidcnonlb");
    let tok_path = tmp.0.join("owner.token");
    std::fs::write(&tok_path, "0123456789abcdef0123456789abcdef\n").unwrap();

    // Without public_origin -> rejected.
    let mut cfg_no_orig = base_daemon_cfg(&tmp);
    cfg_no_orig.listen_addr = Some("0.0.0.0:0".parse().unwrap());
    cfg_no_orig.allow_non_loopback = true;
    cfg_no_orig.token_file = tok_path.clone();
    cfg_no_orig.oidc = Some(OidcConfig {
        issuer: "http://127.0.0.1:9999/api/auth".into(),
        client_id: "alex-local".into(),
        allowed_subs: vec![],
        allowed_emails: vec![],
        public_origin: None,
        owner_claim_enabled: true,
    });
    let (_tx0, rx0) = watch::channel(false);
    assert!(start_daemon(cfg_no_orig, rx0).await.is_err());

    // With http://alex-hands.localhost:18088 -> accepted and treats host as loopback.
    let mut cfg_ok = base_daemon_cfg(&tmp);
    cfg_ok.listen_addr = Some("0.0.0.0:0".parse().unwrap());
    cfg_ok.allow_non_loopback = true;
    cfg_ok.token_file = tok_path;
    cfg_ok.oidc = Some(OidcConfig {
        issuer: "http://127.0.0.1:9999/api/auth".into(),
        client_id: "alex-local".into(),
        allowed_subs: vec![],
        allowed_emails: vec![],
        public_origin: Some("http://alex-hands.localhost:18088".into()),
        owner_claim_enabled: true,
    });
    let (tx, rx) = watch::channel(false);
    let h = start_daemon(cfg_ok, rx).await.unwrap();
    let bound_port = h.listen_addr.unwrap().port();
    let connect_addr: SocketAddr = format!("127.0.0.1:{bound_port}").parse().unwrap();

    let (st, head, body) = http_req(
        connect_addr,
        "GET",
        OIDC_START_PATH,
        &[
            ("Accept", "application/json"),
            ("Host", "alex-hands.localhost:18088"),
        ],
        None,
    )
    .await;
    assert_eq!(st, 200);
    let flow_sc = find_set_cookie(&head, OIDC_FLOW_COOKIE_NAME).unwrap();
    assert!(
        !flow_sc.contains("Secure"),
        "expected non-Secure cookie on http://alex-hands.localhost:18088, got {flow_sc}"
    );
    let auth_url = serde_json::from_str::<Value>(&body).unwrap()["authorize_url"]
        .as_str()
        .unwrap()
        .to_string();
    let q = parse_query(auth_url.split_once('?').unwrap().1);
    assert_eq!(
        q["redirect_uri"],
        format!("http://alex-hands.localhost:18088{OIDC_CALLBACK_PATH}")
    );

    let _ = tx.send(true);
    h.wait().await;
}

#[tokio::test]
async fn oidc_pending_login_persists_across_oidc_client_instances_single_use() {
    let tmp = TempDirGuard::new("oidcpend");
    let alex_dir = tmp.0.join("alex");
    std::fs::create_dir_all(&alex_dir).unwrap();

    let cfg = OidcConfig {
        issuer: "https://id.automagik.si/api/auth".into(),
        client_id: "alex-local".into(),
        allowed_subs: vec!["sub-owner".into()],
        allowed_emails: vec![],
        public_origin: Some("https://alex.example.test".into()),
        owner_claim_enabled: false,
    };
    let redirect_uri = format!("https://alex.example.test{OIDC_CALLBACK_PATH}");

    // Instance #1 starts a login and writes <alex_dir>/runtime/auth/oidc_pending.json (0600).
    let client1 = OidcClient::new_with_alex_dir(cfg.clone(), Some(alex_dir.clone())).unwrap();
    let started = client1.begin_login(redirect_uri.clone()).await.unwrap();
    let (_, raw_q) = started.authorize_url.split_once('?').unwrap();
    let params = parse_query(raw_q);
    let state = params["state"].clone();
    let nonce = params["nonce"].clone();
    let code_challenge = params["code_challenge"].clone();

    let pending_path = alex_dir
        .join("runtime")
        .join("auth")
        .join(OIDC_PENDING_FILE_NAME);
    assert!(pending_path.exists(), "expected persisted oidc_pending.json");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::symlink_metadata(&pending_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "expected 0600 on oidc_pending.json, got {mode:04o}");
    }
    drop(client1);

    // Brand-new Instance #2 pointing at the same alex_dir verifies & consumes the PendingLogin.
    let client2 = OidcClient::new_with_alex_dir(cfg.clone(), Some(alex_dir.clone())).unwrap();
    let consumed = client2
        .consume_state(&state)
        .await
        .expect("fresh OidcClient must load & consume persisted PendingLogin");
    assert_eq!(consumed.state, state);
    assert_eq!(consumed.nonce, nonce);
    assert_eq!(consumed.flow_binding, started.flow_binding);
    assert_eq!(consumed.redirect_uri, redirect_uri);
    assert_eq!(
        B64.encode(Sha256::digest(consumed.code_verifier.as_bytes())),
        code_challenge
    );

    // Single-use: replay on instance #2 and fresh instance #3 fails.
    assert!(client2.consume_state(&state).await.is_none());
    let client3 = OidcClient::new_with_alex_dir(cfg, Some(alex_dir)).unwrap();
    assert!(client3.consume_state(&state).await.is_none());
    let persisted_after = std::fs::read_to_string(&pending_path).unwrap();
    assert!(
        !persisted_after.contains(&state),
        "consumed state must be removed from oidc_pending.json"
    );
    assert!(
        !persisted_after.contains(&consumed.code_verifier),
        "consumed code_verifier must be removed from oidc_pending.json"
    );
}

#[tokio::test]
async fn oidc_pending_login_and_owner_session_survive_firecracker_restart_e2e() {
    let idp = MockIdp::start().await;
    let issuer = idp.issuer();
    let tmp = TempDirGuard::new("oidcrestart");
    let public_origin = "https://alex.example.test";
    let expected_redirect = format!("{public_origin}{OIDC_CALLBACK_PATH}");

    let mut cfg = base_daemon_cfg(&tmp);
    let alex_dir = cfg.alex_dir.clone();
    cfg.oidc = Some(OidcConfig {
        issuer: issuer.clone(),
        client_id: "alex-local".into(),
        allowed_subs: vec![],
        allowed_emails: vec![],
        public_origin: Some(public_origin.into()),
        owner_claim_enabled: true,
    });
    cfg.owner_token_login_enabled = false;

    let key_path = alex_dir
        .join("runtime")
        .join("auth")
        .join(WEB_SESSION_KEY_FILE_NAME);
    let pending_path = alex_dir
        .join("runtime")
        .join("auth")
        .join(OIDC_PENDING_FILE_NAME);

    // 1. Daemon #1 starts: web_session.key is created (32 bytes, 0600).
    let (tx1, rx1) = watch::channel(false);
    let h1 = start_daemon(cfg.clone(), rx1).await.unwrap();
    let addr1 = h1.listen_addr.unwrap();

    assert!(key_path.exists(), "expected web_session.key on daemon start");
    let key_bytes_1 = std::fs::read(&key_path).unwrap();
    assert_eq!(key_bytes_1.len(), WEB_SESSION_KEY_BYTES);
    let key_b64 = B64.encode(&key_bytes_1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::symlink_metadata(&key_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "expected 0600 on web_session.key, got {mode:04o}");
    }

    // 2. Browser initiates OIDC login on Daemon #1 (/start).
    let (st, head, _) = http_req(
        addr1,
        "GET",
        OIDC_START_PATH,
        &[("Host", "alex.example.test")],
        None,
    )
    .await;
    assert_eq!(st, 302, "expected 302 from /start, got head={head}");
    let flow_sc = find_set_cookie(&head, OIDC_FLOW_COOKIE_NAME)
        .expect("expected alex_oidc_flow Set-Cookie");
    assert!(flow_sc.contains("Secure"));
    let flow_cookie = flow_sc.split(';').next().unwrap().trim().to_string();
    let loc = header_value(&head, "Location").unwrap();
    let q = parse_query(loc.split_once('?').unwrap().1);
    assert_eq!(q["redirect_uri"], expected_redirect);

    assert!(pending_path.exists(), "expected oidc_pending.json after /start");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::symlink_metadata(&pending_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "expected 0600 on oidc_pending.json, got {mode:04o}");
    }
    let pending_raw_before = std::fs::read_to_string(&pending_path).unwrap();
    let pending_json: Value = serde_json::from_str(&pending_raw_before).unwrap();
    let code_verifier = pending_json["entries"][0]["code_verifier"]
        .as_str()
        .unwrap()
        .to_string();

    // 3. Simulate Firecracker APP_IDLE=30s scale-to-zero mid-login: shut down Daemon #1!
    let _ = tx1.send(true);
    h1.wait().await;

    idp.issue_code(
        "code-after-scale-to-zero",
        "alex-local",
        &expected_redirect,
        &q["code_challenge"],
        json!({
            "iss": issuer,
            "aud": "alex-local",
            "nonce": q["nonce"],
            "exp": now_secs() + 300,
            "sub": "sub-owner-restart",
            "name": "Restart Owner",
        }),
    )
    .await;

    // 4. Fresh Daemon #2 wakes on callback pointing at the SAME alex_dir.
    let (tx2, rx2) = watch::channel(false);
    let h2 = start_daemon(cfg.clone(), rx2).await.unwrap();
    let addr2 = h2.listen_addr.unwrap();
    assert_eq!(
        std::fs::read(&key_path).unwrap(),
        key_bytes_1,
        "web_session.key must be reused across restart"
    );

    let cb_path = format!(
        "{OIDC_CALLBACK_PATH}?code=code-after-scale-to-zero&state={}&iss={}",
        q["state"],
        pct_encode(&issuer)
    );
    let (st, head, _) = http_req(
        addr2,
        "GET",
        &cb_path,
        &[
            ("Host", "alex.example.test"),
            ("Sec-Fetch-Site", "cross-site"),
            ("Cookie", &flow_cookie),
        ],
        None,
    )
    .await;
    assert_eq!(
        st, 302,
        "callback on fresh daemon after scale-to-zero must succeed, got head={head}"
    );
    assert_eq!(header_value(&head, "Location").as_deref(), Some("/"));
    assert_flow_cleared(&head);
    let sess_cookie = extract_cookie_pair(&head, "alex_session")
        .expect("expected alex_session cookie after cross-restart callback");

    // Replay of the same callback fails (single-use) and leaks zero secrets in error payload.
    let (st, head, body) = http_req(
        addr2,
        "GET",
        &cb_path,
        &[
            ("Host", "alex.example.test"),
            ("Accept", "application/json"),
            ("Cookie", &flow_cookie),
        ],
        None,
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["code"], "invalid_state");
    assert!(find_set_cookie(&head, "alex_session").is_none());
    for secret in [
        q["state"].as_str(),
        q["nonce"].as_str(),
        code_verifier.as_str(),
        flow_cookie.as_str(),
        sess_cookie.as_str(),
        key_b64.as_str(),
    ] {
        assert!(!body.contains(secret), "secret leaked in error payload: {body}");
        assert!(!head.contains(secret), "secret leaked in response headers: {head}");
    }

    // Verify owner session on Daemon #2.
    let (st, _, body) = http_req(
        addr2,
        "GET",
        "/_alex/auth/session",
        &[("Host", "alex.example.test"), ("Cookie", &sess_cookie)],
        None,
    )
    .await;
    assert_eq!(st, 200);
    let sess2: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(sess2["authenticated"], true);
    assert_eq!(sess2["auth_method"], "cookie");
    let csrf_before = sess2["csrf_token"].as_str().unwrap().to_string();

    // 5. Simulate Firecracker pitstop service_update: shut down Daemon #2 and start Daemon #3!
    let _ = tx2.send(true);
    h2.wait().await;

    let (tx3, rx3) = watch::channel(false);
    let h3 = start_daemon(cfg, rx3).await.unwrap();
    let addr3 = h3.listen_addr.unwrap();

    // Standalone OwnerSessionStore pointed at alex_dir also validates the cookie.
    let raw_cookie_val = sess_cookie.split_once('=').unwrap().1;
    let standalone_store = OwnerSessionStore::open_in_alex_dir(&alex_dir).unwrap();
    let standalone_info = standalone_store
        .verify(raw_cookie_val)
        .await
        .expect("fresh OwnerSessionStore must validate pre-restart cookie");
    assert_eq!(standalone_info.display_name, "Restart Owner");
    assert_eq!(standalone_info.csrf_token, csrf_before);

    // Pre-restart session cookie remains valid on Daemon #3!
    let (st, _, body) = http_req(
        addr3,
        "GET",
        "/_alex/auth/session",
        &[("Host", "alex.example.test"), ("Cookie", &sess_cookie)],
        None,
    )
    .await;
    assert_eq!(st, 200);
    let sess3: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(sess3["authenticated"], true);
    assert_eq!(sess3["auth_method"], "cookie");
    assert_eq!(sess3["csrf_token"], csrf_before);

    let (st, _, body) = http_req(
        addr3,
        "GET",
        "/_alex/auth/me",
        &[("Host", "alex.example.test"), ("Cookie", &sess_cookie)],
        None,
    )
    .await;
    assert_eq!(st, 200);
    let me3: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(me3["role"], "owner");
    assert_eq!(me3["display_name"], "Restart Owner");

    // Tampered cookie rejected without leaking secrets.
    let mut bad_cookie = sess_cookie.clone();
    let last = bad_cookie.pop().unwrap();
    bad_cookie.push(if last == 'A' { 'B' } else { 'A' });
    let (st, _, body) = http_req(
        addr3,
        "GET",
        "/_alex/auth/session",
        &[("Host", "alex.example.test"), ("Cookie", &bad_cookie)],
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["authenticated"], false);
    assert!(!body.contains(&key_b64));
    assert!(!body.contains(raw_cookie_val));

    // Logout on Daemon #3 revokes the pre-restart cookie.
    let (st, _, body) = http_req(
        addr3,
        "POST",
        "/_alex/auth/logout",
        &[
            ("Host", "alex.example.test"),
            ("Origin", public_origin),
            ("Cookie", &sess_cookie),
            ("X-Alex-Csrf", &csrf_before),
        ],
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["authenticated"], false);

    let (st, _, body) = http_req(
        addr3,
        "GET",
        "/_alex/auth/session",
        &[("Host", "alex.example.test"), ("Cookie", &sess_cookie)],
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["authenticated"], false);

    let _ = tx3.send(true);
    h3.wait().await;
}
