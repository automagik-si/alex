//! Escape Velocity — End-to-End "Sealed Image Challenge" Integration Test.
//!
//! Boots a real `start_daemon` on `127.0.0.1:0` with a temp `$ALEX_DIR` and proves over
//! real HTTP/TCP sockets:
//! 1. Live full-stack plugin (`boletim`: `plugin.toml`, `tools/handler.js`, `ui/{Boletim.tsx,Chart.tsx,styles.css}`, `profile.toml`)
//!    committed via `IdentityRepo` (`mark_good`), reloaded live via `POST /_alex/plugins/reload`,
//!    observed via `GET /_alex/plugins/status` and live multiplexed `GET /_alex/events` SSE!
//! 2. Live JS HTTP backend (`POST /_alex/p/boletim/review`, `GET /_alex/p/boletim/summary`)
//!    persisting directly to real SQLite `state.db` `plugin_kv` (zero Rust route, zero restart).
//! 3. Live `oxc` `.tsx` compilation, `@scope` CSS isolation, sandboxed iframe HTML wrapper
//!    (strict CSP + `frame-ancestors 'self'`, NO `X-Frame-Options: DENY`), static `/_alex/vendor/*`,
//!    and automatic child-file cache busting (`Chart.tsx` edit bumps `graph_rev`).
//! 4. Fractal `Task` + evaluator-only `outcomes` (`EvaluatorAuthority`) + scoped `inspect:read`
//!    API (`POST /_alex/inspect/tokens`, `GET /_alex/inspect/{status,repo,tasks,traces}`),
//!    strict `holdout` split `403`, and rejection of `inspect:read` tokens on Owner routes.
//! 5. Break & Recover Live: broken `Boletim.tsx` (`import { BarChart } from 'recharts'`)
//!    rejected with clear diagnostic while last-good `PluginHost` generation survives,
//!    followed by `POST /_alex/repo/rollback` restoring `refs/alex/good`.

#![cfg(feature = "live-tsx")]

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use alex_serve::cycles::{TraceEpisodeStart, TraceProvenance, TraceStepInput};
use alex_serve::daemon::{DaemonConfig, start_daemon};
use alex_serve::identity_repo::RepoCommitMeta;
use alex_serve::sandbox_isolation::{IsolationMode, WorkspaceTarget};
use alex_serve::state_db::{EvaluatorKind, OutcomeVerdict, RecordOutcomeRequest};
use alex_serve::task_engine::{ExitReason, SpawnTaskRequest, TaskCompletionMetrics};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = PathBuf::from("/tmp");
        let p = base.join(format!("ev-e2e-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug)]
struct RawHttpResponse {
    status: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

impl RawHttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(&name.to_ascii_lowercase()).map(String::as_str)
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|e| {
            panic!(
                "expected valid JSON (status {}): {e}; raw body = {}",
                self.status,
                self.text()
            )
        })
    }
}

async fn http_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> RawHttpResponse {
    let mut stream = TcpStream::connect(addr)
        .await
        .expect("connect to daemon HTTP listener");
    let body_bytes = body.unwrap_or(&[]);
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\nContent-Length: {}\r\n",
        addr.port(),
        body_bytes.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.expect("write head");
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes).await.expect("write body");
    }
    let _ = stream.flush().await;

    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut raw))
        .await
        .expect("HTTP response timed out")
        .expect("read HTTP response");

    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response missing CRLFCRLF");
    let head = std::str::from_utf8(&raw[..split]).expect("UTF-8 HTTP head");
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("HTTP status code")
        .parse()
        .expect("numeric HTTP status");
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let resp_body = raw[split + 4..].to_vec();
    RawHttpResponse {
        status,
        headers,
        body: resp_body,
    }
}

fn write_repo_file(repo_dir: &Path, rel: &str, content: &str) {
    let full = repo_dir.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(&full, content).expect("write repo file");
}

#[tokio::test]
async fn sealed_image_challenge_escape_velocity_e2e() {
    let tmp = TempDir::new("sealed");
    let alex_dir = tmp.path().join("alex");
    let runtime_dir = tmp.path().join("daemon-rt");
    let cwd = tmp.path().join("workspace");
    fs::create_dir_all(&alex_dir).unwrap();
    fs::create_dir_all(&runtime_dir).unwrap();
    fs::create_dir_all(&cwd).unwrap();

    let mut cfg = DaemonConfig::from_defaults(runtime_dir, cwd);
    cfg.alex_dir = alex_dir.clone();
    cfg.listen_addr = Some("127.0.0.1:0".parse().unwrap());
    cfg.enable_journal = false;

    // Point web_dir at built `apps/web/dist` (or create a temp vendor dir if absent).
    let repo_web_dist = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../apps/web/dist");
    if repo_web_dist.join("vendor").is_dir() {
        cfg.web_dir = Some(repo_web_dist);
    } else {
        let fake_web = tmp.path().join("web-dist");
        fs::create_dir_all(fake_web.join("vendor")).unwrap();
        fs::write(
            fake_web.join("vendor/react.js"),
            "export default { createElement() {} };\n",
        )
        .unwrap();
        fs::write(fake_web.join("vendor/tokens.css"), ":root { --ground: #0f0d0c; }\n").unwrap();
        cfg.web_dir = Some(fake_web);
    }

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let handle = start_daemon(cfg, shutdown_rx)
        .await
        .expect("start_daemon failed");
    let addr = handle.listen_addr.expect("TCP listen_addr must be bound");
    let owner_auth = format!("Bearer {}", handle.token);
    let repo_dir = alex_dir.join("repo");

    // -----------------------------------------------------------------------
    // 0. Static `/_alex/vendor/*` (unauthenticated + CORS + immutable + confined)
    //    and open live multiplexed `/_alex/events` SSE listener
    // -----------------------------------------------------------------------
    let vendor_ok = http_req(addr, "GET", "/_alex/vendor/react.js", &[], None).await;
    assert_eq!(vendor_ok.status, 200, "GET /_alex/vendor/react.js failed: {}", vendor_ok.text());
    assert_eq!(vendor_ok.header("access-control-allow-origin"), Some("*"));
    assert!(
        vendor_ok
            .header("cache-control")
            .unwrap_or("")
            .contains("immutable"),
        "vendor asset must be immutable cached"
    );
    assert!(
        vendor_ok.header("x-frame-options").is_none(),
        "vendor asset should not carry X-Frame-Options: DENY"
    );
    let vendor_traversal = http_req(addr, "GET", "/_alex/vendor/../index.html", &[], None).await;
    assert_eq!(vendor_traversal.status, 403, "vendor path traversal must be 403");

    // Open multiplexed `/_alex/events?topics=repo.changed,task.*` SSE stream (Owner auth)
    let mut sse = TcpStream::connect(addr).await.expect("connect SSE");
    let sse_req = format!(
        "GET /_alex/events?topics=repo.changed,task.* HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: {owner_auth}\r\n\r\n",
        addr.port()
    );
    sse.write_all(sse_req.as_bytes()).await.unwrap();
    let mut sse_buf = [0u8; 2048];
    let n0 = tokio::time::timeout(Duration::from_secs(3), sse.read(&mut sse_buf))
        .await
        .expect("SSE initial handshake timed out")
        .expect("SSE read");
    let sse_init = String::from_utf8_lossy(&sse_buf[..n0]);
    assert!(
        sse_init.starts_with("HTTP/1.1 200 OK") && sse_init.contains("text/event-stream"),
        "expected SSE 200 text/event-stream, got: {sse_init}"
    );
    assert!(
        sse_init.contains(": keepalive"),
        "expected initial keepalive frame, got: {sse_init}"
    );

    // -----------------------------------------------------------------------
    // 1. Live Full-Stack Plugin (`boletim`) committed via IdentityRepo (`mark_good`)
    // -----------------------------------------------------------------------
    write_repo_file(
        &repo_dir,
        "profile.toml",
        r#"schema_version = 1

[plugins.boletim]
enabled = true
"#,
    );
    write_repo_file(
        &repo_dir,
        "plugins/boletim/plugin.toml",
        r#"abi = "alex.plugin.v1"
id = "boletim"
version = "1.0.0"
description = "Escape Velocity live full-stack Boletim plugin"

[ui]
main = "ui/Boletim.tsx"

[http]
handler = "tools/handler.js"
visibility = "owner"
routes = ["/review", "/summary"]
"#,
    );
    write_repo_file(
        &repo_dir,
        "plugins/boletim/tools/handler.js",
        r#"export default async function(req, ctx) {
  if (req.method === "POST" && req.path === "/review") {
    const id = (req.body && req.body.id) ? String(req.body.id) : "default";
    const record = {
      id,
      title: String((req.body && req.body.title) || "Untitled"),
      score: Number((req.body && req.body.score) || 0),
      by: req.principal ? req.principal.kind : "unknown",
    };
    await ctx.kv.set("review:" + id, record);
    await ctx.events.emit("boletim.reviewed", { id });
    return { status: 201, body: { saved: true, record } };
  }
  if (req.method === "GET" && req.path === "/summary") {
    const entries = await ctx.kv.list("review:");
    const items = entries.map((e) => e.value);
    const totalScore = items.reduce((acc, it) => acc + Number(it.score || 0), 0);
    return { status: 200, body: { count: items.length, totalScore, items } };
  }
  return { status: 404, body: { error: "not_found" } };
}
"#,
    );
    write_repo_file(
        &repo_dir,
        "plugins/boletim/ui/Chart.tsx",
        r#"import React from "react";
export function Chart({ count }: { count: number }) {
  return <div className="boletim-chart">Reviews: {count}</div>;
}
"#,
    );
    write_repo_file(
        &repo_dir,
        "plugins/boletim/ui/Boletim.tsx",
        r#"import React from "react";
import { useCallTool } from "@alex/sdk";
import { Chart } from "./Chart";

export default function Boletim() {
  const _callTool = useCallTool();
  return (
    <section className="boletim-root">
      <h1>Boletim</h1>
      <Chart count={1} />
    </section>
  );
}
"#,
    );
    write_repo_file(
        &repo_dir,
        "plugins/boletim/ui/styles.css",
        r#".boletim-root { padding: 12px; }
.boletim-chart { font-weight: 600; }
"#,
    );

    let commit1 = handle
        .identity_repo
        .commit_working_tree(
            "feat(boletim): add full-stack plugin",
            RepoCommitMeta::default().with_session(&handle.session_id),
        )
        .await
        .expect("commit boletim plugin");
    assert!(commit1.committed, "boletim plugin commit must create a new revision");
    let good_sha_1 = handle
        .identity_repo
        .mark_good(None)
        .await
        .expect("mark_good boletim v1");
    assert_eq!(good_sha_1, commit1.head_sha);

    let reload1 = http_req(
        addr,
        "POST",
        "/_alex/plugins/reload",
        &[("Authorization", &owner_auth)],
        None,
    )
    .await;
    assert_eq!(reload1.status, 200, "POST /_alex/plugins/reload failed: {}", reload1.text());
    let reload1_json = reload1.json();
    assert_eq!(reload1_json["ok"], true);
    assert_eq!(reload1_json["promoted"], true);
    let rev1 = reload1_json["uiGraphRevs"]["boletim"]
        .as_str()
        .expect("uiGraphRevs.boletim missing")
        .to_string();
    assert!(!rev1.is_empty());

    // Verify `repo.changed` arrived on our multiplexed `/_alex/events` SSE connection!
    let n1 = tokio::time::timeout(Duration::from_secs(3), sse.read(&mut sse_buf))
        .await
        .expect("SSE repo.changed timed out")
        .expect("SSE read repo.changed");
    let sse_ev1 = String::from_utf8_lossy(&sse_buf[..n1]);
    assert!(
        sse_ev1.contains("event: repo.changed") && sse_ev1.contains("boletim"),
        "expected repo.changed event for boletim on /_alex/events, got: {sse_ev1}"
    );

    let status1 = http_req(
        addr,
        "GET",
        "/_alex/plugins/status",
        &[("Authorization", &owner_auth)],
        None,
    )
    .await;
    assert_eq!(status1.status, 200, "GET /_alex/plugins/status failed: {}", status1.text());
    let status1_json = status1.json();
    assert_eq!(status1_json["ok"], true);
    assert!(
        status1_json["plugins"]["boletim"].is_object(),
        "boletim must be listed active in /_alex/plugins/status: {status1_json}"
    );
    assert_eq!(status1_json["uiGraphRevs"]["boletim"], rev1);

    // -----------------------------------------------------------------------
    // 2. Live JS HTTP Backend + Real SQLite `ctx.kv` (`state.db` `plugin_kv`)
    // -----------------------------------------------------------------------
    // Fail-closed: owner-visibility plugin rejects anonymous callers BEFORE QuickJS.
    let anon_summary = http_req(addr, "GET", "/_alex/p/boletim/summary", &[], None).await;
    assert_eq!(anon_summary.status, 401, "owner-only plugin route must reject anonymous with 401");

    let review_payload = serde_json::to_vec(&json!({
        "id": "r1",
        "title": "Escape Velocity",
        "score": 98
    }))
    .unwrap();
    let post_review = http_req(
        addr,
        "POST",
        "/_alex/p/boletim/review",
        &[
            ("Authorization", &owner_auth),
            ("Content-Type", "application/json"),
        ],
        Some(&review_payload),
    )
    .await;
    assert_eq!(
        post_review.status,
        201,
        "POST /_alex/p/boletim/review failed: {}",
        post_review.text()
    );
    assert_eq!(post_review.header("x-alex-plugin"), Some("boletim"));
    assert!(post_review.header("content-security-policy").is_some());
    let post_review_json = post_review.json();
    assert_eq!(post_review_json["saved"], true);
    assert_eq!(post_review_json["record"]["id"], "r1");
    assert_eq!(post_review_json["record"]["by"], "owner");

    let get_summary = http_req(
        addr,
        "GET",
        "/_alex/p/boletim/summary",
        &[("Authorization", &owner_auth)],
        None,
    )
    .await;
    assert_eq!(
        get_summary.status,
        200,
        "GET /_alex/p/boletim/summary failed: {}",
        get_summary.text()
    );
    let summary_json = get_summary.json();
    assert_eq!(summary_json["count"], 1);
    assert_eq!(summary_json["totalScore"], 98);
    assert_eq!(summary_json["items"][0]["title"], "Escape Velocity");

    // Verify directly in SQLite `state.db` `plugin_kv`!
    let sqlite_row = handle
        .escape_velocity
        .state_db()
        .kv_get("boletim", "review:r1")
        .expect("query state.db plugin_kv")
        .expect("review:r1 must be persisted in SQLite plugin_kv");
    assert!(sqlite_row.value_json.contains("Escape Velocity"));

    // -----------------------------------------------------------------------
    // 3. Live `oxc` `.tsx` + `@scope` CSS + Sandboxed Iframe + Child-File Cache Busting
    // -----------------------------------------------------------------------
    let mod_boletim = http_req(
        addr,
        "GET",
        &format!("/_alex/mod/{rev1}/boletim/Boletim.js"),
        &[],
        None,
    )
    .await;
    assert_eq!(mod_boletim.status, 200, "Boletim.js compile failed: {}", mod_boletim.text());
    assert_eq!(mod_boletim.header("access-control-allow-origin"), Some("*"));
    assert!(
        mod_boletim
            .header("cache-control")
            .unwrap_or("")
            .contains("immutable")
    );
    let boletim_js = mod_boletim.text();
    assert!(
        boletim_js.contains("react/jsx-runtime") && boletim_js.contains("export default function Boletim"),
        "expected compiled ESM for Boletim.tsx, got: {boletim_js}"
    );
    assert!(
        boletim_js.contains("sourceMappingURL=data:"),
        "expected inline source map in compiled Boletim.js"
    );

    let mod_chart = http_req(
        addr,
        "GET",
        &format!("/_alex/mod/{rev1}/boletim/Chart.js"),
        &[],
        None,
    )
    .await;
    assert_eq!(mod_chart.status, 200, "Chart.js compile failed: {}", mod_chart.text());
    assert!(mod_chart.text().contains("Reviews:"));

    let mod_css = http_req(
        addr,
        "GET",
        &format!("/_alex/mod/{rev1}/boletim/styles.css"),
        &[],
        None,
    )
    .await;
    assert_eq!(mod_css.status, 200, "styles.css fetch failed: {}", mod_css.text());
    assert!(
        mod_css
            .header("content-type")
            .unwrap_or("")
            .starts_with("text/css")
    );
    assert!(
        mod_css
            .text()
            .contains(r#"@scope ([data-alex-plugin="boletim"])"#),
        "expected @scope CSS wrapper, got: {}",
        mod_css.text()
    );

    let sandbox_html = http_req(
        addr,
        "GET",
        &format!("/_alex/sandbox/{rev1}/boletim/Boletim.tsx"),
        &[],
        None,
    )
    .await;
    assert_eq!(
        sandbox_html.status,
        200,
        "sandbox iframe HTML failed: {}",
        sandbox_html.text()
    );
    assert!(
        sandbox_html.header("x-frame-options").is_none(),
        "/_alex/sandbox/* MUST NOT emit X-Frame-Options: DENY"
    );
    let csp = sandbox_html
        .header("content-security-policy")
        .expect("sandbox HTML must have strict CSP");
    assert!(csp.contains("frame-ancestors 'self'"), "CSP must include frame-ancestors 'self': {csp}");
    assert!(csp.contains("connect-src 'none'"), "CSP must include connect-src 'none': {csp}");
    assert!(csp.contains("nonce-"), "CSP must include script nonce: {csp}");
    assert!(sandbox_html.text().contains("bootstrapSandboxPlugin"));

    // Edit ONLY child file `Chart.tsx`, commit, mark_good, and reload -> `graph_rev` MUST change!
    write_repo_file(
        &repo_dir,
        "plugins/boletim/ui/Chart.tsx",
        r#"import React from "react";
export function Chart({ count }: { count: number }) {
  return <div className="boletim-chart">Total Reviews: {count}</div>;
}
"#,
    );
    let commit2 = handle
        .identity_repo
        .commit_working_tree(
            "feat(boletim): update Chart label",
            RepoCommitMeta::default().with_session(&handle.session_id),
        )
        .await
        .expect("commit Chart.tsx edit");
    assert!(commit2.committed);
    let good_sha_2 = handle
        .identity_repo
        .mark_good(None)
        .await
        .expect("mark_good boletim v2");
    assert_eq!(good_sha_2, commit2.head_sha);

    let reload2 = http_req(
        addr,
        "POST",
        "/_alex/plugins/reload",
        &[("Authorization", &owner_auth)],
        None,
    )
    .await;
    assert_eq!(reload2.status, 200, "reload2 failed: {}", reload2.text());
    let reload2_json = reload2.json();
    let rev2 = reload2_json["uiGraphRevs"]["boletim"]
        .as_str()
        .expect("rev2 missing")
        .to_string();
    assert_ne!(
        rev2, rev1,
        "editing child Chart.tsx MUST bust boletim graph_rev!"
    );

    let mod_chart_v2 = http_req(
        addr,
        "GET",
        &format!("/_alex/mod/{rev2}/boletim/Chart.js"),
        &[],
        None,
    )
    .await;
    assert_eq!(mod_chart_v2.status, 200);
    assert!(mod_chart_v2.text().contains("Total Reviews:"));

    let stale_req = http_req(
        addr,
        "GET",
        &format!("/_alex/mod/{rev1}/boletim/Boletim.js"),
        &[],
        None,
    )
    .await;
    assert_eq!(stale_req.status, 409, "stale graph_rev must return 409 after reload");

    // -----------------------------------------------------------------------
    // 4. Fractal `Task` + Evaluator-Only `outcomes` + Scoped `inspect:read` API
    // -----------------------------------------------------------------------
    let root_spawn = handle
        .escape_velocity
        .task_engine()
        .spawn(SpawnTaskRequest {
            id: Some("tsk-e2e-root".to_string()),
            parent_task_id: None,
            idempotency_key: Some("e2e-root-key".to_string()),
            executor: "js".to_string(),
            isolation: IsolationMode::Sandbox,
            workspace: WorkspaceTarget::Identity,
            stage: Some("in_progress".to_string()),
            meta: json!({ "goal": "verify escape velocity" }),
            ttl_ms: Some(60_000),
            base_rev: Some(good_sha_2.clone()),
        })
        .expect("spawn root task");
    let child_spawn = handle
        .escape_velocity
        .task_engine()
        .spawn(SpawnTaskRequest {
            id: Some("tsk-e2e-child".to_string()),
            parent_task_id: Some(root_spawn.task.id.clone()),
            idempotency_key: Some("e2e-child-key".to_string()),
            executor: "process".to_string(),
            isolation: IsolationMode::Sandbox,
            workspace: WorkspaceTarget::Scratch,
            stage: Some("done".to_string()),
            meta: json!({ "step": "unit-check" }),
            ttl_ms: Some(60_000),
            base_rev: Some(good_sha_2.clone()),
        })
        .expect("spawn child task");
    let _ = handle
        .escape_velocity
        .task_engine()
        .complete_task(
            &child_spawn.task.id,
            ExitReason::Ok,
            TaskCompletionMetrics {
                tokens_in: 120,
                tokens_out: 45,
                cost_usd: 0.002,
                wh: 0.01,
                head_rev: Some(good_sha_2.clone()),
                error: None,
            },
        )
        .expect("complete child task");

    // Open cycle & record one `dev` episode (agent-readable) and one `holdout` episode (forbidden!)
    let cycle = handle
        .escape_velocity
        .cycle_store()
        .open_cycle("24h", Some("cyc-e2e-1"))
        .expect("open cycle");
    let dev_ep = handle
        .escape_velocity
        .cycle_store()
        .start_episode(TraceEpisodeStart {
            id: Some("ep-dev-e2e-1".to_string()),
            cycle_id: cycle.id.clone(),
            task_id: Some(child_spawn.task.id.clone()),
            parent_episode_id: None,
            session_id: Some(handle.session_id.clone()),
            harness_commit_before: Some(good_sha_2.clone()),
            binary_sha256: None,
            model: Some("test-model".to_string()),
            checkpoint_gen_id: None,
            sampling_json: None,
            system_prompt_sha256: None,
            tools_sha256: None,
            attempt_id: Some("att-1".to_string()),
            seed: Some(42),
            split: "dev".to_string(),
            provenance: TraceProvenance::Benchmark,
        })
        .expect("start dev episode");
    handle
        .escape_velocity
        .cycle_store()
        .record_step(
            &cycle.id,
            TraceStepInput {
                id: Some("step-e2e-1".to_string()),
                episode_id: dev_ep.id.clone(),
                seq: 1,
                obs_before_raw: Some(b"initial observation".to_vec()),
                action_json: Some(r#"{"tool":"boletim.review"}"#.to_string()),
                tool_result_raw: Some(b"{\"saved\":true}".to_vec()),
                obs_after_raw: Some(b"done".to_vec()),
                media_hashes: vec![],
                latent_model_digest: None,
                axmk_row_id: None,
                tokens_in: 120,
                tokens_out: 45,
                tokens_cached: 0,
                duration_ms: 15,
            },
        )
        .expect("record dev episode step");

    let holdout_ep = handle
        .escape_velocity
        .cycle_store()
        .start_episode(TraceEpisodeStart {
            id: Some("ep-holdout-e2e-1".to_string()),
            cycle_id: cycle.id.clone(),
            task_id: None,
            parent_episode_id: None,
            session_id: Some(handle.session_id.clone()),
            harness_commit_before: Some(good_sha_2.clone()),
            binary_sha256: None,
            model: Some("test-model".to_string()),
            checkpoint_gen_id: None,
            sampling_json: None,
            system_prompt_sha256: None,
            tools_sha256: None,
            attempt_id: Some("att-h1".to_string()),
            seed: Some(99),
            split: "holdout".to_string(),
            provenance: TraceProvenance::Benchmark,
        })
        .expect("start holdout episode");

    // Self-grading by the acting task MUST fail closed!
    let self_grant = handle
        .escape_velocity
        .evaluator_authority()
        .issue_grant(
            &child_spawn.task.id,
            EvaluatorKind::Code,
            "eval-v1",
            None,
            Some(dev_ep.id.clone()),
        )
        .expect("issue self grant");
    assert!(
        handle
            .escape_velocity
            .state_db()
            .evaluator_writer()
            .record_outcome(
                &self_grant,
                &RecordOutcomeRequest {
                    id: None,
                    episode_id: dev_ep.id.clone(),
                    verdict: OutcomeVerdict::Pass,
                    score: Some(1.0),
                    reason: Some("self-grade attempt".to_string()),
                },
            )
            .is_err(),
        "acting task MUST NOT be allowed to self-grade its own episode"
    );

    // Independent evaluator records verified `pass` outcome via EvaluatorAuthority!
    let eval_grant = handle
        .escape_velocity
        .evaluator_authority()
        .issue_grant(
            "independent-ci-evaluator",
            EvaluatorKind::Code,
            "eval-v1",
            None,
            Some(dev_ep.id.clone()),
        )
        .expect("issue independent evaluator grant");
    let outcome_row = handle
        .escape_velocity
        .state_db()
        .evaluator_writer()
        .record_outcome(
            &eval_grant,
            &RecordOutcomeRequest {
                id: Some("out-e2e-1".to_string()),
                episode_id: dev_ep.id.clone(),
                verdict: OutcomeVerdict::Pass,
                score: Some(1.0),
                reason: Some("all assertions green".to_string()),
            },
        )
        .expect("record independent evaluator outcome");
    assert_eq!(outcome_row.verdict, "pass");

    // Mint a short-lived read-only `inspect:read` token via Owner-only `POST /_alex/inspect/tokens`
    let mint_body = serde_json::to_vec(&json!({
        "principal": "mcp-e2e-inspector",
        "can_read_traces": true,
        "ttl_ms": 600000
    }))
    .unwrap();
    let mint_resp = http_req(
        addr,
        "POST",
        "/_alex/inspect/tokens",
        &[
            ("Authorization", &owner_auth),
            ("Content-Type", "application/json"),
        ],
        Some(&mint_body),
    )
    .await;
    assert_eq!(mint_resp.status, 201, "mint inspect token failed: {}", mint_resp.text());
    let mint_json = mint_resp.json();
    let inspect_token = mint_json["token"]
        .as_str()
        .expect("minted inspect token missing")
        .to_string();
    assert!(inspect_token.starts_with("alex_ins_"));
    let inspect_auth = format!("Bearer {inspect_token}");

    // Verify all 4 `/_alex/inspect/*` endpoints with `inspect:read` token:
    let ins_status = http_req(
        addr,
        "GET",
        "/_alex/inspect/status",
        &[("Authorization", &inspect_auth)],
        None,
    )
    .await;
    assert_eq!(ins_status.status, 200, "inspect/status failed: {}", ins_status.text());
    let ins_status_json = ins_status.json();
    assert_eq!(ins_status_json["auth"]["scope"], "inspect:read");
    assert_ne!(ins_status_json["auth"]["role"], "owner");
    assert_eq!(ins_status_json["repo"]["initialized"], true);
    assert_eq!(ins_status_json["repo"]["good_ref_sha"], good_sha_2);

    let ins_repo = http_req(
        addr,
        "GET",
        "/_alex/inspect/repo?action=log&limit=5",
        &[("Authorization", &inspect_auth)],
        None,
    )
    .await;
    assert_eq!(ins_repo.status, 200, "inspect/repo failed: {}", ins_repo.text());
    let ins_repo_json = ins_repo.json();
    let commits = ins_repo_json["commits"].as_array().expect("commits array");
    assert!(
        commits.iter().any(|c| c["subject"].as_str().unwrap_or("").contains("boletim")),
        "expected boletim commit in /_alex/inspect/repo log: {ins_repo_json}"
    );

    let ins_tasks = http_req(
        addr,
        "GET",
        "/_alex/inspect/tasks",
        &[("Authorization", &inspect_auth)],
        None,
    )
    .await;
    assert_eq!(ins_tasks.status, 200, "inspect/tasks failed: {}", ins_tasks.text());
    let ins_tasks_json = ins_tasks.json();
    let tasks = ins_tasks_json["tasks"].as_array().expect("tasks array");
    assert!(
        tasks.iter().any(|t| t["id"] == "tsk-e2e-root")
            && tasks.iter().any(|t| t["id"] == "tsk-e2e-child"),
        "expected spawned fractal tasks in /_alex/inspect/tasks: {ins_tasks_json}"
    );

    let ins_traces = http_req(
        addr,
        "GET",
        "/_alex/inspect/traces",
        &[("Authorization", &inspect_auth)],
        None,
    )
    .await;
    assert_eq!(ins_traces.status, 200, "inspect/traces failed: {}", ins_traces.text());
    let ins_traces_json = ins_traces.json();
    let eps = ins_traces_json["episodes"].as_array().expect("episodes array");
    assert!(
        eps.iter().any(|e| e["episode_id"] == dev_ep.id && e["verdict"] == "pass" && e["outcome_count"] == 1),
        "expected dev episode with evaluator verdict=pass in /_alex/inspect/traces: {ins_traces_json}"
    );
    assert!(
        !eps.iter().any(|e| e["episode_id"] == holdout_ep.id),
        "holdout episode MUST NEVER appear in /_alex/inspect/traces list!"
    );

    let ins_dev_ep = http_req(
        addr,
        "GET",
        &format!("/_alex/inspect/traces/{}", dev_ep.id),
        &[("Authorization", &inspect_auth)],
        None,
    )
    .await;
    assert_eq!(ins_dev_ep.status, 200);
    let ins_dev_ep_json = ins_dev_ep.json();
    assert_eq!(ins_dev_ep_json["outcomes"][0]["verdict"], "pass");
    assert_eq!(ins_dev_ep_json["outcomes"][0]["evaluator_kind"], "code");

    // Holdout split firewall MUST return 403 Forbidden!
    let ins_holdout_ep = http_req(
        addr,
        "GET",
        &format!("/_alex/inspect/traces/{}", holdout_ep.id),
        &[("Authorization", &inspect_auth)],
        None,
    )
    .await;
    assert_eq!(
        ins_holdout_ep.status,
        403,
        "holdout episode MUST return 403 Forbidden, got: {}",
        ins_holdout_ep.text()
    );

    let ins_holdout_query = http_req(
        addr,
        "GET",
        "/_alex/inspect/traces?split=holdout",
        &[("Authorization", &inspect_auth)],
        None,
    )
    .await;
    assert_eq!(ins_holdout_query.status, 403, "split=holdout query MUST return 403");

    // CRITICAL: `inspect:read` token MUST BE REJECTED on ALL Owner routes!
    let inspect_on_reload = http_req(
        addr,
        "POST",
        "/_alex/plugins/reload",
        &[("Authorization", &inspect_auth)],
        None,
    )
    .await;
    assert!(
        matches!(inspect_on_reload.status, 401 | 403),
        "inspect:read token MUST be rejected on POST /_alex/plugins/reload (got {})",
        inspect_on_reload.status
    );
    let inspect_on_rollback = http_req(
        addr,
        "POST",
        "/_alex/repo/rollback",
        &[("Authorization", &inspect_auth)],
        None,
    )
    .await;
    assert!(
        matches!(inspect_on_rollback.status, 401 | 403),
        "inspect:read token MUST be rejected on POST /_alex/repo/rollback (got {})",
        inspect_on_rollback.status
    );
    let inspect_on_plugin_post = http_req(
        addr,
        "POST",
        "/_alex/p/boletim/review",
        &[
            ("Authorization", &inspect_auth),
            ("Content-Type", "application/json"),
        ],
        Some(br#"{"id":"evil","title":"forged","score":0}"#),
    )
    .await;
    assert!(
        matches!(inspect_on_plugin_post.status, 401 | 403),
        "inspect:read token MUST be rejected on owner-only /_alex/p/boletim/review (got {})",
        inspect_on_plugin_post.status
    );

    // -----------------------------------------------------------------------
    // 5. Break & Recover Live
    // -----------------------------------------------------------------------
    let good_gen_id = reload2_json["activeGenerationId"]
        .as_u64()
        .expect("activeGenerationId");

    // Commit broken Boletim.tsx with unapproved bare import `recharts` (do NOT mark_good!)
    write_repo_file(
        &repo_dir,
        "plugins/boletim/ui/Boletim.tsx",
        r#"import React from "react";
import { BarChart } from "recharts";
export default function Boletim() { return <BarChart />; }
"#,
    );
    let broken_commit = handle
        .identity_repo
        .commit_working_tree(
            "chore(boletim): intentionally broken bare import",
            RepoCommitMeta::default(),
        )
        .await
        .expect("commit broken Boletim.tsx");
    assert!(broken_commit.committed);

    let broken_reload = http_req(
        addr,
        "POST",
        "/_alex/plugins/reload",
        &[("Authorization", &owner_auth)],
        None,
    )
    .await;
    assert_eq!(
        broken_reload.status,
        422,
        "broken TSX reload must fail loud with 422: {}",
        broken_reload.text()
    );
    let broken_reload_json = broken_reload.json();
    assert_eq!(broken_reload_json["ok"], false);
    assert_eq!(broken_reload_json["promoted"], false);
    assert_eq!(
        broken_reload_json["activeGenerationId"],
        good_gen_id,
        "last-good PluginHost generation MUST survive broken reload!"
    );
    let ui_diags = broken_reload_json["uiDiagnostics"]
        .as_array()
        .expect("uiDiagnostics array");
    assert!(
        ui_diags
            .iter()
            .any(|d| d["code"] == "disallowed_bare_import" && d["specifier"] == "recharts"),
        "expected disallowed_bare_import diagnostic for recharts: {broken_reload_json}"
    );
    let broken_rev = broken_reload_json["uiGraphRevs"]["boletim"]
        .as_str()
        .expect("broken_rev")
        .to_string();

    // Direct `tsx_host` fetch also rejects with clear diagnostic (403 disallowed_bare_import)
    let broken_mod = http_req(
        addr,
        "GET",
        &format!("/_alex/mod/{broken_rev}/boletim/Boletim.js"),
        &[],
        None,
    )
    .await;
    assert_eq!(broken_mod.status, 403, "tsx_host must reject recharts import with 403");
    let broken_mod_json = broken_mod.json();
    assert_eq!(broken_mod_json["error"]["code"], "disallowed_bare_import");
    assert_eq!(broken_mod_json["error"]["specifier"], "recharts");

    // Surviving last-good PluginHost generation STILL serves `/_alex/p/boletim/summary` cleanly!
    let survived_summary = http_req(
        addr,
        "GET",
        "/_alex/p/boletim/summary",
        &[("Authorization", &owner_auth)],
        None,
    )
    .await;
    assert_eq!(
        survived_summary.status,
        200,
        "surviving PluginHost generation must keep serving /_alex/p/boletim/summary"
    );
    assert_eq!(survived_summary.json()["count"], 1);

    // Call `POST /_alex/repo/rollback` -> rolls back IdentityRepo to `refs/alex/good`,
    // reloads PluginHost + TsxHost, and recovers!
    let rollback = http_req(
        addr,
        "POST",
        "/_alex/repo/rollback",
        &[("Authorization", &owner_auth)],
        None,
    )
    .await;
    assert_eq!(
        rollback.status,
        200,
        "POST /_alex/repo/rollback failed: {}",
        rollback.text()
    );
    let rollback_json = rollback.json();
    assert_eq!(rollback_json["ok"], true);
    assert_eq!(rollback_json["good_rev"], good_sha_2);
    assert_eq!(rollback_json["reload"]["ok"], true);
    assert_eq!(rollback_json["reload"]["promoted"], true);
    let recovered_rev = rollback_json["reload"]["uiGraphRevs"]["boletim"]
        .as_str()
        .expect("recovered uiGraphRevs.boletim")
        .to_string();
    assert_eq!(
        recovered_rev, rev2,
        "rollback to refs/alex/good MUST restore exact last-good UI graph_rev"
    );

    let recovered_mod = http_req(
        addr,
        "GET",
        &format!("/_alex/mod/{recovered_rev}/boletim/Boletim.js"),
        &[],
        None,
    )
    .await;
    assert_eq!(recovered_mod.status, 200, "recovered Boletim.js must compile cleanly");
    assert!(recovered_mod.text().contains("export default function Boletim"));

    let recovered_sandbox = http_req(
        addr,
        "GET",
        &format!("/_alex/sandbox/{recovered_rev}/boletim/Boletim.tsx"),
        &[],
        None,
    )
    .await;
    assert_eq!(recovered_sandbox.status, 200);
    assert!(recovered_sandbox.header("x-frame-options").is_none());

    // Clean daemon shutdown
    drop(sse);
    let _ = shutdown_tx.send(true);
    handle.wait().await;
}

#[tokio::test]
async fn owner_cookie_csrf_and_events_sse_logout_teardown() {
    let tmp = TempDir::new("csrf-sse");
    let alex_dir = tmp.path().join("alex");
    let runtime_dir = tmp.path().join("daemon-rt");
    let cwd = tmp.path().join("workspace");
    fs::create_dir_all(&alex_dir).unwrap();
    fs::create_dir_all(&runtime_dir).unwrap();
    fs::create_dir_all(&cwd).unwrap();

    let mut cfg = DaemonConfig::from_defaults(runtime_dir, cwd);
    cfg.alex_dir = alex_dir;
    cfg.listen_addr = Some("127.0.0.1:0".parse().unwrap());
    cfg.enable_journal = false;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let handle = start_daemon(cfg, shutdown_rx)
        .await
        .expect("start_daemon failed");
    let addr = handle.listen_addr.expect("listen_addr");
    let origin = format!("http://127.0.0.1:{}", addr.port());

    // 1. Login via owner token -> get HttpOnly cookie + CSRF token.
    let login_body = serde_json::to_vec(&json!({ "token": handle.token })).unwrap();
    let login = http_req(
        addr,
        "POST",
        "/_alex/auth/login",
        &[("Content-Type", "application/json"), ("Origin", &origin)],
        Some(&login_body),
    )
    .await;
    assert_eq!(login.status, 200, "login failed: {}", login.text());
    let set_cookie = login
        .header("set-cookie")
        .expect("Set-Cookie header missing")
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let csrf = login.json()["csrf_token"]
        .as_str()
        .expect("csrf_token missing")
        .to_string();

    // 2. Cookie-authenticated mutating Escape Velocity routes MUST enforce CSRF/same-origin!
    let reload_cross_origin = http_req(
        addr,
        "POST",
        "/_alex/plugins/reload",
        &[("Cookie", &set_cookie), ("Origin", "https://evil.example")],
        None,
    )
    .await;
    assert_eq!(reload_cross_origin.status, 403, "cross-origin cookie POST /_alex/plugins/reload must be 403");

    let reload_no_proof = http_req(
        addr,
        "POST",
        "/_alex/plugins/reload",
        &[("Cookie", &set_cookie)],
        None,
    )
    .await;
    assert_eq!(reload_no_proof.status, 403, "cookie POST /_alex/plugins/reload without Origin or CSRF must be 403");

    let mint_bad_csrf = http_req(
        addr,
        "POST",
        "/_alex/inspect/tokens",
        &[
            ("Cookie", &set_cookie),
            ("Origin", &origin),
            ("X-Alex-Csrf", "wrong-csrf-token"),
        ],
        None,
    )
    .await;
    assert_eq!(mint_bad_csrf.status, 403, "cookie POST /_alex/inspect/tokens with wrong CSRF must be 403");

    let reload_with_csrf = http_req(
        addr,
        "POST",
        "/_alex/plugins/reload",
        &[
            ("Cookie", &set_cookie),
            ("Origin", &origin),
            ("X-Alex-Csrf", &csrf),
        ],
        None,
    )
    .await;
    assert_eq!(reload_with_csrf.status, 200, "cookie POST /_alex/plugins/reload with CSRF must succeed: {}", reload_with_csrf.text());

    // 3. Open `/_alex/events` SSE with Owner cookie -> logout MUST tear down SSE stream immediately!
    let mut sse = TcpStream::connect(addr).await.expect("connect SSE");
    let sse_req = format!(
        "GET /_alex/events HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: {set_cookie}\r\nOrigin: {origin}\r\n\r\n",
        addr.port()
    );
    sse.write_all(sse_req.as_bytes()).await.unwrap();
    let mut buf = [0u8; 1024];
    let n = tokio::time::timeout(Duration::from_secs(3), sse.read(&mut buf))
        .await
        .expect("SSE handshake timed out")
        .expect("SSE read");
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200 OK"));

    // Revoke session via POST /_alex/auth/logout
    let logout = http_req(
        addr,
        "POST",
        "/_alex/auth/logout",
        &[
            ("Cookie", &set_cookie),
            ("Origin", &origin),
            ("X-Alex-Csrf", &csrf),
        ],
        None,
    )
    .await;
    assert_eq!(logout.status, 200, "logout failed: {}", logout.text());

    // SSE stream MUST close promptly (read returns 0 EOF) on logout revocation!
    let eof = tokio::time::timeout(Duration::from_secs(3), sse.read(&mut buf))
        .await
        .expect("SSE stream did not close on logout revocation!")
        .expect("SSE EOF read");
    assert_eq!(eof, 0, "expected EOF on revoked /_alex/events SSE stream");

    let _ = shutdown_tx.send(true);
    handle.wait().await;
}
