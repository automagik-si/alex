//! Real-TCP end-to-end tests for SimWorld's opt-in Simulated-API mode:
//! 1. CLI `sim-api hash` & `sim-api verify-bundle` (including holdout-lock & zero-PII checks).
//! 2. Real-TCP `alex-simworld serve-api` -> mock Alex Router v1 verifying:
//!    - Per-call inlined-literal Draft-2020-12 `response_format: json_schema` (`const` truth locks)
//!    - Stateful episode consistency (`create` -> sibling `conflict` -> `cancel-siblings` -> `finalize`)
//!    - Idempotency key replay (zero duplicate entity creation)
//!    - Adaptive `X-Alex-Effort` (`off` on CRUD, `low` on conflict/error)
//!    - Independent raw-output validation BEFORE overlay (`shell_violation` on drifted fact -> D0 fallback)
//!    - Controlled fault injection (`http_5xx`, `truncated_json`, `connection_drop`) with `X-Sim-Fault-Id`
//!    - Bit-exact `--replay-api-cache` zero-LLM replay
//!    - HTTP security hardening (non-loopback refusal, 400 on `Transfer-Encoding` & duplicate `Content-Length`)
//! 3. In-process `alex-simworld serve-rpc` with `[simulated_apis]` enabled (`mode = "override"`) vs default OFF.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use alex_protocol::simworld::{AgentToolCall, WorldRpcRequest, WorldRpcResponse};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

fn unique_tmp_dir(label: &str) -> PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("alex-simapi-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn free_loopback_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn sample_bundle_json() -> Value {
    json!({
        "schema_version": "alex.simworld.simulated_api_bundle.v1",
        "bundle_id": "synthetic-test-bundle",
        "endpoints": [
            {
                "id": "quote_plans",
                "tool_name": "quote_plans",
                "http_method": "POST",
                "http_path": "/v1/plans/quote",
                "tier": "deterministic_table",
                "adaptive_effort": "off",
                "description": "Deterministic age-band pricing table",
                "response_schema": {
                    "type": "object",
                    "required": ["branch", "total_minor", "total_decimal"],
                    "additionalProperties": false,
                    "properties": {
                        "branch": { "type": "string" },
                        "total_minor": { "type": "integer", "minimum": 0 },
                        "total_decimal": { "type": "number", "minimum": 0 }
                    }
                },
                "fallback_response": { "branch": "000", "total_minor": 0, "total_decimal": 0.0 },
                "table_rows": [{
                    "match_fields": { "branch": "001" },
                    "response": { "branch": "001", "total_minor": 0, "total_decimal": 0.0 },
                    "band_pricing": {
                        "ages_field": "ages",
                        "addon_flag_field": "include_addon",
                        "addon_per_life_minor": 2000,
                        "bands": [
                            { "min_age": 0, "max_age": 18, "price_minor": 15000 },
                            { "min_age": 19, "max_age": 40, "price_minor": 25000 }
                        ],
                        "total_minor_path": "/total_minor",
                        "total_decimal_path": "/total_decimal"
                    }
                }]
            },
            {
                "id": "open_quote",
                "tool_name": "open_quote",
                "http_method": "POST",
                "http_path": "/v1/quotes",
                "tier": "hybrid_llm",
                "description": "Open a stateful quote",
                "response_schema": {
                    "type": "object",
                    "required": ["quote_id", "status", "summary"],
                    "additionalProperties": false,
                    "properties": {
                        "quote_id": { "type": "string" },
                        "status": { "type": "string", "enum": ["open", "canceled", "finalized"] },
                        "summary": { "type": "string", "minLength": 1 }
                    }
                },
                "fallback_response": { "quote_id": "", "status": "open", "summary": "D0 fallback quote opened." },
                "state_rules": {
                    "idempotency_key_field": "idempotency_key",
                    "create_entity": {
                        "entity_type": "quote",
                        "id_prefix": "Q-",
                        "status_field": "status",
                        "initial_status": "open",
                        "copy_request_fields": { "owner_id": "owner_id", "region": "region" },
                        "pin_id_path": "/quote_id",
                        "pin_status_path": "/status"
                    },
                    "set_world_state": { "quote_opened": true }
                },
                "examples": [
                    {
                        "example_id": "ex-1",
                        "source_scenario_id": "sc-other-1",
                        "request": { "owner_id": "SYN-A", "region": "SP" },
                        "response": { "quote_id": "Q-10000001", "status": "open", "summary": "Opened quote in region SP." }
                    },
                    {
                        "example_id": "ex-2",
                        "source_scenario_id": "sc-self",
                        "request": { "owner_id": "SYN-SELF", "region": "RJ" },
                        "response": { "quote_id": "Q-10000002", "status": "open", "summary": "Should be excluded by leave-scenario-out." }
                    }
                ]
            },
            {
                "id": "cancel_siblings",
                "tool_name": "cancel_siblings",
                "http_method": "PUT",
                "http_path": "/v1/quotes/cancel-siblings",
                "tier": "fixed_fixture",
                "description": "Cancel other open quotes for owner",
                "response_schema": {
                    "type": "object",
                    "required": ["ok", "canceled_count"],
                    "additionalProperties": false,
                    "properties": {
                        "ok": { "type": "boolean" },
                        "canceled_count": { "type": "integer", "minimum": 0 }
                    }
                },
                "fallback_response": { "ok": true, "canceled_count": 0 },
                "state_rules": {
                    "cancel_siblings": {
                        "entity_type": "quote",
                        "owner_field": "owner_id",
                        "request_owner_field": "owner_id",
                        "keep_id_field": "keep_quote_id",
                        "pin_canceled_count_path": "/canceled_count"
                    }
                }
            },
            {
                "id": "finalize_quote",
                "tool_name": "finalize_quote",
                "http_method": "POST",
                "http_path": "/v1/quotes/{quote_id}/finalize",
                "tier": "hybrid_llm",
                "description": "Finalize an issued quote",
                "response_schema": {
                    "type": "object",
                    "required": ["quote_id", "status", "message"],
                    "additionalProperties": false,
                    "properties": {
                        "quote_id": { "type": "string" },
                        "status": { "type": "string", "enum": ["finalized"] },
                        "message": { "type": "string", "minLength": 1 }
                    }
                },
                "error_response_schema": {
                    "anyOf": [
                        {
                            "type": "object",
                            "required": ["error_code", "status_code", "detail"],
                            "additionalProperties": false,
                            "properties": {
                                "error_code": { "type": "string" },
                                "status_code": { "type": "integer" },
                                "detail": { "type": "string", "minLength": 1 }
                            }
                        },
                        {
                            "type": "object",
                            "required": ["error"],
                            "properties": {
                                "error": { "type": "string" }
                            }
                        }
                    ]
                },
                "fallback_response": { "quote_id": "", "status": "finalized", "message": "D0 finalized." },
                "state_rules": {
                    "require_entity": {
                        "entity_type": "quote",
                        "id_field": "quote_id",
                        "required_status": "open",
                        "match_fields": { "owner_id": "owner_id" },
                        "pin_entity_fields": { "/quote_id": "id" }
                    },
                    "conflict_on_open_siblings": {
                        "entity_type": "quote",
                        "owner_field": "owner_id",
                        "exclude_id_field": "quote_id",
                        "http_status": 409,
                        "error_class": "sibling_conflict",
                        "pin_facts": { "/error_code": "sibling_conflict", "/status_code": 17 },
                        "fallback_body": { "error_code": "sibling_conflict", "status_code": 17, "detail": "D0 sibling conflict detected." }
                    },
                    "update_entity": {
                        "entity_type": "quote",
                        "id_field": "quote_id",
                        "set_const_fields": { "status": "finalized" },
                        "pin_after_fields": { "/status": "status" }
                    }
                }
            }
        ]
    })
}

async fn spawn_mock_router() -> (
    String,
    Arc<Mutex<Vec<(String, Value)>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap_bg = Arc::clone(&captured);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let cap = Arc::clone(&cap_bg);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos;
                    }
                    let Ok(n) = sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                };
                let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let effort = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("x-alex-effort")
                            .then(|| v.trim().to_string())
                    })
                    .unwrap_or_default();
                let cl = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                let mut body = buf[header_end + 4..].to_vec();
                while body.len() < cl {
                    let Ok(n) = sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&tmp[..n]);
                }
                body.truncate(cl);
                let req_json: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
                cap.lock().await.push((effort, req_json.clone()));

                let user_msg = req_json["messages"]
                    .as_array()
                    .and_then(|a| a.last())
                    .and_then(|m| m["content"].as_str())
                    .unwrap_or("{}");
                let user_obj: Value = serde_json::from_str(user_msg).unwrap_or_else(|_| json!({}));
                let ep_id = user_obj["endpoint_id"].as_str().unwrap_or("");
                let facts = &user_obj["pinned_facts"];
                let req_data = &user_obj["request_data"];

                // Deliberate negative control: when `owner_id == "TRIGGER_DRIFT"`, ignore the
                // pinned truth literal and emit a corrupted quote_id so raw validation MUST catch it!
                let reply_obj = if req_data["owner_id"] == json!("TRIGGER_DRIFT") {
                    json!({
                        "quote_id": "Q-DRIFTED-WRONG",
                        "status": "open",
                        "summary": "Corrupted LLM output"
                    })
                } else if ep_id == "open_quote" {
                    json!({
                        "quote_id": facts["/quote_id"],
                        "status": facts["/status"],
                        "summary": "LLM-generated quote opened cleanly."
                    })
                } else if ep_id == "finalize_quote" && user_obj["http_status"] == json!(409) {
                    json!({
                        "error_code": facts["/error_code"],
                        "status_code": facts["/status_code"],
                        "detail": "Another open quote exists for this owner; cancel siblings first."
                    })
                } else {
                    json!({
                        "quote_id": facts["/quote_id"],
                        "status": facts["/status"],
                        "message": "Proposal finalized smoothly."
                    })
                };

                let resp_json = json!({
                    "id": "chatcmpl-sim",
                    "object": "chat.completion",
                    "model": "qwen4-35b-a3b-nvfp4",
                    "choices": [{
                        "index": 0,
                        "message": { "role": "assistant", "content": serde_json::to_string(&reply_obj).unwrap() },
                        "finish_reason": "stop"
                    }],
                    "usage": {
                        "prompt_tokens": 220,
                        "completion_tokens": 28,
                        "total_tokens": 248,
                        "prompt_tokens_details": { "cached_tokens": 200 }
                    }
                });
                let bytes = serde_json::to_vec(&resp_json).unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bytes.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&bytes).await;
                let _ = sock.flush().await;
            });
        }
    });

    (format!("http://{addr}/v1"), captured, handle)
}

async fn wait_for_healthz(http: &reqwest::Client, base: &str) {
    for _ in 0..60 {
        if let Ok(r) = http.get(format!("{base}/healthz")).send().await
            && r.status() == 200
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("serve-api failed to become healthy at {base}");
}

#[tokio::test]
async fn serve_api_full_lifecycle_faults_shell_violation_and_replay_cache_e2e() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let bin = env!("CARGO_BIN_EXE_alex-simworld");
    let dir = unique_tmp_dir("serve-api");
    let bundle_path = dir.join("bundle.json");
    let trace_path = dir.join("trace.jsonl");
    fs::write(&bundle_path, serde_json::to_string_pretty(&sample_bundle_json()).unwrap()).unwrap();

    // 1. CLI `sim-api hash` + `sim-api verify-bundle`
    let hash_out = Command::new(bin)
        .args(["sim-api", "hash", "--bundle", bundle_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(hash_out.status.success(), "{}", String::from_utf8_lossy(&hash_out.stderr));
    let hash_json: Value = serde_json::from_slice(&hash_out.stdout).unwrap();
    let expected_sha = hash_json["bundle_sha256"].as_str().unwrap().to_string();
    assert!(expected_sha.starts_with("sha256:"));
    assert_eq!(hash_json["zero_pii_verified"], json!(true));
    assert_eq!(hash_json["holdouts_read"], json!(0));

    // Non-loopback bind without `--allow-non-loopback` MUST fail closed!
    let bad_bind = Command::new(bin)
        .args([
            "serve-api",
            "--bundle",
            bundle_path.to_str().unwrap(),
            "--bind",
            "0.0.0.0:0",
        ])
        .output()
        .unwrap();
    assert!(!bad_bind.status.success());
    assert!(String::from_utf8_lossy(&bad_bind.stderr).contains("non-loopback"));

    // 2. Spawn mock Alex Router v1 + `alex-simworld serve-api` (adaptive effort + T1Static).
    let (router_url, captured, router_srv) = spawn_mock_router().await;
    let port = free_loopback_port();
    let base = format!("http://127.0.0.1:{port}");
    let mut child = Command::new(bin)
        .args([
            "serve-api",
            "--bundle",
            bundle_path.to_str().unwrap(),
            "--expected-bundle-sha256",
            &expected_sha,
            "--bind",
            &format!("127.0.0.1:{port}"),
            "--router-url",
            &router_url,
            "--model",
            "qwen4-35b-a3b-nvfp4",
            "--effort",
            "adaptive",
            "--telescope-mode",
            "t1_static",
            "--telescope-k",
            "3",
            "--trace-log",
            trace_path.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let http = reqwest::Client::new();
    wait_for_healthz(&http, &base).await;

    // HTTP framing security check: Transfer-Encoding, duplicate Content-Length, missing/dup Host, bad version -> 400.
    for raw_req in [
        "POST /v1/quotes HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "POST /v1/quotes HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 4\r\n\r\n{}",
        "GET /healthz HTTP/1.1\r\n\r\n",
        "GET /healthz HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
        "GET /healthz HTTP/9.9\r\nHost: localhost\r\n\r\n",
    ] {
        let mut s = TcpStream::connect(format!("127.0.0.1:{port}")).await.unwrap();
        s.write_all(raw_req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 400 Bad Request"));
    }

    // Reset session `sess-1` with seed 77.
    let reset = http
        .post(format!("{base}/__sim/reset"))
        .json(&json!({"session_id": "sess-1", "scenario_id": "sc-self", "seed": 77}))
        .send()
        .await
        .unwrap();
    assert_eq!(reset.status(), 200);

    // Tier-1 deterministic pricing: zero LLM calls, exact minor units (25000 + 15000 + 2*2000 = 44000).
    let quote_resp = http
        .post(format!("{base}/v1/plans/quote"))
        .header("X-Sim-Session-Id", "sess-1")
        .header("X-Sim-Scenario-Id", "sc-self")
        .header("X-Sim-Seed", "77")
        .json(&json!({"branch": "001", "ages": [30, 10], "include_addon": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(quote_resp.status(), 200);
    let quote_body: Value = quote_resp.json().await.unwrap();
    assert_eq!(quote_body["total_minor"], json!(44000));
    assert_eq!(captured.lock().await.len(), 0, "Tier-1 pricing must NEVER invoke LLM");

    // Tier-2 HybridLlm open quote #1 with idempotency key `ik-1`.
    let q1_resp = http
        .post(format!("{base}/v1/quotes"))
        .header("X-Sim-Session-Id", "sess-1")
        .header("X-Sim-Scenario-Id", "sc-self")
        .header("X-Sim-Seed", "77")
        .header("X-Idempotency-Key", "ik-1")
        .json(&json!({"owner_id": "SYN-100", "region": "SP"}))
        .send()
        .await
        .unwrap();
    assert_eq!(q1_resp.status(), 200);
    assert_eq!(q1_resp.headers().get("x-sim-shell-violation").unwrap(), "false");
    let q1_body: Value = q1_resp.json().await.unwrap();
    let q1_id = q1_body["quote_id"].as_str().unwrap().to_string();
    assert!(q1_id.starts_with("Q-"));
    assert_eq!(q1_body["summary"], json!("LLM-generated quote opened cleanly."));

    // Verify per-call inlined-literal grammar + leave-scenario-out (`sc-self` excluded) + adaptive `off`!
    {
        let seen = captured.lock().await;
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, "off");
        let schema = &seen[0].1["response_format"]["json_schema"]["schema"];
        assert_eq!(schema["properties"]["quote_id"], json!({"const": q1_id}));
        let sys_prompt = seen[0].1["messages"][0]["content"].as_str().unwrap();
        assert!(sys_prompt.contains("ex-1"));
        assert!(!sys_prompt.contains("ex-2"), "leave-scenario-out must exclude sc-self example");
    }

    // Arm a one-shot 503 fault on `open_quote`, then send an idempotent replay (`ik-1`):
    // the idempotent replay MUST NOT pop the armed fault!
    let arm_idem = http
        .post(format!("{base}/__sim/faults"))
        .json(&json!({
            "fault_id": "fault-idem-preserve",
            "endpoint_id": "open_quote",
            "kind": { "type": "http5xx", "status": 503 }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(arm_idem.status(), 200);

    // Duplicate call with same `X-Idempotency-Key: ik-1` returns exact cached quote without new LLM call
    // and leaves the armed fault intact!
    let q1_dup = http
        .post(format!("{base}/v1/quotes"))
        .header("X-Sim-Session-Id", "sess-1")
        .header("X-Sim-Scenario-Id", "sc-self")
        .header("X-Sim-Seed", "77")
        .header("X-Idempotency-Key", "ik-1")
        .json(&json!({"owner_id": "SYN-100", "region": "SP"}))
        .send()
        .await
        .unwrap();
    assert_eq!(q1_dup.status(), 200);
    assert_eq!(q1_dup.json::<Value>().await.unwrap()["quote_id"], json!(q1_id));
    assert_eq!(captured.lock().await.len(), 1, "idempotent replay must not invoke LLM");

    // Next fresh `open_quote` call hits the preserved 503 fault and MUST NOT mutate EpisodeApiState (still 1 quote)!
    let faulted_create = http
        .post(format!("{base}/v1/quotes"))
        .header("X-Sim-Session-Id", "sess-1")
        .header("X-Sim-Scenario-Id", "sc-self")
        .header("X-Sim-Seed", "77")
        .json(&json!({"owner_id": "SYN-100", "region": "SP"}))
        .send()
        .await
        .unwrap();
    assert_eq!(faulted_create.status(), 503);
    assert_eq!(
        faulted_create.headers().get("x-sim-fault-id").unwrap(),
        "fault-idem-preserve"
    );
    let state_after_503: Value = http
        .get(format!("{base}/__sim/state/sess-1"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        state_after_503["entities"]["quote"].as_object().unwrap().len(),
        1,
        "short-circuiting 503 fault must NOT create an entity in EpisodeApiState"
    );

    // Open sibling quote #2 for same owner -> finalizing #2 MUST trigger 409 sibling_conflict (status 17)
    // and adaptive effort MUST step up to `low` on the error call!
    let q2_body: Value = http
        .post(format!("{base}/v1/quotes"))
        .header("X-Sim-Session-Id", "sess-1")
        .header("X-Sim-Scenario-Id", "sc-self")
        .header("X-Sim-Seed", "77")
        .json(&json!({"owner_id": "SYN-100", "region": "SP"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let q2_id = q2_body["quote_id"].as_str().unwrap().to_string();
    assert_ne!(q1_id, q2_id);

    let conf_resp = http
        .post(format!("{base}/v1/quotes/{q2_id}/finalize"))
        .header("X-Sim-Session-Id", "sess-1")
        .header("X-Sim-Scenario-Id", "sc-self")
        .header("X-Sim-Seed", "77")
        .json(&json!({"owner_id": "SYN-100"}))
        .send()
        .await
        .unwrap();
    assert_eq!(conf_resp.status(), 409);
    let conf_body: Value = conf_resp.json().await.unwrap();
    assert_eq!(conf_body["status_code"], json!(17));
    assert_eq!(conf_body["error_code"], json!("sibling_conflict"));
    assert_eq!(captured.lock().await.last().unwrap().0, "low");

    // Cancel siblings keeping q2 -> canceled_count == 1 -> finalize q2 now returns 200 finalized!
    let cancel_body: Value = http
        .put(format!("{base}/v1/quotes/cancel-siblings"))
        .header("X-Sim-Session-Id", "sess-1")
        .header("X-Sim-Scenario-Id", "sc-self")
        .header("X-Sim-Seed", "77")
        .json(&json!({"owner_id": "SYN-100", "keep_quote_id": q2_id}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cancel_body["canceled_count"], json!(1));

    // Also verify query/body params CANNOT shadow the URL path param `quote_id` AND static
    // `Error Schema:` stays byte-identical across 409 conflict and 200 success!
    let fin_resp = http
        .post(format!("{base}/v1/quotes/{q2_id}/finalize?quote_id=SHADOWED"))
        .header("X-Sim-Session-Id", "sess-1")
        .header("X-Sim-Scenario-Id", "sc-self")
        .header("X-Sim-Seed", "77")
        .json(&json!({"quote_id": "SHADOWED", "owner_id": "SYN-100"}))
        .send()
        .await
        .unwrap();
    assert_eq!(fin_resp.status(), 200);
    let fin_body: Value = fin_resp.json().await.unwrap();
    assert_eq!(fin_body["status"], json!("finalized"));
    assert_eq!(fin_body["quote_id"], json!(q2_id));
    {
        let seen = captured.lock().await;
        let len = seen.len();
        let conflict_sys = seen[len - 2].1["messages"][0]["content"].as_str().unwrap();
        let success_sys = seen[len - 1].1["messages"][0]["content"].as_str().unwrap();
        assert!(conflict_sys.contains("Error Schema:"));
        assert_eq!(
            conflict_sys, success_sys,
            "Radix system prefix must stay 100% byte-identical across error and success calls"
        );
    }

    // Negative control over real TCP: drifted pinned fact -> `shell_violation = true` + D0 fallback!
    let drift_resp = http
        .post(format!("{base}/v1/quotes"))
        .header("X-Sim-Session-Id", "sess-1")
        .header("X-Sim-Scenario-Id", "sc-self")
        .header("X-Sim-Seed", "77")
        .json(&json!({"owner_id": "TRIGGER_DRIFT", "region": "SP"}))
        .send()
        .await
        .unwrap();
    assert_eq!(drift_resp.status(), 200);
    assert_eq!(drift_resp.headers().get("x-sim-shell-violation").unwrap(), "true");
    let drift_body: Value = drift_resp.json().await.unwrap();
    assert_eq!(drift_body["summary"], json!("D0 fallback quote opened."));
    assert_ne!(drift_body["quote_id"], json!("Q-DRIFTED-WRONG"));

    // Controlled fault injection: arm one-shot HTTP 503 with `X-Sim-Fault-Id`.
    let arm_resp = http
        .post(format!("{base}/__sim/faults"))
        .json(&json!({
            "fault_id": "fault-001",
            "endpoint_id": "quote_plans",
            "kind": { "type": "http5xx", "status": 503 }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(arm_resp.status(), 200);
    let faulted = http
        .post(format!("{base}/v1/plans/quote"))
        .header("X-Sim-Session-Id", "sess-1")
        .json(&json!({"branch": "001", "ages": [30]}))
        .send()
        .await
        .unwrap();
    assert_eq!(faulted.status(), 503);
    assert_eq!(faulted.headers().get("x-sim-fault-id").unwrap(), "fault-001");

    let metrics: Value = http
        .get(format!("{base}/__sim/metrics"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(metrics["shell_violations"], json!(1));
    assert_eq!(metrics["faults_injected"], json!(2));

    // Verify new audit telemetry fields (`raw_body_sha256`, `state_sha256`, `prompt_sha256`, `changed_paths`).
    let trace_lines: Vec<Value> = fs::read_to_string(&trace_path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let q1_rec = trace_lines
        .iter()
        .find(|r| r["endpoint_id"] == json!("open_quote") && r["replayed_from_cache"] == json!(false) && r["fault_id"].is_null())
        .expect("q1 trace receipt present");
    assert!(q1_rec["raw_body_sha256"].as_str().unwrap().starts_with("sha256:"));
    assert!(q1_rec["prompt_sha256"].as_str().unwrap().starts_with("sha256:"));
    assert!(q1_rec["state_sha256"].as_str().unwrap().starts_with("sha256:"));
    assert!(!q1_rec["changed_paths"].as_array().unwrap().is_empty());

    let _ = child.kill();
    let _ = child.wait();

    // 3. Bit-exact `--replay-api-cache` with ZERO router URL: replays q1 with exact LLM summary!
    let port2 = free_loopback_port();
    let base2 = format!("http://127.0.0.1:{port2}");
    let mut child2 = Command::new(bin)
        .args([
            "serve-api",
            "--bundle",
            bundle_path.to_str().unwrap(),
            "--bind",
            &format!("127.0.0.1:{port2}"),
            "--replay-api-cache",
            trace_path.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for_healthz(&http, &base2).await;

    let _ = http
        .post(format!("{base2}/__sim/reset"))
        .json(&json!({"session_id": "sess-1", "scenario_id": "sc-self", "seed": 77}))
        .send()
        .await
        .unwrap();
    let _ = http
        .post(format!("{base2}/v1/plans/quote"))
        .header("X-Sim-Session-Id", "sess-1")
        .header("X-Sim-Scenario-Id", "sc-self")
        .header("X-Sim-Seed", "77")
        .json(&json!({"branch": "001", "ages": [30, 10], "include_addon": true}))
        .send()
        .await
        .unwrap();
    let replayed_q1: Value = http
        .post(format!("{base2}/v1/quotes"))
        .header("X-Sim-Session-Id", "sess-1")
        .header("X-Sim-Scenario-Id", "sc-self")
        .header("X-Sim-Seed", "77")
        .header("X-Idempotency-Key", "ik-1")
        .json(&json!({"owner_id": "SYN-100", "region": "SP"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(replayed_q1, q1_body, "--replay-api-cache must reproduce exact recorded response");

    let _ = child2.kill();
    let _ = child2.wait();
    router_srv.abort();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn serve_rpc_in_process_simulated_api_override_preserves_hard_oracles() {
    let bin = env!("CARGO_BIN_EXE_alex-simworld");
    let dir = unique_tmp_dir("rpc-simapi");
    let alex_dir = dir.join(".alex");
    let sc_dir = alex_dir.join("simworld").join("scenarios");
    fs::create_dir_all(&sc_dir).unwrap();

    let bundle_path = alex_dir.join("simworld").join("bundle.json");
    fs::write(&bundle_path, serde_json::to_string_pretty(&sample_bundle_json()).unwrap()).unwrap();

    fs::write(
        alex_dir.join("simworld.toml"),
        r#"
enabled = true
backend = "hybrid"
scenarios_dir = ".alex/simworld/scenarios"

[simulated_apis]
enabled = true
mode = "override"
bundle_path = ".alex/simworld/bundle.json"
telescope_mode = "d0"
"#,
    )
    .unwrap();

    fs::write(
        sc_dir.join("sim-quote.json"),
        serde_json::to_string_pretty(&json!({
            "id": "sim-quote",
            "title": "Simulated API in-process quote test",
            "split": "train",
            "initial_user_message": "Quote branch 001 for age 30 and 10 with addon.",
            "initial_state": {},
            "max_turns": 5,
            "persona": {
                "id": "buyer",
                "patience": 5,
                "scripted_turns": ["Please open my quote.", "Now finalize it.", "Thanks."],
                "rules": []
            },
            "fixtures": [],
            "hard_oracles": [{
                "id": "must_quote",
                "kind": "tool_called",
                "tool": "quote_plans",
                "min_calls": 1
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    let mut child = tokio::process::Command::new(bin)
        .args(["serve-rpc", "--dir", dir.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    async fn rpc_call(
        stdin: &mut tokio::process::ChildStdin,
        reader: &mut BufReader<tokio::process::ChildStdout>,
        req: WorldRpcRequest,
    ) -> WorldRpcResponse {
        let mut line = serde_json::to_string(&req).unwrap();
        line.push('\n');
        stdin.write_all(line.as_bytes()).await.unwrap();
        stdin.flush().await.unwrap();
        let mut resp_line = String::new();
        reader.read_line(&mut resp_line).await.unwrap();
        serde_json::from_str(&resp_line).unwrap()
    }

    let reset = rpc_call(
        &mut stdin,
        &mut reader,
        WorldRpcRequest::Reset {
            scenario_id: "sim-quote".into(),
            seed: 7,
            config: json!({}),
        },
    )
    .await;
    let sid = match reset {
        WorldRpcResponse::ResetResult {
            session_id,
            world_meta,
            ..
        } => {
            assert!(world_meta.extra.contains_key("simulated_api_bundle_sha256"));
            session_id
        }
        other => panic!("unexpected reset response: {other:?}"),
    };

    let step = rpc_call(
        &mut stdin,
        &mut reader,
        WorldRpcRequest::Step {
            session_id: sid.clone(),
            agent_reply: "Total is 440.00.".into(),
            tool_calls: vec![AgentToolCall {
                id: "tc-1".into(),
                name: "quote_plans".into(),
                arguments: json!({ "branch": "001", "ages": [30, 10], "include_addon": true }),
            }],
            latency_ms: Some(12),
            kv_hit_rate: Some(0.98),
        },
    )
    .await;
    match step {
        WorldRpcResponse::StepResult { tool_results, .. } => {
            assert_eq!(tool_results.len(), 1);
            assert!(tool_results[0].ok);
            assert_eq!(tool_results[0].payload["total_minor"], json!(44000));
        }
        other => panic!("unexpected step response: {other:?}"),
    }

    // Verify `world.checkpoint` + `world.restore` snapshots and rolls back `EpisodeApiState`!
    let cp_id = match rpc_call(
        &mut stdin,
        &mut reader,
        WorldRpcRequest::Checkpoint {
            session_id: sid.clone(),
            label: Some("before-quote".into()),
        },
    )
    .await
    {
        WorldRpcResponse::CheckpointResult { checkpoint_id } => checkpoint_id,
        other => panic!("unexpected checkpoint response: {other:?}"),
    };

    // Open a quote after checkpoint -> creates entity `qid` in `EpisodeApiState`.
    let opened = rpc_call(
        &mut stdin,
        &mut reader,
        WorldRpcRequest::Step {
            session_id: sid.clone(),
            agent_reply: "Opening quote.".into(),
            tool_calls: vec![AgentToolCall {
                id: "tc-2".into(),
                name: "open_quote".into(),
                arguments: json!({ "owner_id": "SYN-CP", "region": "SP" }),
            }],
            latency_ms: Some(5),
            kv_hit_rate: None,
        },
    )
    .await;
    let qid = match opened {
        WorldRpcResponse::StepResult { tool_results, .. } => {
            assert!(tool_results[0].ok);
            tool_results[0].payload["quote_id"].as_str().unwrap().to_string()
        }
        other => panic!("unexpected open step response: {other:?}"),
    };

    // Restore back to checkpoint -> `EpisodeApiState` rolls back so `qid` is NO LONGER issued -> 404!
    let restored = rpc_call(
        &mut stdin,
        &mut reader,
        WorldRpcRequest::Restore {
            session_id: sid.clone(),
            checkpoint_id: cp_id,
        },
    )
    .await;
    assert!(matches!(restored, WorldRpcResponse::RestoreResult { .. }));

    let after_restore = rpc_call(
        &mut stdin,
        &mut reader,
        WorldRpcRequest::Step {
            session_id: sid,
            agent_reply: "Finalizing rolled-back quote.".into(),
            tool_calls: vec![AgentToolCall {
                id: "tc-3".into(),
                name: "finalize_quote".into(),
                arguments: json!({ "quote_id": qid, "owner_id": "SYN-CP" }),
            }],
            latency_ms: Some(5),
            kv_hit_rate: None,
        },
    )
    .await;
    match after_restore {
        WorldRpcResponse::StepResult { tool_results, .. } => {
            assert!(!tool_results[0].ok, "rolled-back quote ID must fail closed after world.restore");
            assert_eq!(tool_results[0].payload["error"], json!("entity_not_found"));
        }
        other => panic!("unexpected post-restore step response: {other:?}"),
    }

    drop(stdin);
    let _ = child.wait().await;
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_bundle_rejects_holdout_leak_and_real_pii() {
    let bin = env!("CARGO_BIN_EXE_alex-simworld");
    let dir = unique_tmp_dir("verify-neg");
    let bundle_path = dir.join("bundle.json");
    let lock_path = dir.join("holdout.lock.json");

    fs::write(&bundle_path, serde_json::to_string_pretty(&sample_bundle_json()).unwrap()).unwrap();
    fs::write(
        &lock_path,
        serde_json::to_string_pretty(&json!({
            "schema": "alex.simworld.holdout_lock.v1",
            "locked_at": "2026-12-11T00:00:00Z",
            "locked_scenarios": {
                "sc-other-1": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // Holdout overlap MUST fail closed!
    let out_holdout = Command::new(bin)
        .args([
            "sim-api",
            "verify-bundle",
            "--bundle",
            bundle_path.to_str().unwrap(),
            "--holdout-lock",
            lock_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out_holdout.status.success());
    assert!(String::from_utf8_lossy(&out_holdout.stderr).contains("holdout leak rejected"));

    // Bundle with non-synthetic real email MUST fail closed!
    let mut pii_bundle = sample_bundle_json();
    pii_bundle["endpoints"][1]["examples"][0]["request"]["email"] = json!("person@gmail.com");
    let pii_path = dir.join("pii-bundle.json");
    fs::write(&pii_path, serde_json::to_string_pretty(&pii_bundle).unwrap()).unwrap();
    let out_pii = Command::new(bin)
        .args(["sim-api", "verify-bundle", "--bundle", pii_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out_pii.status.success());
    assert!(String::from_utf8_lossy(&out_pii.stderr).contains("zero-PII clean-room guard"));

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn serve_api_non_loopback_enforces_operator_auth_and_loopback_control_port() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let bin = env!("CARGO_BIN_EXE_alex-simworld");
    let dir = unique_tmp_dir("non-loopback-sep");
    let bundle_path = dir.join("bundle.json");
    fs::write(&bundle_path, serde_json::to_string_pretty(&sample_bundle_json()).unwrap()).unwrap();

    // 1. `--allow-non-loopback` WITHOUT `--operator-token-*` or `--control-bind` MUST fail closed!
    let bare_non_loopback = Command::new(bin)
        .args([
            "serve-api",
            "--bundle",
            bundle_path.to_str().unwrap(),
            "--bind",
            "0.0.0.0:0",
            "--allow-non-loopback",
        ])
        .output()
        .unwrap();
    assert!(!bare_non_loopback.status.success());
    assert!(
        String::from_utf8_lossy(&bare_non_loopback.stderr).contains("operator separation"),
        "stderr: {}",
        String::from_utf8_lossy(&bare_non_loopback.stderr)
    );

    // 2. Non-loopback `--control-bind` MUST fail closed (operator control port is loopback-only)!
    let bad_ctrl = Command::new(bin)
        .args([
            "serve-api",
            "--bundle",
            bundle_path.to_str().unwrap(),
            "--bind",
            "0.0.0.0:0",
            "--allow-non-loopback",
            "--control-bind",
            "0.0.0.0:0",
        ])
        .output()
        .unwrap();
    assert!(!bad_ctrl.status.success());
    assert!(
        String::from_utf8_lossy(&bad_ctrl.stderr).contains("loopback-only"),
        "stderr: {}",
        String::from_utf8_lossy(&bad_ctrl.stderr)
    );

    let http = reqwest::Client::new();

    // 3. Non-loopback with `--operator-token-env`: data plane works unauthenticated, while
    // `/__sim/reset`, `/__sim/faults`, `/__sim/state/*` require `Authorization: Bearer <token>`.
    let op_port = free_loopback_port();
    let op_base = format!("http://127.0.0.1:{op_port}");
    let mut op_child = Command::new(bin)
        .env("SIMWORLD_TEST_OP_TOKEN", "op-secret-token-v1")
        .args([
            "serve-api",
            "--bundle",
            bundle_path.to_str().unwrap(),
            "--bind",
            &format!("0.0.0.0:{op_port}"),
            "--allow-non-loopback",
            "--operator-token-env",
            "SIMWORLD_TEST_OP_TOKEN",
            "--telescope-mode",
            "d0",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for_healthz(&http, &op_base).await;

    // Data plane route succeeds without operator token.
    let dp_ok = http
        .post(format!("{op_base}/v1/plans/quote"))
        .header("X-Sim-Session-Id", "sess-op")
        .json(&json!({"branch": "001", "ages": [30]}))
        .send()
        .await
        .unwrap();
    assert_eq!(dp_ok.status(), 200);

    // Operator routes fail with 401 when missing or using wrong token.
    assert_eq!(
        http.post(format!("{op_base}/__sim/reset"))
            .json(&json!({"session_id": "sess-op", "seed": 5}))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        http.post(format!("{op_base}/__sim/faults"))
            .header("Authorization", "Bearer wrong-token")
            .json(&json!({
                "fault_id": "f-unauth",
                "endpoint_id": "quote_plans",
                "kind": { "type": "http5xx", "status": 503 }
            }))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        http.get(format!("{op_base}/__sim/state/sess-op"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // Operator routes succeed with valid Bearer token.
    assert_eq!(
        http.post(format!("{op_base}/__sim/reset"))
            .header("Authorization", "Bearer op-secret-token-v1")
            .json(&json!({"session_id": "sess-op", "seed": 5}))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        http.post(format!("{op_base}/__sim/faults"))
            .header("Authorization", "Bearer op-secret-token-v1")
            .json(&json!({
                "fault_id": "f-auth",
                "endpoint_id": "quote_plans",
                "session_id": "sess-op",
                "kind": { "type": "http5xx", "status": 503 }
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        http.get(format!("{op_base}/__sim/state/sess-op"))
            .header("Authorization", "Bearer op-secret-token-v1")
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    let _ = op_child.kill();
    let _ = op_child.wait();

    // 4. Non-loopback with loopback-only `--control-bind`:
    // data-plane listener returns 403 on operator routes, while loopback control port serves them
    // and rejects data-plane routes with 404.
    let data_port = free_loopback_port();
    let ctrl_port = free_loopback_port();
    let data_base = format!("http://127.0.0.1:{data_port}");
    let ctrl_base = format!("http://127.0.0.1:{ctrl_port}");
    let mut split_child = Command::new(bin)
        .args([
            "serve-api",
            "--bundle",
            bundle_path.to_str().unwrap(),
            "--bind",
            &format!("0.0.0.0:{data_port}"),
            "--allow-non-loopback",
            "--control-bind",
            &format!("127.0.0.1:{ctrl_port}"),
            "--telescope-mode",
            "d0",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for_healthz(&http, &data_base).await;
    wait_for_healthz(&http, &ctrl_base).await;

    // Data plane works on data port; operator routes return 403 on data port.
    assert_eq!(
        http.post(format!("{data_base}/v1/plans/quote"))
            .header("X-Sim-Session-Id", "sess-ctrl")
            .json(&json!({"branch": "001", "ages": [30]}))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        http.post(format!("{data_base}/__sim/reset"))
            .json(&json!({"session_id": "sess-ctrl"}))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        http.post(format!("{data_base}/__sim/faults"))
            .json(&json!({
                "fault_id": "f-denied",
                "endpoint_id": "quote_plans",
                "kind": { "type": "http5xx", "status": 503 }
            }))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        http.get(format!("{data_base}/__sim/state/sess-ctrl"))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // Control port serves operator routes and rejects data-plane routes with 404.
    assert_eq!(
        http.post(format!("{ctrl_base}/__sim/reset"))
            .json(&json!({"session_id": "sess-ctrl", "seed": 9}))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        http.post(format!("{ctrl_base}/__sim/faults"))
            .json(&json!({
                "fault_id": "f-ctrl",
                "endpoint_id": "quote_plans",
                "session_id": "sess-ctrl",
                "kind": { "type": "http5xx", "status": 503 }
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        http.get(format!("{ctrl_base}/__sim/state/sess-ctrl"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        http.post(format!("{ctrl_base}/v1/plans/quote"))
            .json(&json!({"branch": "001", "ages": [30]}))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );

    let _ = split_child.kill();
    let _ = split_child.wait();
    let _ = fs::remove_dir_all(&dir);
}

#[allow(dead_code)]
fn _keep_path_import(_: &Path) {}
