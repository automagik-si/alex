//! End-to-end real-TCP loopback tests for Alex Router v1 (`plugins/router`):
//! 1. Frozen SHA-256 config verification (fail-closed on mismatch) & R0-R4 preset validation.
//! 2. Prompt-tail effort routing (byte-identical Radix KV system prefix) & streaming `StemKey-256`
//!    Spin-Loop early-exit + `effort=off` finalization.
//! 3. Deterministic coding verifier cascade (`high` -> verify -> `xhigh` -> heavy ONLY on 2nd fail)
//!    and fail-closed refusal of untrusted per-request `verifier_cmd`.
//! 4. Hard-math shared-Radix `maj@3` (2/3 local win vs 0/3 heavy escalation) + JSONL receipt audit.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use alex_router::cascade::AlexRouterRuntime;
use alex_router::config::{EffortLevel, RouterConfig};
use alex_router::server::RouterHttpServer;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

fn unique_tmp_dir(label: &str) -> PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "alex-router-{label}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Minimal real-TCP mock OpenAI/SGLang server capturing every incoming JSON request body.
async fn spawn_mock_engine<F>(
    handler: F,
) -> (
    String,
    Arc<Mutex<Vec<Value>>>,
    tokio::task::JoinHandle<()>,
)
where
    F: Fn(usize, &Value) -> MockResponse + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_bg = Arc::clone(&captured);
    let handler = Arc::new(handler);
    let call_seq = Arc::new(AtomicUsize::new(0));

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let cap = Arc::clone(&captured_bg);
            let h = Arc::clone(&handler);
            let seq = Arc::clone(&call_seq);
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
                let head = String::from_utf8_lossy(&buf[..header_end]);
                let content_len = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                let mut body = buf[header_end + 4..].to_vec();
                while body.len() < content_len {
                    let Ok(n) = sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&tmp[..n]);
                }
                body.truncate(content_len);
                let req_json: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
                cap.lock().await.push(req_json.clone());
                let idx = seq.fetch_add(1, Ordering::SeqCst);

                match h(idx, &req_json) {
                    MockResponse::Json(v) => {
                        let bytes = serde_json::to_vec(&v).unwrap();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            bytes.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(&bytes).await;
                        let _ = sock.flush().await;
                    }
                    MockResponse::SseChunks(chunks) => {
                        let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                        if sock.write_all(head.as_bytes()).await.is_err() {
                            return;
                        }
                        for c in chunks {
                            let line = format!("data: {c}\n\n");
                            let frame = format!("{:x}\r\n{line}\r\n", line.len());
                            if sock.write_all(frame.as_bytes()).await.is_err() {
                                return;
                            }
                            let _ = sock.flush().await;
                            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                        }
                        let _ = sock.write_all(b"0\r\n\r\n").await;
                        let _ = sock.flush().await;
                    }
                }
            });
        }
    });

    (format!("http://{addr}"), captured, handle)
}

enum MockResponse {
    Json(Value),
    SseChunks(Vec<String>),
}

#[test]
fn frozen_config_sha256_fails_closed_and_enforces_cascade_caps() {
    let dir = unique_tmp_dir("config-hash");
    let cfg = RouterConfig::preset(
        "R3",
        "http://127.0.0.1:8000".into(),
        "qwen4-35b-a3b-nvfp4".into(),
        Some("http://127.0.0.1:8001".into()),
        Some("heavy-open-weight".into()),
    )
    .unwrap();
    let hash_mem = cfg.canonical_sha256().unwrap();
    assert!(hash_mem.starts_with("sha256:"));
    assert_eq!(hash_mem.len(), 7 + 64);

    let toml_path = dir.join("router.toml");
    fs::write(&toml_path, toml::to_string_pretty(&cfg).unwrap()).unwrap();
    let loaded = RouterConfig::load(&toml_path).unwrap();
    assert_eq!(loaded.canonical_sha256().unwrap(), hash_mem);

    // Mismatched expected SHA-256 MUST fail closed!
    let err = AlexRouterRuntime::new(
        loaded.clone(),
        Some("sha256:0000000000000000000000000000000000000000000000000000000000000000"),
        None,
        false,
    )
    .err()
    .expect("mismatched config SHA-256 must fail closed");
    assert!(format!("{err:#}").contains("SHA-256 mismatch"));

    // Locked cascade cap: max_local_attempts > 2 or max_heavy_attempts > 1 MUST fail closed!
    let mut bad_local = loaded.clone();
    bad_local.cascade.max_local_attempts = 3;
    assert!(bad_local.validate().is_err());

    let mut bad_heavy = loaded;
    bad_heavy.cascade.max_heavy_attempts = 2;
    assert!(bad_heavy.validate().is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn prompt_tail_effort_preserves_radix_prefix_and_spin_loop_cuts_sse_early() {
    let emitted_chunks = Arc::new(AtomicUsize::new(0));
    let emitted_bg = Arc::clone(&emitted_chunks);

    let (primary_url, captured, srv_handle) = spawn_mock_engine(move |_idx, req| {
        let last_content = req["messages"]
            .as_array()
            .and_then(|a| a.last())
            .and_then(|m| m["content"].as_str())
            .unwrap_or("");
        let thinking = req["chat_template_kwargs"]["enable_thinking"]
            .as_bool()
            .unwrap_or(true);

        // Finalization pass (effort=off after spin-loop cut):
        if !thinking && last_content.contains("Provide your concise final answer") {
            return MockResponse::Json(json!({
                "id": "chatcmpl-fin",
                "object": "chat.completion",
                "model": "qwen4-35b-a3b-nvfp4",
                "choices": [{
                    "index": 0,
                    "message": { "role": "assistant", "content": "Concise finalized answer: 7" },
                    "finish_reason": "stop"
                }],
                "usage": { "prompt_tokens": 120, "completion_tokens": 12, "total_tokens": 132 }
            }));
        }

        // Trigger a runaway repetitive `<think>` SSE stream on "LOOP_TRIGGER":
        if last_content.contains("LOOP_TRIGGER") {
            let loop_unit = "Wait let me recheck modulo 13 arithmetic for k=7 again because maybe I miscounted the remainder step when dividing by 13. ";
            let mut chunks = Vec::new();
            for i in 0..30 {
                emitted_bg.fetch_add(1, Ordering::SeqCst);
                chunks.push(
                    json!({
                        "id": "chatcmpl-loop",
                        "choices": [{
                            "index": 0,
                            "delta": { "reasoning_content": loop_unit },
                            "finish_reason": if i == 29 { json!("length") } else { Value::Null }
                        }]
                    })
                    .to_string(),
                );
            }
            chunks.push("[DONE]".into());
            return MockResponse::SseChunks(chunks);
        }

        MockResponse::Json(json!({
            "id": "chatcmpl-ok",
            "object": "chat.completion",
            "model": "qwen4-35b-a3b-nvfp4",
            "choices": [{
                "index": 0,
                "message": { "role": "assistant", "content": "Lisbon" },
                "finish_reason": "stop"
            }],
            "usage": {
                "prompt_tokens": 80,
                "completion_tokens": 6,
                "total_tokens": 86,
                "prompt_tokens_details": { "cached_tokens": 78 }
            }
        }))
    })
    .await;

    let mut cfg = RouterConfig::preset(
        "R2",
        primary_url,
        "qwen4-35b-a3b-nvfp4".into(),
        None,
        None,
    )
    .unwrap();
    cfg.spin_loop.window_chars = 120;
    cfg.spin_loop.min_think_chars = 240;
    cfg.spin_loop.consecutive_hits = 2;
    let expected_sha = cfg.canonical_sha256().unwrap();

    let runtime = Arc::new(
        AlexRouterRuntime::new(cfg, Some(&expected_sha), None, false).unwrap(),
    );
    let server = RouterHttpServer::bind("127.0.0.1:0", Arc::clone(&runtime))
        .await
        .unwrap();
    let router_addr = server.local_addr();
    let router_task = tokio::spawn(async move {
        let _ = server.serve().await;
    });

    let http = reqwest::Client::new();

    // 1. `/healthz` reports frozen config SHA-256 and arm metadata.
    let health = http
        .get(format!("http://{router_addr}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), 200);
    assert_eq!(
        health
            .headers()
            .get("x-alex-router-config-sha256")
            .unwrap()
            .to_str()
            .unwrap(),
        expected_sha
    );

    // 2. Easy query -> `effort=low`, immutable system prefix preserved, `paired.py` fields populated!
    let easy_resp = http
        .post(format!("http://{router_addr}/v1/chat/completions"))
        .header("X-Alex-Item-ID", "aime25-001")
        .json(&json!({
            "messages": [
                {"role": "system", "content": "SHARED_RADIX_PREFIX_V1"},
                {"role": "user", "content": "What is the capital of Portugal?"}
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(easy_resp.status(), 200);
    assert_eq!(easy_resp.headers().get("x-alex-effort").unwrap(), "low");
    assert_eq!(easy_resp.headers().get("x-alex-spin-loop-cut").unwrap(), "false");
    let easy_body: Value = easy_resp.json().await.unwrap();
    assert_eq!(easy_body["alex_receipt"]["radix_prefix_preserved"], json!(true));
    assert_eq!(easy_body["alex_receipt"]["config_sha256"], json!(expected_sha));
    assert_eq!(easy_body["alex_receipt"]["router_config_sha256"], json!(expected_sha));
    assert_eq!(easy_body["alex_receipt"]["item_id"], json!("aime25-001"));
    assert_eq!(easy_body["alex_receipt"]["arm"], json!("R2"));
    assert_eq!(easy_body["alex_receipt"]["effort_tier"], json!("low"));
    assert_eq!(easy_body["alex_receipt"]["cached_tokens"], json!(78));
    assert_eq!(easy_body["alex_receipt"]["cascade_attempts"], json!(1));

    // 3. Runaway `<think>` SSE stream -> Spin-Loop aborts early and finalizes cleanly at effort=off!
    let loop_resp = http
        .post(format!("http://{router_addr}/v1/chat/completions"))
        .json(&json!({
            "messages": [
                {"role": "system", "content": "SHARED_RADIX_PREFIX_V1"},
                {"role": "user", "content": "Find the remainder modulo 13. LOOP_TRIGGER"}
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(loop_resp.status(), 200);
    assert_eq!(loop_resp.headers().get("x-alex-spin-loop-cut").unwrap(), "true");
    let loop_body: Value = loop_resp.json().await.unwrap();
    assert_eq!(loop_body["alex_receipt"]["spin_loop_cut"], json!(true));
    assert_eq!(
        loop_body["choices"][0]["message"]["content"],
        json!("Concise finalized answer: 7")
    );

    // Verify system message prefix was 100% byte-identical across ALL upstream calls!
    let seen = captured.lock().await;
    assert!(seen.len() >= 3);
    for req in seen.iter() {
        assert_eq!(req["messages"][0]["content"], json!("SHARED_RADIX_PREFIX_V1"));
    }

    router_task.abort();
    srv_handle.abort();
}

#[tokio::test]
async fn coding_verifier_cascade_and_math_maj3_escalation_e2e() {
    let dir = unique_tmp_dir("cascade-e2e");
    let receipt_log = dir.join("receipts.jsonl");

    // Mock primary engine:
    // - Coding prompts: returns BAD on `effort=high` (attempt 1); on `effort=xhigh` (attempt 2),
    //   returns FIXED_OK unless prompt contains "ALWAYS_FAIL_LOCAL".
    // - Math prompts: on "MAJ_WIN" returns 42, 42, 17 across seeds 1..3; on "MAJ_SPLIT" returns
    //   11, 22, 33 across seeds 1..3 (0/3 disagreement -> heavy escalation!).
    let (primary_url, _, primary_srv) = spawn_mock_engine(|_idx, req| {
        let msgs = req["messages"].as_array().unwrap();
        let combined = msgs
            .iter()
            .filter_map(|m| m["content"].as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let seed = req.get("seed").and_then(Value::as_u64).unwrap_or(1);

        let reply = if combined.contains("MAJ_WIN") {
            match seed {
                1 | 2 => "Solving... \\boxed{42}".to_string(),
                _ => "Solving... \\boxed{17}".to_string(),
            }
        } else if combined.contains("MAJ_SPLIT") {
            format!("Attempt {seed}: \\boxed{{{}}}", seed * 11)
        } else if combined.contains("<alex_effort>xhigh</alex_effort>")
            && !combined.contains("ALWAYS_FAIL_LOCAL")
        {
            "def solve(): return 'FIXED_OK'".to_string()
        } else {
            "def solve(): return 'BROKEN'".to_string()
        };

        MockResponse::Json(json!({
            "id": "chatcmpl-primary",
            "object": "chat.completion",
            "model": "qwen4-35b-a3b-nvfp4",
            "choices": [{
                "index": 0,
                "message": { "role": "assistant", "content": reply },
                "finish_reason": "stop"
            }],
            "usage": { "prompt_tokens": 100, "completion_tokens": 25, "total_tokens": 125 }
        }))
    })
    .await;

    let (heavy_url, heavy_captured, heavy_srv) = spawn_mock_engine(|_idx, _req| {
        MockResponse::Json(json!({
            "id": "chatcmpl-heavy",
            "object": "chat.completion",
            "model": "heavy-open-weight",
            "choices": [{
                "index": 0,
                "message": { "role": "assistant", "content": "HEAVY_SOLVED: \\boxed{999} FIXED_OK" },
                "finish_reason": "stop"
            }],
            "usage": { "prompt_tokens": 150, "completion_tokens": 40, "total_tokens": 190 }
        }))
    })
    .await;

    let mut cfg = RouterConfig::preset(
        "R3",
        primary_url,
        "qwen4-35b-a3b-nvfp4".into(),
        Some(heavy_url),
        Some("heavy-open-weight".into()),
    )
    .unwrap();
    cfg.cascade.code_verifier_cmd = Some(vec![
        "python3".into(),
        "-c".into(),
        "import sys; s=sys.stdin.read(); sys.exit(0 if 'FIXED_OK' in s else 1)".into(),
    ]);
    let runtime = Arc::new(
        AlexRouterRuntime::new(cfg, None, Some(receipt_log.clone()), false).unwrap(),
    );

    // 1. Coding cascade Case B: fails at `high` (attempt 1), succeeds at `xhigh` (attempt 2), 0 heavy!
    let code_local = runtime
        .route_chat_completion(
            json!({
                "messages": [{"role": "user", "content": "Implement `def solve():` and pass pytest."}]
            }),
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(code_local.receipt.initial_effort, EffortLevel::High);
    assert_eq!(code_local.receipt.final_effort, EffortLevel::Xhigh);
    assert_eq!(code_local.receipt.local_attempts, 2);
    assert_eq!(code_local.receipt.heavy_attempts, 0);
    assert!(!code_local.receipt.escalated);
    assert_eq!(heavy_captured.lock().await.len(), 0);

    // 2. Coding cascade Case C: fails twice locally -> escalates to heavy (max 2 local + 1 heavy)!
    let code_esc = runtime
        .route_chat_completion(
            json!({
                "messages": [{"role": "user", "content": "Implement `def solve():` for pytest ALWAYS_FAIL_LOCAL"}]
            }),
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(code_esc.receipt.local_attempts, 2);
    assert_eq!(code_esc.receipt.heavy_attempts, 1);
    assert!(code_esc.receipt.escalated);
    assert_eq!(
        code_esc.receipt.escalation_reason.as_deref(),
        Some("code_verifier_failed_2x")
    );
    assert_eq!(code_esc.receipt.backend, "heavy");
    assert_eq!(heavy_captured.lock().await.len(), 1);

    // 3. Hard-math maj@3: 2/3 local agreement -> NO heavy escalation!
    let math_win = runtime
        .route_chat_completion(
            json!({
                "messages": [{"role": "user", "content": "Find the remainder modulo 100. MAJ_WIN"}]
            }),
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert!(!math_win.receipt.escalated);
    assert_eq!(math_win.receipt.heavy_attempts, 0);
    assert_eq!(math_win.receipt.maj_winner.as_deref(), Some("42"));
    assert_eq!(math_win.receipt.maj_votes.len(), 3);
    assert_eq!(heavy_captured.lock().await.len(), 1);

    // 4. Hard-math maj@3: 0/3 complete disagreement -> escalates ONCE to heavy!
    let math_split = runtime
        .route_chat_completion(
            json!({
                "messages": [{"role": "user", "content": "Find the remainder modulo 100. MAJ_SPLIT"}]
            }),
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert!(math_split.receipt.escalated);
    assert_eq!(math_split.receipt.heavy_attempts, 1);
    assert_eq!(
        math_split.receipt.escalation_reason.as_deref(),
        Some("math_maj3_disagreement")
    );
    assert_eq!(math_split.receipt.backend, "heavy");
    assert_eq!(heavy_captured.lock().await.len(), 2);

    // 5. Verify JSONL receipt log recorded all 4 receipts cleanly.
    let log_lines: Vec<String> = fs::read_to_string(&receipt_log)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(log_lines.len(), 4);

    // 6. Security invariant: untrusted per-request `alex_router.verifier_cmd` MUST be ignored
    //    when `allow_request_verifier_cmd == false`!
    let sentinel_file = dir.join("should-not-exist.txt");
    let mut cfg_no_verifier = RouterConfig::preset(
        "R3",
        primary_url_for_sec_check(&runtime),
        "qwen4-35b-a3b-nvfp4".into(),
        None,
        None,
    )
    .unwrap();
    cfg_no_verifier.cascade.code_verifier_cmd = None;
    let rt_sec = AlexRouterRuntime::new(cfg_no_verifier, None, None, false).unwrap();
    let _ = rt_sec
        .route_chat_completion(
            json!({
                "messages": [{"role": "user", "content": "Implement `def solve():` for pytest."}],
                "alex_router": {
                    "verifier_cmd": ["touch", sentinel_file.to_str().unwrap()]
                }
            }),
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert!(
        !sentinel_file.exists(),
        "untrusted per-request verifier_cmd must NEVER execute when allow_request_verifier_cmd=false"
    );

    primary_srv.abort();
    heavy_srv.abort();
    let _ = fs::remove_dir_all(&dir);
}

fn primary_url_for_sec_check(rt: &AlexRouterRuntime) -> String {
    rt.config.primary_engine.base_url.clone()
}

#[test]
fn cli_manifest_preset_config_hash_classify_and_spin_check_e2e() {
    let bin = env!("CARGO_BIN_EXE_alex-router");
    let dir = unique_tmp_dir("cli-e2e");

    // 1. `--alex-manifest`
    let man = std::process::Command::new(bin)
        .arg("--alex-manifest")
        .output()
        .unwrap();
    assert!(man.status.success());
    let man_json: Value = serde_json::from_slice(&man.stdout).unwrap();
    assert_eq!(man_json["binary"], "alex-router");

    // 2. `preset --arm R3` -> write config -> `config-hash --json`
    let preset = std::process::Command::new(bin)
        .args([
            "preset",
            "--arm",
            "R3",
            "--primary-url",
            "http://127.0.0.1:8000",
            "--primary-model",
            "qwen4-35b-a3b-nvfp4",
            "--heavy-url",
            "http://127.0.0.1:8001",
            "--heavy-model",
            "heavy-open-weight",
        ])
        .output()
        .unwrap();
    assert!(preset.status.success());
    let cfg_path = dir.join("r3.toml");
    fs::write(&cfg_path, &preset.stdout).unwrap();

    let hash_out = std::process::Command::new(bin)
        .args(["config-hash", "--config", cfg_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(hash_out.status.success());
    let hash_json: Value = serde_json::from_slice(&hash_out.stdout).unwrap();
    assert_eq!(hash_json["arm_id"], "R3");
    assert!(
        hash_json["config_sha256"]
            .as_str()
            .unwrap()
            .starts_with("sha256:")
    );

    // 3. `classify` on tool turn -> effort=off + grammar_constrained=true
    let cls_out = std::process::Command::new(bin)
        .args([
            "classify",
            "--config",
            cfg_path.to_str().unwrap(),
            "--prompt",
            "Fetch user profile.",
            "--has-tools",
        ])
        .output()
        .unwrap();
    assert!(cls_out.status.success());
    let cls_json: Value = serde_json::from_slice(&cls_out.stdout).unwrap();
    assert_eq!(cls_json["domain"], "tool_schema");
    assert_eq!(cls_json["effort"], "off");
    assert_eq!(cls_json["grammar_constrained"], json!(true));

    // 4. `spin-check` on repetitive trace -> aborted=true
    let trace_path = dir.join("loop.txt");
    let repeated = "Wait let me double check the remainder modulo 13 for k=7 again because maybe I miscounted the remainder step when dividing by 13. ".repeat(12);
    fs::write(&trace_path, format!("<think>{repeated}</think>")).unwrap();
    let spin_out = std::process::Command::new(bin)
        .args([
            "spin-check",
            "--config",
            cfg_path.to_str().unwrap(),
            "--file",
            trace_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(spin_out.status.success());
    let spin_json: Value = serde_json::from_slice(&spin_out.stdout).unwrap();
    assert_eq!(spin_json["aborted"], json!(true));

    let _ = fs::remove_dir_all(&dir);
}
