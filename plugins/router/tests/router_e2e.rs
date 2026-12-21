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
                    MockResponse::RawSseByteChunks(byte_chunks) => {
                        let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                        if sock.write_all(head.as_bytes()).await.is_err() {
                            return;
                        }
                        for raw in byte_chunks {
                            let frame_head = format!("{:x}\r\n", raw.len());
                            if sock.write_all(frame_head.as_bytes()).await.is_err() {
                                return;
                            }
                            if sock.write_all(&raw).await.is_err() {
                                return;
                            }
                            if sock.write_all(b"\r\n").await.is_err() {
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
    RawSseByteChunks(Vec<Vec<u8>>),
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
    rt.config().primary_engine.base_url.clone()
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

#[tokio::test]
async fn fix_first_security_utf8_sse_inline_think_and_verifier_bounds() {
    use alex_router::classify::apply_prompt_tail_effort;

    // 1a. Config validation rejects NaN, Inf, <0, >100 for hard_tail_escalation_cap_pct.
    let mut cfg_bounds = RouterConfig::preset(
        "R3",
        "http://127.0.0.1:8000".into(),
        "qwen4-35b-a3b-nvfp4".into(),
        Some("http://127.0.0.1:8001".into()),
        Some("heavy-open-weight".into()),
    )
    .unwrap();
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.1, 100.1] {
        cfg_bounds.cascade.hard_tail_escalation_cap_pct = bad;
        assert!(
            cfg_bounds.validate().is_err(),
            "hard_tail_escalation_cap_pct={bad} must fail validation"
        );
    }
    for ok in [0.0, 12.0, 100.0] {
        cfg_bounds.cascade.hard_tail_escalation_cap_pct = ok;
        assert!(cfg_bounds.validate().is_ok());
    }

    // 1b. Safe u32::try_from on caller max_tokens (1u64 << 32 must saturate, never wrap to 0!).
    let mut overflow_req = json!({
        "max_tokens": (1u64 << 32),
        "messages": [{"role": "user", "content": "Hello"}]
    });
    let _ = apply_prompt_tail_effort(
        &mut overflow_req,
        EffortLevel::Low,
        false,
        &cfg_bounds.effort_router,
    );
    assert_eq!(
        overflow_req["max_tokens"],
        json!(cfg_bounds.effort_router.tiers.low.max_tokens)
    );

    // 1c. Refuse --allow-request-verifier-cmd on non-loopback bind (fail closed).
    let rt_allow_req = Arc::new(
        AlexRouterRuntime::new(cfg_bounds.clone(), None, None, true).unwrap(),
    );
    let non_loopback_err = RouterHttpServer::bind("0.0.0.0:0", rt_allow_req)
        .await
        .err()
        .expect("non-loopback bind with allow_request_verifier_cmd=true must fail closed");
    assert!(
        format!("{non_loopback_err:#}").contains("loopback"),
        "unexpected error: {non_loopback_err:#}"
    );

    // 2 + 4a + 4b: Mock upstream for split multi-byte UTF-8 SSE, inline <think> cut, and stream:true.
    let (primary_url, captured, srv_handle) = spawn_mock_engine(|_idx, req| {
        let last_content = req["messages"]
            .as_array()
            .and_then(|a| a.last())
            .and_then(|m| m["content"].as_str())
            .unwrap_or("");
        let thinking = req["chat_template_kwargs"]["enable_thinking"]
            .as_bool()
            .unwrap_or(true);

        if last_content.contains("UTF8_SPLIT") {
            let line = format!(
                "data: {}\n\ndata: [DONE]\n\n",
                json!({
                    "id": "chatcmpl-utf8",
                    "choices": [{
                        "index": 0,
                        "delta": { "content": "Answer: π é 🚀" },
                        "finish_reason": "stop"
                    }]
                })
            );
            let bytes = line.into_bytes();
            // Split right in the middle of the multi-byte UTF-8 sequences!
            let pi_pos = bytes
                .windows(2)
                .position(|w| w == [0xCF, 0x80])
                .expect("pi bytes present");
            let rocket_pos = bytes
                .windows(4)
                .position(|w| w == [0xF0, 0x9F, 0x9A, 0x80])
                .expect("rocket bytes present");
            return MockResponse::RawSseByteChunks(vec![
                bytes[..pi_pos + 1].to_vec(),
                bytes[pi_pos + 1..rocket_pos + 2].to_vec(),
                bytes[rocket_pos + 2..].to_vec(),
            ]);
        }

        if !thinking && last_content.contains("Provide your concise final answer") {
            return MockResponse::Json(json!({
                "id": "chatcmpl-inline-fin",
                "object": "chat.completion",
                "model": "qwen4-35b-a3b-nvfp4",
                "choices": [{
                    "index": 0,
                    "message": { "role": "assistant", "content": "Finalized inline answer: 9" },
                    "finish_reason": "stop"
                }],
                "usage": { "prompt_tokens": 90, "completion_tokens": 10, "total_tokens": 100 }
            }));
        }

        if last_content.contains("INLINE_THINK_LOOP") {
            let loop_unit = "INLINE_UNIQUE_NOTE Let me recheck modulo 17 arithmetic for k=9 again because maybe I miscounted the remainder step when dividing by 17. ";
            let mut chunks = vec![
                json!({
                    "id": "chatcmpl-inline",
                    "choices": [{
                        "index": 0,
                        "delta": { "content": "<think>" },
                        "finish_reason": Value::Null
                    }]
                })
                .to_string(),
            ];
            for _ in 0..20 {
                chunks.push(
                    json!({
                        "id": "chatcmpl-inline",
                        "choices": [{
                            "index": 0,
                            "delta": { "content": loop_unit },
                            "finish_reason": Value::Null
                        }]
                    })
                    .to_string(),
                );
            }
            chunks.push("[DONE]".into());
            return MockResponse::SseChunks(chunks);
        }

        if last_content.contains("BIG_VERIFIER_OUT") {
            // >128 KiB output (exceeds 64 KiB OS pipe buffer) to prove concurrent stdin write!
            let big = "x".repeat(160 * 1024);
            return MockResponse::Json(json!({
                "id": "chatcmpl-big",
                "object": "chat.completion",
                "model": "qwen4-35b-a3b-nvfp4",
                "choices": [{
                    "index": 0,
                    "message": { "role": "assistant", "content": big },
                    "finish_reason": "stop"
                }],
                "usage": { "prompt_tokens": 50, "completion_tokens": 500, "total_tokens": 550 }
            }));
        }

        MockResponse::Json(json!({
            "id": "chatcmpl-stream-ok",
            "object": "chat.completion",
            "model": "qwen4-35b-a3b-nvfp4",
            "choices": [{
                "index": 0,
                "message": { "role": "assistant", "content": "Streamed OK" },
                "finish_reason": "stop"
            }],
            "usage": { "prompt_tokens": 40, "completion_tokens": 4, "total_tokens": 44 }
        }))
    })
    .await;

    let mut cfg = RouterConfig::preset(
        "R2",
        primary_url.clone(),
        "qwen4-35b-a3b-nvfp4".into(),
        None,
        None,
    )
    .unwrap();
    cfg.spin_loop.window_chars = 120;
    cfg.spin_loop.min_think_chars = 240;
    cfg.spin_loop.consecutive_hits = 2;

    let runtime = Arc::new(AlexRouterRuntime::new(cfg, None, None, false).unwrap());
    let server = RouterHttpServer::bind("127.0.0.1:0", Arc::clone(&runtime))
        .await
        .unwrap();
    let router_addr = server.local_addr();
    let router_task = tokio::spawn(async move {
        let _ = server.serve().await;
    });

    // 1d. Raw TCP: Transfer-Encoding: chunked and conflicting/duplicate Content-Length -> 400!
    for raw_req in [
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 4\r\n\r\n{}",
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
    ] {
        let mut s = tokio::net::TcpStream::connect(router_addr).await.unwrap();
        s.write_all(raw_req.as_bytes()).await.unwrap();
        s.flush().await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 400 Bad Request"),
            "expected 400 for malformed framing, got: {resp_str}"
        );
    }

    let http = reqwest::Client::new();

    // 2. Split multi-byte UTF-8 across SSE chunks decodes with ZERO U+FFFD corruption.
    let utf8_resp = http
        .post(format!("http://{router_addr}/v1/chat/completions"))
        .json(&json!({
            "messages": [{"role": "user", "content": "Solve carefully UTF8_SPLIT"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(utf8_resp.status(), 200);
    let utf8_body: Value = utf8_resp.json().await.unwrap();
    let utf8_text = utf8_body["choices"][0]["message"]["content"]
        .as_str()
        .unwrap();
    assert_eq!(utf8_text, "Answer: π é 🚀");
    assert!(!utf8_text.contains('\u{FFFD}'));

    // 4a. Client `stream: true` receives valid OpenAI SSE (`chat.completion.chunk` + `[DONE]`).
    let sse_resp = http
        .post(format!("http://{router_addr}/v1/chat/completions"))
        .json(&json!({
            "stream": true,
            "messages": [{"role": "user", "content": "What is 2+2?"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), 200);
    assert!(
        sse_resp
            .headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("text/event-stream")
    );
    assert!(sse_resp.headers().get("x-alex-effort").is_some());
    let sse_text = sse_resp.text().await.unwrap();
    assert!(sse_text.contains("\"object\":\"chat.completion.chunk\""));
    assert!(sse_text.contains("Streamed OK"));
    assert!(sse_text.contains("\"alex_receipt\""));
    assert!(sse_text.contains("data: [DONE]"));

    // 4b. Inline `<think>` spin-loop cut (empty `reasoning_content`) carries partial_note into finalization.
    let inline_resp = http
        .post(format!("http://{router_addr}/v1/chat/completions"))
        .json(&json!({
            "messages": [{"role": "user", "content": "Find modulo 17. INLINE_THINK_LOOP"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(inline_resp.status(), 200);
    let inline_body: Value = inline_resp.json().await.unwrap();
    assert_eq!(inline_body["alex_receipt"]["spin_loop_cut"], json!(true));
    let seen = captured.lock().await;
    let fin_req = seen
        .iter()
        .rev()
        .find(|r| r["chat_template_kwargs"]["enable_thinking"] == json!(false))
        .expect("finalization pass captured");
    let fin_msgs = fin_req["messages"].as_array().unwrap();
    let assistant_note = fin_msgs
        .iter()
        .find(|m| m["role"] == "assistant")
        .and_then(|m| m["content"].as_str())
        .expect("assistant partial_note message");
    assert!(
        assistant_note.contains("INLINE_UNIQUE_NOTE"),
        "expected inline <think> content in partial_note, got: {assistant_note}"
    );
    drop(seen);

    // 3. Large (>128 KiB) verifier stdin write:
    //    (a) Full stdin consumer completes cleanly with no deadlock (`local_attempts == 1`).
    //    (b) Immediate-exit child (broken pipe / short write) does NOT deadlock AND fails
    //        verification so broken verifiers cannot falsely pass (`local_attempts == 2`).
    let mut cfg_ver = RouterConfig::preset(
        "R3",
        primary_url,
        "qwen4-35b-a3b-nvfp4".into(),
        None,
        None,
    )
    .unwrap();
    cfg_ver.cascade.verifier_timeout_secs = 2;
    cfg_ver.cascade.code_verifier_cmd = Some(vec![
        "python3".into(),
        "-c".into(),
        "import sys; data = sys.stdin.read(); sys.exit(0 if len(data) >= 160 * 1024 else 1)".into(),
    ]);
    let rt_ver = AlexRouterRuntime::new(cfg_ver.clone(), None, None, false).unwrap();
    let big_res = rt_ver
        .route_chat_completion(
            json!({
                "messages": [{"role": "user", "content": "Implement `def solve():` for pytest BIG_VERIFIER_OUT"}]
            }),
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(big_res.receipt.local_attempts, 1);

    let mut cfg_broken_pipe = cfg_ver.clone();
    cfg_broken_pipe.cascade.code_verifier_cmd = Some(vec![
        "python3".into(),
        "-c".into(),
        "import sys; sys.exit(0)".into(),
    ]);
    let rt_broken_pipe = AlexRouterRuntime::new(cfg_broken_pipe, None, None, false).unwrap();
    let bp_res = rt_broken_pipe
        .route_chat_completion(
            json!({
                "messages": [{"role": "user", "content": "Implement `def solve():` for pytest BIG_VERIFIER_OUT"}]
            }),
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        bp_res.receipt.local_attempts, 2,
        "broken-pipe short stdin write must fail verifier pass and trigger retry"
    );

    // Hanging verifier MUST time out cleanly inside verifier_timeout_secs (1s) instead of hanging!
    let mut cfg_hang = cfg_ver;
    cfg_hang.cascade.verifier_timeout_secs = 1;
    cfg_hang.cascade.max_local_attempts = 1;
    cfg_hang.cascade.code_verifier_cmd = Some(vec![
        "python3".into(),
        "-c".into(),
        "import time; time.sleep(10)".into(),
    ]);
    let rt_hang = AlexRouterRuntime::new(cfg_hang, None, None, false).unwrap();
    let t0 = std::time::Instant::now();
    let _ = rt_hang
        .route_chat_completion(
            json!({
                "messages": [{"role": "user", "content": "Implement `def solve():` for pytest BIG_VERIFIER_OUT"}]
            }),
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert!(
        t0.elapsed() < std::time::Duration::from_secs(5),
        "hanging verifier must time out promptly, took {:?}",
        t0.elapsed()
    );

    router_task.abort();
    srv_handle.abort();
}

fn parse_sse_data_events(raw: &str) -> Vec<String> {
    raw.lines()
        .filter_map(|line| line.strip_prefix("data:").map(|d| d.trim().to_string()))
        .filter(|d| !d.is_empty())
        .collect()
}

#[tokio::test]
async fn sse_stream_includes_tool_call_index_created_timestamp_and_separate_usage_chunk() {
    let (primary_url, _, srv_handle) = spawn_mock_engine(|_idx, _req| {
        MockResponse::SseChunks(vec![
            json!({
                "id": "chatcmpl-tc-1",
                "created": 1730000123u64,
                "choices": [{
                    "index": 0,
                    "delta": {
                        "tool_calls": [
                            {"index": 0, "id": "call_a", "type": "function", "function": {"name": "get_", "arguments": "{\"k\":"}},
                            {"index": 1, "id": "call_b", "type": "function", "function": {"name": "add", "arguments": "[1,"}}
                        ]
                    },
                    "finish_reason": Value::Null
                }]
            })
            .to_string(),
            json!({
                "id": "chatcmpl-tc-1",
                "created": 1730000123u64,
                "choices": [{
                    "index": 0,
                    "delta": {
                        "tool_calls": [
                            {"index": 0, "function": {"name": "weather", "arguments": "\"nyc\"}"}},
                            {"index": 1, "function": {"arguments": "2]"}}
                        ]
                    },
                    "finish_reason": "tool_calls"
                }]
            })
            .to_string(),
            json!({
                "id": "chatcmpl-tc-1",
                "created": 1730000123u64,
                "choices": [],
                "usage": {
                    "prompt_tokens": 55,
                    "completion_tokens": 19,
                    "total_tokens": 74,
                    "prompt_tokens_details": { "cached_tokens": 40 }
                }
            })
            .to_string(),
            "[DONE]".into(),
        ])
    })
    .await;

    let cfg = RouterConfig::preset(
        "R2",
        primary_url,
        "qwen4-35b-a3b-nvfp4".into(),
        None,
        None,
    )
    .unwrap();
    let runtime = Arc::new(AlexRouterRuntime::new(cfg, None, None, false).unwrap());
    let server = RouterHttpServer::bind("127.0.0.1:0", Arc::clone(&runtime))
        .await
        .unwrap();
    let router_addr = server.local_addr();
    let router_task = tokio::spawn(async move {
        let _ = server.serve().await;
    });

    let http = reqwest::Client::new();

    // 1. stream: true WITHOUT stream_options.include_usage -> 2 chunks + [DONE], NO usage field,
    //    `created` on every chunk, and `index` on every delta.tool_calls[i].
    let resp_no_usage = http
        .post(format!("http://{router_addr}/v1/chat/completions"))
        .json(&json!({
            "stream": true,
            "tools": [{"type": "function", "function": {"name": "get_weather"}}],
            "messages": [{"role": "user", "content": "Weather in NYC and add 1+2."}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_no_usage.status(), 200);
    let events = parse_sse_data_events(&resp_no_usage.text().await.unwrap());
    assert_eq!(events.len(), 3, "expected 2 chunks + [DONE], got: {events:?}");
    assert_eq!(events[2], "[DONE]");

    let c1: Value = serde_json::from_str(&events[0]).unwrap();
    let c2: Value = serde_json::from_str(&events[1]).unwrap();
    assert_eq!(c1["created"], json!(1730000123u64));
    assert_eq!(c2["created"], json!(1730000123u64));
    assert!(c1.get("usage").is_none(), "chunk1 must not include usage");
    assert!(
        c2.get("usage").is_none(),
        "chunk2 must not include usage when stream_options.include_usage is absent"
    );
    assert_eq!(c2["choices"][0]["finish_reason"], json!("tool_calls"));
    assert!(c2.get("alex_receipt").is_some());

    let tcs = c1["choices"][0]["delta"]["tool_calls"].as_array().unwrap();
    assert_eq!(tcs.len(), 2);
    assert_eq!(tcs[0]["index"], json!(0));
    assert_eq!(tcs[0]["id"], json!("call_a"));
    assert_eq!(tcs[0]["function"]["name"], json!("get_weather"));
    assert_eq!(tcs[0]["function"]["arguments"], json!("{\"k\":\"nyc\"}"));
    assert_eq!(tcs[1]["index"], json!(1));
    assert_eq!(tcs[1]["id"], json!("call_b"));
    assert_eq!(tcs[1]["function"]["name"], json!("add"));
    assert_eq!(tcs[1]["function"]["arguments"], json!("[1,2]"));

    // 2. stream: true WITH stream_options.include_usage: true -> separate final usage chunk
    //    with `choices: []`, `created`, and `usage` right before `[DONE]`.
    let resp_with_usage = http
        .post(format!("http://{router_addr}/v1/chat/completions"))
        .json(&json!({
            "stream": true,
            "stream_options": { "include_usage": true },
            "tools": [{"type": "function", "function": {"name": "get_weather"}}],
            "messages": [{"role": "user", "content": "Weather in NYC and add 1+2."}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_with_usage.status(), 200);
    let events_u = parse_sse_data_events(&resp_with_usage.text().await.unwrap());
    assert_eq!(
        events_u.len(),
        4,
        "expected 2 completion chunks + 1 usage chunk + [DONE], got: {events_u:?}"
    );
    assert_eq!(events_u[3], "[DONE]");

    let u1: Value = serde_json::from_str(&events_u[0]).unwrap();
    let u2: Value = serde_json::from_str(&events_u[1]).unwrap();
    let u3: Value = serde_json::from_str(&events_u[2]).unwrap();
    assert_eq!(u1["created"], json!(1730000123u64));
    assert_eq!(u2["created"], json!(1730000123u64));
    assert_eq!(u3["created"], json!(1730000123u64));
    assert!(u1.get("usage").is_none());
    assert!(u2.get("usage").is_none());
    assert_eq!(u3["object"], json!("chat.completion.chunk"));
    assert_eq!(u3["choices"], json!([]));
    assert_eq!(u3["usage"]["prompt_tokens"], json!(55));
    assert_eq!(u3["usage"]["completion_tokens"], json!(19));
    assert_eq!(u3["usage"]["total_tokens"], json!(74));

    router_task.abort();
    srv_handle.abort();
}

#[tokio::test]
async fn downstream_write_timeout_releases_permit_and_bounds_503_overload() {
    let huge_payload = "Z".repeat(16 * 1024 * 1024);
    let (primary_url, _, srv_handle) = spawn_mock_engine(move |_idx, req| {
        let last = req["messages"]
            .as_array()
            .and_then(|a| a.last())
            .and_then(|m| m["content"].as_str())
            .unwrap_or("");
        let text = if last.contains("STALL_HUGE") {
            huge_payload.clone()
        } else {
            "FAST_OK".to_string()
        };
        MockResponse::Json(json!({
            "id": "chatcmpl-wt",
            "object": "chat.completion",
            "created": 1730000500u64,
            "model": "qwen4-35b-a3b-nvfp4",
            "choices": [{
                "index": 0,
                "message": { "role": "assistant", "content": text },
                "finish_reason": "stop"
            }],
            "usage": { "prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15 }
        }))
    })
    .await;

    let cfg = RouterConfig::preset(
        "R2",
        primary_url,
        "qwen4-35b-a3b-nvfp4".into(),
        None,
        None,
    )
    .unwrap();
    let runtime = Arc::new(AlexRouterRuntime::new(cfg, None, None, false).unwrap());
    let server = RouterHttpServer::bind("127.0.0.1:0", Arc::clone(&runtime))
        .await
        .unwrap()
        .with_max_concurrent_conns(1)
        .with_write_timeout(std::time::Duration::from_millis(200));
    let router_addr = server.local_addr();
    let router_task = tokio::spawn(async move {
        let _ = server.serve().await;
    });

    // 1. Open stalled client socket #1, send complete request for 16 MiB body, and NEVER read!
    let t0 = std::time::Instant::now();
    let mut stalled_sock = tokio::net::TcpStream::connect(router_addr).await.unwrap();
    let req_body = serde_json::to_vec(&json!({
        "messages": [{"role": "user", "content": "STALL_HUGE"}]
    }))
    .unwrap();
    let raw_req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        req_body.len()
    );
    stalled_sock.write_all(raw_req.as_bytes()).await.unwrap();
    stalled_sock.write_all(&req_body).await.unwrap();
    stalled_sock.flush().await.unwrap();

    // Give server a moment to acquire the sole permit and start writing the 16 MiB response.
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;

    // 2. While stalled client holds the permit, a concurrent request receives 503 overload cleanly.
    let mut overload_sock = tokio::net::TcpStream::connect(router_addr).await.unwrap();
    let _ = overload_sock
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await;
    let mut overload_buf = Vec::new();
    overload_sock.read_to_end(&mut overload_buf).await.unwrap();
    let overload_str = String::from_utf8_lossy(&overload_buf);
    assert!(
        overload_str.starts_with("HTTP/1.1 503 Service Unavailable"),
        "concurrent request while sole permit is occupied must receive 503, got: {overload_str}"
    );
    assert!(overload_str.contains("server_overload"));

    // 3. Even though `stalled_sock` is STILL OPEN and never read from, the 200ms write timeout
    //    must terminate the stalled write and release the permit promptly!
    let http = reqwest::Client::new();
    let mut recovered = false;
    for _ in 0..30 {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let mut probe_sock = tokio::net::TcpStream::connect(router_addr).await.unwrap();
        let _ = probe_sock
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await;
        let mut probe_buf = Vec::new();
        probe_sock.read_to_end(&mut probe_buf).await.unwrap();
        if String::from_utf8_lossy(&probe_buf).starts_with("HTTP/1.1 200 OK") {
            let fast_resp = http
                .post(format!("http://{router_addr}/v1/chat/completions"))
                .json(&json!({ "messages": [{"role": "user", "content": "FAST"}] }))
                .send()
                .await
                .unwrap();
            assert_eq!(fast_resp.status(), 200);
            let body: Value = fast_resp.json().await.unwrap();
            assert_eq!(body["choices"][0]["message"]["content"], json!("FAST_OK"));
            recovered = true;
            break;
        }
    }
    assert!(
        recovered,
        "stalled client write must time out and release MAX_CONCURRENT_HTTP_CONNS permit"
    );
    assert!(
        t0.elapsed() < std::time::Duration::from_secs(5),
        "write timeout recovery took too long: {:?}",
        t0.elapsed()
    );
    drop(stalled_sock);

    router_task.abort();
    srv_handle.abort();
}

#[tokio::test]
async fn upstream_sse_robustness_bounds_eof_choices_n_and_usage_distinction() {
    let (primary_url, _, srv_handle) = spawn_mock_engine(|_idx, req| {
        let last = req["messages"]
            .as_array()
            .and_then(|a| a.last())
            .and_then(|m| m["content"].as_str())
            .unwrap_or("");
        let thinking = req["chat_template_kwargs"]["enable_thinking"]
            .as_bool()
            .unwrap_or(true);

        if last.contains("HUGE_TC_INDEX") {
            return MockResponse::SseChunks(vec![
                json!({
                    "id": "chatcmpl-huge-tc",
                    "choices": [{
                        "index": 0,
                        "delta": {
                            "tool_calls": [{
                                "index": 999_999_999u64,
                                "id": "call_oom",
                                "function": { "name": "boom", "arguments": "{}" }
                            }]
                        },
                        "finish_reason": "tool_calls"
                    }]
                })
                .to_string(),
                "[DONE]".into(),
            ]);
        }

        if last.contains("UNMARKED_EOF") {
            // Sends partial delta with finish_reason: null and drops connection (no [DONE]).
            return MockResponse::SseChunks(vec![
                json!({
                    "id": "chatcmpl-trunc",
                    "choices": [{
                        "index": 0,
                        "delta": { "content": "truncated mid-sentence" },
                        "finish_reason": Value::Null
                    }]
                })
                .to_string(),
            ]);
        }

        if last.contains("EMPTY_EOF") {
            return MockResponse::SseChunks(vec![]);
        }

        if last.contains("FINISH_WITHOUT_DONE") {
            return MockResponse::SseChunks(vec![
                json!({
                    "id": "chatcmpl-fin-only",
                    "choices": [{
                        "index": 0,
                        "delta": { "content": "complete without done" },
                        "finish_reason": "stop"
                    }]
                })
                .to_string(),
            ]);
        }

        if last.contains("MULTI_CHOICE_SSE") {
            return MockResponse::SseChunks(vec![
                json!({
                    "id": "chatcmpl-multi",
                    "choices": [{
                        "index": 1,
                        "delta": { "content": "alt-A-" },
                        "finish_reason": Value::Null
                    }]
                })
                .to_string(),
                json!({
                    "id": "chatcmpl-multi",
                    "choices": [{
                        "index": 0,
                        "delta": { "content": "main-A-" },
                        "finish_reason": Value::Null
                    }]
                })
                .to_string(),
                json!({
                    "id": "chatcmpl-multi",
                    "choices": [
                        { "index": 1, "delta": { "content": "alt-B" }, "finish_reason": "stop" },
                        { "index": 0, "delta": { "content": "main-B" }, "finish_reason": "stop" }
                    ]
                })
                .to_string(),
                "[DONE]".into(),
            ]);
        }

        if last.contains("MEASURED_ZERO_USAGE") {
            return MockResponse::SseChunks(vec![
                json!({
                    "id": "chatcmpl-zero",
                    "choices": [{
                        "index": 0,
                        "delta": { "content": "Measured zero token payload" },
                        "finish_reason": "stop"
                    }]
                })
                .to_string(),
                json!({
                    "id": "chatcmpl-zero",
                    "choices": [],
                    "usage": {
                        "prompt_tokens": 0,
                        "completion_tokens": 0,
                        "total_tokens": 0
                    }
                })
                .to_string(),
                "[DONE]".into(),
            ]);
        }

        if !thinking && last.contains("Provide your concise final answer") {
            return MockResponse::Json(json!({
                "id": "chatcmpl-spin-fin",
                "object": "chat.completion",
                "model": "qwen4-35b-a3b-nvfp4",
                "choices": [{
                    "index": 0,
                    "message": { "role": "assistant", "content": "Finalized 7" },
                    "finish_reason": "stop"
                }],
                "usage": { "prompt_tokens": 110, "completion_tokens": 8, "total_tokens": 118 }
            }));
        }

        if last.contains("SPIN_NO_USAGE") {
            let loop_unit = "Wait let me recheck modulo 13 arithmetic for k=7 again because maybe I miscounted the remainder step when dividing by 13. ";
            let mut chunks = Vec::new();
            for _ in 0..20 {
                chunks.push(
                    json!({
                        "id": "chatcmpl-spin",
                        "choices": [{
                            "index": 0,
                            "delta": { "reasoning_content": loop_unit },
                            "finish_reason": Value::Null
                        }]
                    })
                    .to_string(),
                );
            }
            chunks.push("[DONE]".into());
            return MockResponse::SseChunks(chunks);
        }

        MockResponse::Json(json!({
            "id": "chatcmpl-default",
            "object": "chat.completion",
            "model": "qwen4-35b-a3b-nvfp4",
            "choices": [{
                "index": 0,
                "message": { "role": "assistant", "content": "ok" },
                "finish_reason": "stop"
            }],
            "usage": { "prompt_tokens": 5, "completion_tokens": 1, "total_tokens": 6 }
        }))
    })
    .await;

    let mut cfg = RouterConfig::preset(
        "R2",
        primary_url.clone(),
        "qwen4-35b-a3b-nvfp4".into(),
        None,
        None,
    )
    .unwrap();
    cfg.spin_loop.window_chars = 120;
    cfg.spin_loop.min_think_chars = 240;
    cfg.spin_loop.consecutive_hits = 2;

    let runtime = Arc::new(AlexRouterRuntime::new(cfg.clone(), None, None, false).unwrap());
    let server = RouterHttpServer::bind("127.0.0.1:0", Arc::clone(&runtime))
        .await
        .unwrap();
    let router_addr = server.local_addr();
    let router_task = tokio::spawn(async move {
        let _ = server.serve().await;
    });
    let http = reqwest::Client::new();

    // 3a. Out-of-bounds tool_calls[].index rejected fail-closed (no OOM).
    let tc_err = http
        .post(format!("http://{router_addr}/v1/chat/completions"))
        .json(&json!({"messages": [{"role": "user", "content": "HUGE_TC_INDEX"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(tc_err.status(), 502);
    let tc_body: Value = tc_err.json().await.unwrap();
    assert!(
        tc_body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("exceeds maximum"),
        "unexpected error: {tc_body}"
    );

    // 3b. Unmarked upstream EOF (partial & empty) rejected; explicit finish_reason accepted.
    for marker in ["UNMARKED_EOF", "EMPTY_EOF"] {
        let eof_resp = http
            .post(format!("http://{router_addr}/v1/chat/completions"))
            .json(&json!({"messages": [{"role": "user", "content": marker}]}))
            .send()
            .await
            .unwrap();
        assert_eq!(eof_resp.status(), 502, "{marker} must fail as upstream error");
        let eof_body: Value = eof_resp.json().await.unwrap();
        assert!(
            eof_body["error"]["message"]
                .as_str()
                .unwrap()
                .contains("EOF without finish_reason or [DONE]"),
            "unexpected EOF error for {marker}: {eof_body}"
        );
    }
    let fin_only = http
        .post(format!("http://{router_addr}/v1/chat/completions"))
        .json(&json!({"messages": [{"role": "user", "content": "FINISH_WITHOUT_DONE"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(fin_only.status(), 200);
    let fin_body: Value = fin_only.json().await.unwrap();
    assert_eq!(
        fin_body["choices"][0]["message"]["content"],
        json!("complete without done")
    );

    // 3c. Request n > 1 and n == 0 rejected with 400; interleaved choice.index SSE stays separated.
    for bad_n in [json!(2), json!(0), json!("2")] {
        let bad_n_resp = http
            .post(format!("http://{router_addr}/v1/chat/completions"))
            .json(&json!({
                "n": bad_n,
                "messages": [{"role": "user", "content": "hello"}]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_n_resp.status(), 400, "n={bad_n} must return 400");
    }
    assert!(
        runtime
            .route_chat_completion(
                json!({"n": 2, "messages": [{"role": "user", "content": "hello"}]}),
                None,
                None,
                None,
            )
            .await
            .is_err()
    );

    let multi_resp = http
        .post(format!("http://{router_addr}/v1/chat/completions"))
        .json(&json!({"messages": [{"role": "user", "content": "MULTI_CHOICE_SSE"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(multi_resp.status(), 200);
    let multi_body: Value = multi_resp.json().await.unwrap();
    assert_eq!(multi_body["choices"].as_array().unwrap().len(), 2);
    assert_eq!(multi_body["choices"][0]["index"], json!(0));
    assert_eq!(multi_body["choices"][0]["message"]["content"], json!("main-A-main-B"));
    assert_eq!(multi_body["choices"][1]["index"], json!(1));
    assert_eq!(multi_body["choices"][1]["message"]["content"], json!("alt-A-alt-B"));

    // 3d. Measured 0 tokens vs missing first-pass usage on spin-loop cut.
    let zero_done = runtime
        .route_chat_completion(
            json!({"messages": [{"role": "user", "content": "MEASURED_ZERO_USAGE"}]}),
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(zero_done.receipt.prompt_tokens, 0);
    assert_eq!(zero_done.receipt.completion_tokens, 0);
    assert!(!zero_done.receipt.usage_incomplete);
    assert!(!zero_done.receipt.first_pass_usage_missing);
    assert!(!zero_done.receipt.usage_estimated);
    assert!(zero_done.response_json["usage"].get("usage_incomplete").is_none());
    assert!(zero_done.response_json["usage"].get("first_pass_usage_missing").is_none());

    // Spin-loop cut (`cut_and_finalize`): pass 1 aborted before upstream sent usage!
    let spin_fin_done = runtime
        .route_chat_completion(
            json!({"messages": [{"role": "user", "content": "Find modulo 13. SPIN_NO_USAGE"}]}),
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert!(spin_fin_done.receipt.spin_loop_cut);
    assert!(spin_fin_done.receipt.usage_incomplete);
    assert!(spin_fin_done.receipt.first_pass_usage_missing);
    assert!(spin_fin_done.receipt.usage_estimated);
    assert_eq!(
        spin_fin_done.response_json["usage"]["first_pass_usage_missing"],
        json!(true)
    );
    assert_eq!(
        spin_fin_done.response_json["usage"]["usage_incomplete"],
        json!(true)
    );

    // Spin-loop cut (`abort_only`): missing usage distinguished cleanly from measured 0 tokens!
    let mut cfg_abort = cfg;
    cfg_abort.spin_loop.action = "abort_only".into();
    let rt_abort = AlexRouterRuntime::new(cfg_abort, None, None, false).unwrap();
    let spin_abort_done = rt_abort
        .route_chat_completion(
            json!({"messages": [{"role": "user", "content": "Find modulo 13. SPIN_NO_USAGE"}]}),
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert!(spin_abort_done.receipt.spin_loop_cut);
    assert_eq!(spin_abort_done.receipt.prompt_tokens, 0);
    assert!(spin_abort_done.receipt.usage_incomplete);
    assert!(spin_abort_done.receipt.first_pass_usage_missing);
    assert!(spin_abort_done.receipt.usage_estimated);
    assert_eq!(
        spin_abort_done.response_json["usage"]["first_pass_usage_missing"],
        json!(true)
    );

    router_task.abort();
    srv_handle.abort();
}

#[tokio::test]
async fn rolling_escalation_cap_and_readonly_runtime_accessors_e2e() {
    let (primary_url, _, primary_srv) = spawn_mock_engine(|_idx, req| {
        let seed = req.get("seed").and_then(Value::as_u64).unwrap_or(1);
        MockResponse::Json(json!({
            "id": "chatcmpl-p",
            "object": "chat.completion",
            "model": "qwen4-35b-a3b-nvfp4",
            "choices": [{
                "index": 0,
                "message": { "role": "assistant", "content": format!("\\boxed{{{}}}", seed * 100) },
                "finish_reason": "stop"
            }],
            "usage": { "prompt_tokens": 20, "completion_tokens": 5, "total_tokens": 25 }
        }))
    })
    .await;

    let (heavy_url, heavy_captured, heavy_srv) = spawn_mock_engine(|_idx, _req| {
        MockResponse::Json(json!({
            "id": "chatcmpl-h",
            "object": "chat.completion",
            "model": "heavy-open-weight",
            "choices": [{
                "index": 0,
                "message": { "role": "assistant", "content": "\\boxed{42}" },
                "finish_reason": "stop"
            }],
            "usage": { "prompt_tokens": 30, "completion_tokens": 5, "total_tokens": 35 }
        }))
    })
    .await;

    // 1. 0.0% cap blocks heavy escalation immediately; read-only accessors match frozen SHA-256.
    let mut cfg_zero = RouterConfig::preset(
        "R3",
        primary_url.clone(),
        "qwen4-35b-a3b-nvfp4".into(),
        Some(heavy_url.clone()),
        Some("heavy-open-weight".into()),
    )
    .unwrap();
    cfg_zero.cascade.hard_tail_escalation_cap_pct = 0.0;
    let expected_sha = cfg_zero.canonical_sha256().unwrap();
    let rt_zero = AlexRouterRuntime::new(cfg_zero, Some(&expected_sha), None, false).unwrap();
    assert_eq!(rt_zero.config_sha256(), expected_sha);
    assert_eq!(rt_zero.config().arm_id, "R3");
    assert!(!rt_zero.allow_request_verifier_cmd());
    assert_eq!(rt_zero.receipt_log_failures(), 0);

    let capped = rt_zero
        .route_chat_completion(
            json!({"messages": [{"role": "user", "content": "Find the remainder modulo 99."}]}),
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert!(!capped.receipt.escalated);
    assert_eq!(capped.receipt.heavy_attempts, 0);
    assert_eq!(
        capped.receipt.escalation_reason.as_deref(),
        Some("hard_tail_escalation_cap_reached")
    );
    assert_eq!(heavy_captured.lock().await.len(), 0);

    // 2. 1.0% cap (1 per 100 rolling window) allows 1st escalation and caps 2nd.
    let mut cfg_one = RouterConfig::preset(
        "R3",
        primary_url,
        "qwen4-35b-a3b-nvfp4".into(),
        Some(heavy_url),
        Some("heavy-open-weight".into()),
    )
    .unwrap();
    cfg_one.cascade.hard_tail_escalation_cap_pct = 1.0;
    let rt_one = AlexRouterRuntime::new(cfg_one, None, None, false).unwrap();

    let first = rt_one
        .route_chat_completion(
            json!({"messages": [{"role": "user", "content": "Find the remainder modulo 99."}]}),
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert!(first.receipt.escalated);
    assert_eq!(first.receipt.heavy_attempts, 1);

    let second = rt_one
        .route_chat_completion(
            json!({"messages": [{"role": "user", "content": "Find the remainder modulo 99."}]}),
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert!(!second.receipt.escalated);
    assert_eq!(second.receipt.heavy_attempts, 0);
    assert_eq!(
        second.receipt.escalation_reason.as_deref(),
        Some("hard_tail_escalation_cap_reached")
    );
    assert_eq!(heavy_captured.lock().await.len(), 1);

    primary_srv.abort();
    heavy_srv.abort();
}
