//! Real-TCP E2E tests for the Decoupled Fractal Decision-Action-Abstention Loop
//! (`POST /v1/fractal/turn`, `alex.router.fractal_decision.v1`, `alex.router.speech_brief.v1`).

use std::collections::VecDeque;
use std::fs;
use std::sync::Arc;

use alex_router::cascade::AlexRouterRuntime;
use alex_router::config::RouterConfig;
use alex_router::server::RouterHttpServer;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

async fn spawn_mock_sglang(
    scripted_replies: Vec<String>,
) -> (String, Arc<Mutex<Vec<Value>>>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_bg = Arc::clone(&captured);
    let queue = Arc::new(Mutex::new(VecDeque::from(scripted_replies)));

    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let mut header_end = None;
            let mut content_len = 0usize;
            loop {
                let n = sock.read(&mut tmp).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none()
                    && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos);
                    let head = std::str::from_utf8(&buf[..pos]).unwrap_or("");
                    for line in head.split("\r\n") {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                if let Some(he) = header_end
                    && buf.len() >= he + 4 + content_len
                {
                    break;
                }
            }
            let Some(he) = header_end else { continue };
            let body_slice = &buf[he + 4..(he + 4 + content_len).min(buf.len())];
            let req_json: Value = serde_json::from_slice(body_slice).unwrap_or(Value::Null);
            captured_bg.lock().await.push(req_json);

            let reply = queue
                .lock()
                .await
                .pop_front()
                .unwrap_or_else(|| "Fallback text".into());
            let chunk = json!({
                "id": "chatcmpl-fractal-mock",
                "object": "chat.completion.chunk",
                "choices": [{
                    "index": 0,
                    "delta": { "role": "assistant", "content": reply },
                    "finish_reason": "stop"
                }],
                "usage": {
                    "prompt_tokens": 120,
                    "completion_tokens": 24,
                    "prompt_tokens_details": { "cached_tokens": 118 }
                }
            });
            let sse = format!("data: {}\n\ndata: [DONE]\n\n", chunk);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                sse.len(),
                sse
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.flush().await;
        }
    });

    (format!("http://{addr}"), captured, handle)
}

#[tokio::test]
async fn fractal_speak_and_call_workflow_hard_strip_tools_on_voice_pass_and_abstain_skips_voice() {
    let speak_decision = json!({
        "action": "speak",
        "speech_brief": {
            "intent_bullets": ["Answer pricing question warmly", "Mention national network"],
            "facts": ["Plan A is 199.00 per month", "Includes national network"],
            "tone": "warm",
            "max_sentences": 2,
            "language": "pt-BR",
            "forbid_claims": ["zero waiting period"],
            "effort": "off"
        }
    })
    .to_string();
    let voice_spoken = "O Plano A sai por 199 reais por mês com rede nacional.".to_string();

    let listen_decision = json!({
        "action": "listen_do_nothing",
        "reason": "background side-talk not addressed to assistant"
    })
    .to_string();

    let call_wf_decision = json!({
        "action": "call_workflow",
        "workflow_id": "lookup_quote",
        "args": { "city": "Campinas", "lives": 2 },
        "async_delegate": true,
        "idempotency_key": "ik-wf-01",
        "hold_brief": {
            "intent_bullets": ["Acknowledge briefly while workflow runs"],
            "facts": ["Checking two lives in Campinas"],
            "tone": "calm",
            "max_sentences": 1,
            "language": "pt-BR",
            "forbid_claims": ["exact price"],
            "effort": "off"
        }
    })
    .to_string();
    let hold_spoken = "Um segundo que já confiro as opções para duas vidas em Campinas.".to_string();

    let bad_wf_decision = json!({
        "action": "call_workflow",
        "workflow_id": "unauthorized_workflow",
        "args": {},
        "async_delegate": false
    })
    .to_string();

    let empty_declared_wf_decision = json!({
        "action": "call_workflow",
        "workflow_id": "lookup_quote",
        "args": {},
        "async_delegate": false
    })
    .to_string();

    let empty_voice_decision = speak_decision.clone();
    let empty_voice_reply = "   ".to_string();

    let (mock_url, captured, mock_handle) = spawn_mock_sglang(vec![
        speak_decision,
        voice_spoken.clone(),
        listen_decision,
        call_wf_decision,
        hold_spoken.clone(),
        bad_wf_decision,
        empty_declared_wf_decision,
        empty_voice_decision,
        empty_voice_reply,
    ])
    .await;

    let log_path = std::env::temp_dir().join(format!(
        "alex-router-fractal-e2e-{}.jsonl",
        std::process::id()
    ));
    let _ = fs::remove_file(&log_path);

    let cfg = RouterConfig::preset(
        "R2",
        mock_url,
        "Qwen4-35B-A3B-NVFP4".into(),
        None,
        None,
    )
    .unwrap();
    let rt = Arc::new(AlexRouterRuntime::new(cfg, None, Some(log_path.clone()), false).unwrap());
    let srv = RouterHttpServer::bind("127.0.0.1:0", rt).await.unwrap();
    let addr = srv.local_addr();
    let srv_handle = tokio::spawn(async move {
        let _ = srv.serve().await;
    });

    let client = reqwest::Client::new();
    let endpoint = format!("http://{addr}/v1/fractal/turn");

    // 0. Upfront caller validation MUST return HTTP 400 (zero upstream calls!).
    let bad_empty_msgs = client
        .post(&endpoint)
        .json(&json!({ "messages": [] }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_empty_msgs.status(), 400);

    let bad_voice_effort = client
        .post(&endpoint)
        .json(&json!({
            "messages": [{ "role": "user", "content": "hi" }],
            "voice_effort": "bogus_effort"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_voice_effort.status(), 400);

    let bad_dec_effort = client
        .post(&endpoint)
        .json(&json!({
            "messages": [{ "role": "user", "content": "hi" }],
            "decision_effort": "bogus_effort"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_dec_effort.status(), 400);

    let bad_null_msg = client
        .post(&endpoint)
        .json(&json!({ "messages": [null] }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_null_msg.status(), 400);

    let bad_blank_effort = client
        .post(&endpoint)
        .json(&json!({
            "messages": [{ "role": "user", "content": "hi" }],
            "voice_effort": "   "
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_blank_effort.status(), 400);

    // Invalid X-Alex-Effort header MUST NOT be masked by a valid body decision_effort!
    let bad_hdr_masked = client
        .post(&endpoint)
        .header("X-Alex-Effort", "not_a_tier")
        .json(&json!({
            "messages": [{ "role": "user", "content": "hi" }],
            "decision_effort": "low"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_hdr_masked.status(), 400);

    // Duplicate X-Alex-Effort headers (e.g. blank followed by valid) MUST fail closed with 400!
    let dup_hdr = client
        .post(&endpoint)
        .header("X-Alex-Effort", "")
        .header("X-Alex-Effort", "low")
        .json(&json!({
            "messages": [{ "role": "user", "content": "hi" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(dup_hdr.status(), 400);
    assert_eq!(captured.lock().await.len(), 0, "400 validation errors must not hit upstream");

    // 1. SPEAK turn with caller tools/model -> Decision pass uses json_schema (no tool_choice),
    //    Voice pass pins frozen model, strips ALL tool/schema keys, uses router-owned prompt!
    let r1 = client
        .post(&endpoint)
        .header("X-Alex-Item-Id", "item-speak-1")
        .json(&json!({
            "model": "caller-requested-other-model",
            "messages": [
                { "role": "system", "content": "Decide the next fractal action." },
                { "role": "user", "content": "Quanto custa o Plano A?" }
            ],
            "declared_workflows": ["lookup_quote"],
            "tools": [{ "type": "function", "function": { "name": "dummy_tool", "parameters": {} } }],
            "tool_choice": "required",
            "decision_effort": "low"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);
    assert_eq!(r1.headers().get("x-alex-fractal-action").unwrap(), "speak");
    assert_eq!(r1.headers().get("x-alex-voice-tools-stripped").unwrap(), "true");
    assert_eq!(r1.headers().get("x-alex-decision-effort").unwrap(), "low");
    assert_eq!(r1.headers().get("x-alex-voice-effort").unwrap(), "off");
    let body1: Value = r1.json().await.unwrap();
    assert_eq!(body1["spoken_text"], json!(voice_spoken));
    assert_eq!(body1["voice_pass_executed"], json!(true));
    assert_eq!(body1["voice_pass_tools_stripped"], json!(true));
    assert_eq!(body1["receipt"]["fractal_action_kind"], json!("speak"));
    assert_eq!(body1["receipt"]["fractal_decision_effort"], json!("low"));
    assert_eq!(body1["receipt"]["fractal_voice_pass_executed"], json!(true));
    assert_eq!(body1["receipt"]["fractal_voice_pass_tools_stripped"], json!(true));
    assert!(body1["receipt"].get("fractal_workflow_id").is_none());
    assert!(body1["receipt"]["fractal_decision_wall_ms"].is_u64());

    // Inspect exact upstream Decision & Voice payloads captured by mock SGLang!
    {
        let caps = captured.lock().await;
        assert_eq!(caps.len(), 2, "SPEAK turn must make exactly 2 upstream calls (Decision + Voice)");
        assert_eq!(caps[0]["model"], json!("Qwen4-35B-A3B-NVFP4"));
        assert!(caps[0].get("response_format").is_some(), "Decision pass must use json_schema grammar");
        assert!(caps[0].get("tool_choice").is_none(), "Decision pass must not forward raw tool_choice");
        let voice_req = &caps[1];
        assert_eq!(voice_req["model"], json!("Qwen4-35B-A3B-NVFP4"), "Voice pass must pin frozen model");
        assert!(voice_req.get("tools").is_none(), "Voice pass MUST strip `tools`");
        assert!(voice_req.get("tool_choice").is_none(), "Voice pass MUST strip `tool_choice`");
        assert!(voice_req.get("functions").is_none(), "Voice pass MUST strip `functions`");
        assert!(voice_req.get("response_format").is_none(), "Voice pass MUST strip `response_format`");
    }

    // 2. LISTEN_DO_NOTHING abstention -> MUST skip Voice pass & stamp skipped/false honestly!
    let r2 = client
        .post(&endpoint)
        .json(&json!({
            "messages": [{ "role": "user", "content": "(side-talk to coworker)" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 200);
    assert_eq!(r2.headers().get("x-alex-voice-tools-stripped").unwrap(), "skipped");
    let body2: Value = r2.json().await.unwrap();
    assert_eq!(body2["decision"]["action"], json!("listen_do_nothing"));
    assert_eq!(body2["voice_pass_executed"], json!(false));
    assert!(body2.get("voice_pass_tools_stripped").is_none());
    assert!(body2.get("spoken_text").is_none());
    assert_eq!(captured.lock().await.len(), 3, "abstention must NOT invoke Voice pass");

    // 3. CALL_WORKFLOW with async_delegate=true + hold_brief -> executes zero-tool hold Voice pass!
    let r3 = client
        .post(&endpoint)
        .json(&json!({
            "messages": [{ "role": "user", "content": "Cota 2 vidas em Campinas" }],
            "declared_workflows": ["lookup_quote"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), 200);
    let body3: Value = r3.json().await.unwrap();
    assert_eq!(body3["decision"]["action"], json!("call_workflow"));
    assert_eq!(body3["decision"]["workflow_id"], json!("lookup_quote"));
    assert_eq!(body3["decision"]["async_delegate"], json!(true));
    assert_eq!(body3["spoken_text"], json!(hold_spoken));
    assert_eq!(body3["receipt"]["fractal_workflow_id"], json!("lookup_quote"));
    assert_eq!(captured.lock().await.len(), 5);
    assert!(captured.lock().await[4].get("tools").is_none());

    // 4. Undeclared workflow_id MUST fail closed (502)!
    let r4 = client
        .post(&endpoint)
        .json(&json!({
            "messages": [{ "role": "user", "content": "Run unauthorized workflow" }],
            "declared_workflows": ["lookup_quote"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r4.status(), 502);

    // 5. Empty declared_workflows MUST ALSO fail closed on call_workflow (502)!
    let r5 = client
        .post(&endpoint)
        .json(&json!({
            "messages": [{ "role": "user", "content": "Try workflow with empty allowlist" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r5.status(), 502);

    // 6. Empty/whitespace Voice pass response MUST fail closed (502)!
    let r6 = client
        .post(&endpoint)
        .json(&json!({
            "messages": [{ "role": "user", "content": "Speak empty reply" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r6.status(), 502);

    // 7. Verify ALL 3 JSONL receipts carry the EXACT `fractal_*` key set & values!
    let fractal_keys = |v: &Value| -> Vec<String> {
        let mut ks: Vec<String> = v
            .as_object()
            .unwrap()
            .keys()
            .filter(|k| k.starts_with("fractal_"))
            .cloned()
            .collect();
        ks.sort();
        ks
    };
    let log_raw = fs::read_to_string(&log_path).unwrap();
    let lines: Vec<Value> = log_raw
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);

    // Receipt 0: SPEAK
    assert_eq!(
        fractal_keys(&lines[0]),
        vec![
            "fractal_action_kind",
            "fractal_decision_effort",
            "fractal_decision_wall_ms",
            "fractal_voice_pass_executed",
            "fractal_voice_pass_tools_stripped",
        ]
    );
    assert_eq!(lines[0]["fractal_action_kind"], json!("speak"));
    assert_eq!(lines[0]["fractal_decision_effort"], json!("low"));
    assert_eq!(lines[0]["fractal_voice_pass_executed"], json!(true));
    assert_eq!(lines[0]["fractal_voice_pass_tools_stripped"], json!(true));
    assert!(lines[0]["fractal_decision_wall_ms"].is_u64());

    // Receipt 1: LISTEN_DO_NOTHING (abstention -> voice_pass_executed=false, tools_stripped omitted!)
    assert_eq!(
        fractal_keys(&lines[1]),
        vec![
            "fractal_action_kind",
            "fractal_decision_effort",
            "fractal_decision_wall_ms",
            "fractal_voice_pass_executed",
        ]
    );
    assert_eq!(lines[1]["fractal_action_kind"], json!("listen_do_nothing"));
    assert_eq!(lines[1]["fractal_decision_effort"], json!("off"));
    assert_eq!(lines[1]["fractal_voice_pass_executed"], json!(false));
    assert!(lines[1]["fractal_decision_wall_ms"].is_u64());

    // Receipt 2: CALL_WORKFLOW + hold_brief
    assert_eq!(
        fractal_keys(&lines[2]),
        vec![
            "fractal_action_kind",
            "fractal_decision_effort",
            "fractal_decision_wall_ms",
            "fractal_voice_pass_executed",
            "fractal_voice_pass_tools_stripped",
            "fractal_workflow_id",
        ]
    );
    assert_eq!(lines[2]["fractal_action_kind"], json!("call_workflow"));
    assert_eq!(lines[2]["fractal_decision_effort"], json!("off"));
    assert_eq!(lines[2]["fractal_voice_pass_executed"], json!(true));
    assert_eq!(lines[2]["fractal_voice_pass_tools_stripped"], json!(true));
    assert_eq!(lines[2]["fractal_workflow_id"], json!("lookup_quote"));
    assert!(lines[2]["fractal_decision_wall_ms"].is_u64());

    let _ = fs::remove_file(&log_path);

    srv_handle.abort();
    mock_handle.abort();
}
