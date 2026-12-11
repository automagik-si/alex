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
        "brief": {
            "intent": "Answer pricing question warmly",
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
            "intent": "Acknowledge briefly while workflow runs",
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

    let (mock_url, captured, mock_handle) = spawn_mock_sglang(vec![
        speak_decision,
        voice_spoken.clone(),
        listen_decision,
        call_wf_decision,
        hold_spoken.clone(),
        bad_wf_decision,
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

    // 1. SPEAK turn with tools supplied by caller -> Decision pass sees grammar, Voice pass MUST have ZERO tools!
    let r1 = client
        .post(&endpoint)
        .header("X-Alex-Item-Id", "item-speak-1")
        .json(&json!({
            "messages": [
                { "role": "system", "content": "Decide the next fractal action." },
                { "role": "user", "content": "Quanto custa o Plano A?" }
            ],
            "allowed_workflows": ["lookup_quote"],
            "tools": [{ "type": "function", "function": { "name": "dummy_tool", "parameters": {} } }],
            "tool_choice": "auto",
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
    assert_eq!(body1["voice_pass_tools_stripped"], json!(true));
    assert_eq!(body1["receipt"]["fractal_action"], json!("speak"));
    assert_eq!(body1["receipt"]["voice_pass_tools_stripped"], json!(true));
    assert!(body1["receipt"]["decision_ttft_ms"].is_u64());
    assert!(body1["receipt"]["voice_ttft_ms"].is_u64());

    // Inspect the exact upstream Voice pass payload captured by mock SGLang!
    {
        let caps = captured.lock().await;
        assert_eq!(caps.len(), 2, "SPEAK turn must make exactly 2 upstream calls (Decision + Voice)");
        assert!(caps[0].get("response_format").is_some(), "Decision pass must use json_schema grammar");
        let voice_req = &caps[1];
        assert!(voice_req.get("tools").is_none(), "Voice pass MUST strip `tools`");
        assert!(voice_req.get("tool_choice").is_none(), "Voice pass MUST strip `tool_choice`");
        assert!(voice_req.get("functions").is_none(), "Voice pass MUST strip `functions`");
        assert!(voice_req.get("response_format").is_none(), "Voice pass MUST strip `response_format`");
    }

    // 2. LISTEN_DO_NOTHING abstention -> MUST skip Voice pass (only 1 upstream call)!
    let r2 = client
        .post(&endpoint)
        .json(&json!({
            "messages": [{ "role": "user", "content": "(side-talk to coworker)" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 200);
    let body2: Value = r2.json().await.unwrap();
    assert_eq!(body2["decision"]["action"], json!("listen_do_nothing"));
    assert!(body2.get("spoken_text").is_none());
    assert_eq!(captured.lock().await.len(), 3, "abstention must NOT invoke Voice pass");

    // 3. CALL_WORKFLOW with async_delegate=true + hold_brief -> executes zero-tool hold Voice pass!
    let r3 = client
        .post(&endpoint)
        .json(&json!({
            "messages": [{ "role": "user", "content": "Cota 2 vidas em Campinas" }],
            "allowed_workflows": ["lookup_quote"]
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
    assert_eq!(captured.lock().await.len(), 5);
    assert!(captured.lock().await[4].get("tools").is_none());

    // 4. Undeclared workflow_id MUST fail closed (502)!
    let r4 = client
        .post(&endpoint)
        .json(&json!({
            "messages": [{ "role": "user", "content": "Run unauthorized workflow" }],
            "allowed_workflows": ["lookup_quote"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r4.status(), 502);

    // 5. Verify JSONL receipts were written with fractal telemetry fields.
    let log_raw = fs::read_to_string(&log_path).unwrap();
    assert_eq!(log_raw.lines().count(), 3);
    let _ = fs::remove_file(&log_path);

    srv_handle.abort();
    mock_handle.abort();
}
