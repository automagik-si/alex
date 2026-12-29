use super::*;
use alex_agentd::alex_llm::ThinkingLevel;
use std::sync::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn minimal_png(w: u32, h: u32) -> Vec<u8> {
    let mut raw = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    raw.extend_from_slice(&13u32.to_be_bytes());
    raw.extend_from_slice(b"IHDR");
    raw.extend_from_slice(&w.to_be_bytes());
    raw.extend_from_slice(&h.to_be_bytes());
    raw.extend_from_slice(&[8, 2, 0, 0, 0]);
    raw.extend_from_slice(&0u32.to_be_bytes());
    raw
}

async fn read_request_headers_and_body(stream: &mut tokio::net::TcpStream) -> (String, Value) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.unwrap();
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let headers = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let cl = headers
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok()).flatten()
        })
        .unwrap_or(0);
    while buf.len() < header_end + cl {
        let n = stream.read(&mut tmp).await.unwrap();
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    (headers, serde_json::from_slice(&buf[header_end..header_end + cl]).unwrap())
}

async fn read_body(stream: &mut tokio::net::TcpStream) -> Value {
    read_request_headers_and_body(stream).await.1
}

async fn send_sse(stream: &mut tokio::net::TcpStream, body: &str) {
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(resp.as_bytes()).await.unwrap();
}

#[tokio::test]
async fn visual_qc_gate_blocks_premature_done_and_replays_full_think_and_inline_png() {
    let dir = std::env::temp_dir().join(format!("alex-loop-qc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("shot.png"), minimal_png(1280, 720)).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_requests: Arc<Mutex<Vec<Value>>> = Arc::default();
    let seen_c = seen_requests.clone();

    let server = tokio::spawn(async move {
        // Turn 1: model writes src/scene.js
        let (mut s, _) = listener.accept().await.unwrap();
        let req1 = read_body(&mut s).await;
        seen_c.lock().unwrap().push(req1);
        send_sse(
            &mut s,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"Turn 1 write scene.\"}}]}\n\n",
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"type\":\"function\",\"function\":{\"name\":\"write\",\"arguments\":\"{\\\"path\\\":\\\"src/scene.js\\\",\\\"content\\\":\\\"export const x = 1;\\\\n\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":30,\"prompt_tokens_details\":{\"cached_tokens\":0},\"completion_tokens_details\":{\"reasoning_tokens\":15}}}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // Turn 2: model tries to stop prematurely WITHOUT inspecting PNG or running realism-bench check!
        let (mut s, _) = listener.accept().await.unwrap();
        let req2 = read_body(&mut s).await;
        // Verify Turn 1 Full-Think replay!
        assert_eq!(req2["messages"][2]["reasoning_content"], "Turn 1 write scene.");
        seen_c.lock().unwrap().push(req2);
        send_sse(
            &mut s,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"Looks done.\"}}]}\n\n",
                "data: {\"choices\":[{\"delta\":{\"content\":\"Finished early!\"},\"finish_reason\":\"stop\"}]}\n\n",
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":140,\"completion_tokens\":15,\"prompt_tokens_details\":{\"cached_tokens\":90},\"completion_tokens_details\":{\"reasoning_tokens\":5}}}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // Turn 3: harness intercepted! Model receives Completion Gate message (context ahead of user prompt), calls view_image
        let (mut s, _) = listener.accept().await.unwrap();
        let req3 = read_body(&mut s).await;
        let last_msg = req3["messages"].as_array().unwrap().last().unwrap()["content"].as_str().unwrap();
        assert!(last_msg.contains("<completion_gate") && last_msg.contains("[Completion Gate"));
        assert!(last_msg.find("<completion_gate").unwrap() < last_msg.find("[Completion Gate").unwrap());
        seen_c.lock().unwrap().push(req3);
        send_sse(
            &mut s,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"Running visual QC now.\"}}]}\n\n",
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c2\",\"type\":\"function\",\"function\":{\"name\":\"view_image\",\"arguments\":\"{\\\"path\\\":\\\"shot.png\\\"}\"}},{\"index\":1,\"id\":\"c3\",\"type\":\"function\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"command\\\":\\\"true # realism-bench check\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":200,\"completion_tokens\":35,\"prompt_tokens_details\":{\"cached_tokens\":140},\"completion_tokens_details\":{\"reasoning_tokens\":10}}}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // Turn 4: verify REATTACH_BOUNDARY + inline raw PNG arrived in request 4 AND Turn 3 reasoning_content was replayed!
        let (mut s, _) = listener.accept().await.unwrap();
        let req4 = read_body(&mut s).await;
        let msgs4 = req4["messages"].as_array().unwrap();
        assert_eq!(msgs4[msgs4.len() - 4]["reasoning_content"], "Running visual QC now.");
        let png_content = msgs4.last().unwrap()["content"].as_array().unwrap();
        assert_eq!(png_content[0]["text"], REATTACH_BOUNDARY);
        assert!(png_content[2]["image_url"]["url"].as_str().unwrap().starts_with("data:image/png;base64,"));
        seen_c.lock().unwrap().push(req4);
        send_sse(
            &mut s,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"PNG verified and check passed.\"}}]}\n\n",
                "data: {\"choices\":[{\"delta\":{\"content\":\"Verified and complete.\"},\"finish_reason\":\"stop\"}]}\n\n",
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":260,\"completion_tokens\":20,\"prompt_tokens_details\":{\"cached_tokens\":190},\"completion_tokens_details\":{\"reasoning_tokens\":8}}}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;
    });

    let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
    llm.api_key = Some("test-key".into());
    let report = run_agent(RunConfig {
        llm,
        workspace: ws.clone(),
        sessions_root: dir.join("sessions"),
        run_id: "qc-test".into(),
        prompt: "Create src/scene.js and verify visually.".into(),
        system_prompt: None,
        enable_tools: true,
        enable_subagents: false,
        visual_qc: true,
        visual_verifier: false,
        verify_after_edit: false,
        check_cmd: Some("grep -q 'export const x = 1' src/scene.js".into()),
        in_realism_bench: false,
        max_turns: 10,
        max_parallel: 2,
        fast: false,
        delivery_attempt: 1,
        view_mode: ViewMode::Quiet,
        role_policy: crate::roles::RolePolicy::default(),
        compact_at_tokens: None,
        max_media_request_bytes: None,
    })
    .await
    .unwrap();

    server.await.unwrap();
    assert_eq!(report.status, "completed");
    assert_eq!(report.turns, 4);
    assert!(report.visual_qc_passed);
    assert!(report.gate_checked);
    assert_eq!(report.gate_blocks, 1);
    assert_eq!(report.pngs_inspected, 1);
    assert_eq!(report.final_answer, "Verified and complete.");
    assert_eq!(report.orchestration.tool_calls_total, 3);
    assert_eq!(report.orchestration.parallel_tool_batches, 1);
    assert!(PathBuf::from(&report.session_log).exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn parallel_spawn_agent_fans_out_workers_and_writes_subagent_logs() {
    let dir = std::env::temp_dir().join(format!("alex-loop-swarm-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        // 1. Orchestrator spawns 2 parallel workers in one batched spawn_agent call
        let (mut s, _) = listener.accept().await.unwrap();
        let (hdr_parent, req_parent) = read_request_headers_and_body(&mut s).await;
        assert!(
            hdr_parent.to_ascii_lowercase().contains("x-session-id: swarm-test"),
            "P1-4: parent request must send X-Session-ID header: {hdr_parent}"
        );
        let parent_tools = req_parent["tools"].clone();
        send_sse(
            &mut s,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"Split into 2 parallel modules.\"}}]}\n\n",
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"sp1\",\"type\":\"function\",\"function\":{\"name\":\"spawn_agent\",\"arguments\":\"{\\\"tasks\\\":[{\\\"id\\\":\\\"w1\\\",\\\"role\\\":\\\"Rain\\\",\\\"prompt\\\":\\\"Say rain ok\\\"},{\\\"id\\\":\\\"w2\\\",\\\"role\\\":\\\"Neon\\\",\\\"prompt\\\":\\\"Say neon ok\\\"}]}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":80,\"completion_tokens\":30,\"prompt_tokens_details\":{\"cached_tokens\":0},\"completion_tokens_details\":{\"reasoning_tokens\":10}}}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // 2 & 3. Two worker requests arrive (in any order) — verify P1-2 shared prefix + P1-4 X-Session-ID!
        let mut worker_sys_prompts: Vec<String> = Vec::new();
        for _ in 0..2 {
            let (mut sw, _) = listener.accept().await.unwrap();
            let (hdr_w, body) = read_request_headers_and_body(&mut sw).await;
            assert!(
                hdr_w.to_ascii_lowercase().contains("x-session-id: swarm-test"),
                "P1-4: worker must inherit parent X-Session-ID for replica affinity: {hdr_w}"
            );
            assert_eq!(body["tools"], parent_tools, "P1-2: workers MUST share byte-identical tool schema with parent");
            let sys = body["messages"][0]["content"].as_str().unwrap_or("").to_string();
            worker_sys_prompts.push(sys);
            let user_msg = body["messages"][1]["content"].as_str().unwrap_or("");
            let reply = if user_msg.contains("id=\"w1\"") { "rain module ok" } else { "neon module ok" };
            let sse = format!(
                "data: {{\"choices\":[{{\"delta\":{{\"content\":\"{reply}\"}},\"finish_reason\":\"stop\"}}]}}\n\n\
                 data: {{\"choices\":[],\"usage\":{{\"prompt_tokens\":40,\"completion_tokens\":5}}}}\n\n\
                 data: [DONE]\n\n"
            );
            send_sse(&mut sw, &sse).await;
        }
        assert_eq!(
            worker_sys_prompts[0], worker_sys_prompts[1],
            "P1-2: all parallel workers MUST share byte-identical system prompt"
        );

        // 4. Orchestrator final turn after receiving both worker summaries
        let (mut sf, _) = listener.accept().await.unwrap();
        let req_final = read_body(&mut sf).await;
        let tool_msg = req_final["messages"].as_array().unwrap().last().unwrap()["content"].as_str().unwrap();
        assert!(tool_msg.contains("rain module ok") && tool_msg.contains("neon module ok"), "{tool_msg}");
        send_sse(
            &mut sf,
            "data: {\"choices\":[{\"delta\":{\"content\":\"Swarm merged.\"},\"finish_reason\":\"stop\"}]}\n\n\
             data: {\"choices\":[],\"usage\":{\"prompt_tokens\":120,\"completion_tokens\":10}}\n\n\
             data: [DONE]\n\n",
        )
        .await;
    });

    let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
    llm.api_key = Some("test-key".into());
    let report = run_agent(RunConfig {
        llm,
        workspace: ws.clone(),
        sessions_root: dir.join("sessions"),
        run_id: "swarm-test".into(),
        prompt: "Build rain and neon in parallel.".into(),
        system_prompt: None,
        enable_tools: true,
        enable_subagents: true,
        visual_qc: false,
        visual_verifier: false,
        verify_after_edit: false,
        check_cmd: None,
        in_realism_bench: false,
        max_turns: 6,
        max_parallel: 4,
        fast: false,
        delivery_attempt: 1,
        view_mode: ViewMode::Quiet,
        role_policy: crate::roles::RolePolicy::default(),
        compact_at_tokens: None,
        max_media_request_bytes: None,
    })
    .await
    .unwrap();

    server.await.unwrap();
    assert_eq!(report.final_answer, "Swarm merged.");
    assert_eq!(report.orchestration.subagents_spawned, 2);
    assert_eq!(report.orchestration.max_parallel_subagents, 2);
    assert_eq!(report.orchestration.parallel_tool_batches, 1);

    let sub_dir = PathBuf::from(&report.session_log).with_extension("");
    assert!(sub_dir.join("w1.jsonl").exists());
    assert!(sub_dir.join("w2.jsonl").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn recovers_from_hard_http_400_context_overflow_via_compaction_and_dynamic_clamping() {
    let dir = std::env::temp_dir().join(format!("alex-loop-compact-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    // Write a sizeable file so multi-turn history grows quickly.
    std::fs::write(ws.join("shader.glsl"), "vec3 p = vec3(1.0);\n".repeat(400)).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        // Turn 1: model reads shader.glsl (returns 82320 prompt_tokens in usage to simulate Turn 37!)
        let (mut s, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s).await;
        send_sse(
            &mut s,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"Read shader first.\"}}]}\n\n",
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"r1\",\"type\":\"function\",\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"path\\\":\\\"shader.glsl\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":82000,\"completion_tokens\":320,\"prompt_tokens_details\":{\"cached_tokens\":80000},\"completion_tokens_details\":{\"reasoning_tokens\":100}}}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // Turn 2: verify proactive dynamic max_tokens clamp prevented 82320 + 49152 > 131072!
        let (mut s, _) = listener.accept().await.unwrap();
        let req2 = read_body(&mut s).await;
        let mt2 = req2["max_tokens"].as_u64().unwrap();
        assert!((30_000..49_152).contains(&mt2), "expected dynamically clamped max_tokens < 49152, got {mt2}");
        // Simulate a second tool call that pushes history further.
        send_sse(
            &mut s,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"Edit shader.\"}}]}\n\n",
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"r2\",\"type\":\"function\",\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"path\\\":\\\"shader.glsl\\\",\\\"offset\\\":1,\\\"limit\\\":20}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":85000,\"completion_tokens\":200}}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // Turn 3 attempt 1: simulate a hard HTTP 400 where input itself exceeds a 65536 ctx window!
        let (mut s, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s).await;
        let err_json = r#"{"error":{"message":"Requested token count exceeds model max context length of 65536 tokens. Requested 68000 = 65200 input + 2800 max_tokens"}}"#;
        let resp = format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            err_json.len(),
            err_json
        );
        s.write_all(resp.as_bytes()).await.unwrap();
        drop(s);

        // Stage-2 compaction side query (thinking=off, temp=0.0, no tools)
        let (mut s, _) = listener.accept().await.unwrap();
        let req_comp = read_body(&mut s).await;
        assert_eq!(req_comp["chat_template_kwargs"]["enable_thinking"], false);
        assert_eq!(req_comp["chat_template_kwargs"]["reasoning_effort"], "off");
        assert!(req_comp.get("tools").is_none());
        send_sse(
            &mut s,
            "data: {\"choices\":[{\"delta\":{\"content\":\"<analysis>discard</analysis><state_snapshot><overall_goal>Debug shader.glsl</overall_goal><files_modified>shader.glsl</files_modified></state_snapshot>\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
        )
        .await;

        // Turn 3 attempt 2 (after emergency compaction!): verify valid message roles (zero orphan tool messages) & completion!
        let (mut s, _) = listener.accept().await.unwrap();
        let req3_retry = read_body(&mut s).await;
        let msgs = req3_retry["messages"].as_array().unwrap();
        assert_eq!(msgs[0]["role"], "system");
        assert_eq!(msgs[1]["role"], "user");
        // Verify no message starts with role=="tool" without an immediately preceding assistant(tool_calls) or tool!
        for i in 0..msgs.len() {
            if msgs[i]["role"] == "tool" {
                assert!(i > 0 && (msgs[i - 1]["role"] == "assistant" || msgs[i - 1]["role"] == "tool"), "orphaned tool message at {i}: {msgs:?}");
            }
        }
        send_sse(
            &mut s,
            "data: {\"choices\":[{\"delta\":{\"content\":\"Shader fixed after compaction.\"},\"finish_reason\":\"stop\"}]}\n\n\
             data: {\"choices\":[],\"usage\":{\"prompt_tokens\":12000,\"completion_tokens\":20}}\n\n\
             data: [DONE]\n\n",
        )
        .await;
    });

    let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
    llm.api_key = Some("test-key".into());
    let report = run_agent(RunConfig {
        llm,
        workspace: ws.clone(),
        sessions_root: dir.join("sessions"),
        run_id: "compact-test".into(),
        prompt: "Debug shader.glsl".into(),
        system_prompt: None,
        enable_tools: true,
        enable_subagents: false,
        visual_qc: false,
        visual_verifier: false,
        verify_after_edit: false,
        check_cmd: None,
        in_realism_bench: false,
        max_turns: 6,
        max_parallel: 2,
        fast: false,
        delivery_attempt: 1,
        view_mode: ViewMode::Quiet,
        role_policy: crate::roles::RolePolicy::default(),
        compact_at_tokens: None,
        max_media_request_bytes: None,
    })
    .await
    .unwrap();

    server.await.unwrap();
    assert_eq!(report.status, "completed");
    assert_eq!(report.final_answer, "Shader fixed after compaction.");
    assert_eq!(report.turn_latencies.len(), 3);
    assert!(report.ttft_ms.is_some());
    assert!(report.first_answer_ms.is_some());
    let jsonl = std::fs::read_to_string(&report.session_log).unwrap();
    assert!(jsonl.contains("\"type\":\"compaction\""), "compaction event missing from session JSONL: {jsonl}");
    assert!(jsonl.contains("\"latency\":"), "latency block missing from session JSONL: {jsonl}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn mixed_turn_executes_tools_in_emitted_order() {
    let dir = std::env::temp_dir().join(format!("alex-loop-order-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("src.txt"), "old_value\n").unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        // Turn 1: model emits [bash("cp src.txt dst.txt"), edit("dst.txt"), bash("cat dst.txt")] in one turn!
        // Emitted order MUST run cp -> edit -> cat so dst.txt exists before edit and cat sees new_value!
        let (mut s, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s).await;
        send_sse(
            &mut s,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[",
                "{\"index\":0,\"id\":\"b1\",\"type\":\"function\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"command\\\":\\\"cp src.txt dst.txt\\\"}\"}},",
                "{\"index\":1,\"id\":\"e1\",\"type\":\"function\",\"function\":{\"name\":\"edit\",\"arguments\":\"{\\\"path\\\":\\\"dst.txt\\\",\\\"old_text\\\":\\\"old_value\\\",\\\"new_text\\\":\\\"new_value\\\"}\"}},",
                "{\"index\":2,\"id\":\"b2\",\"type\":\"function\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"command\\\":\\\"cat dst.txt\\\"}\"}}",
                "]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":20,\"prompt_tokens_details\":{\"cached_tokens\":0}}}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // Turn 2: assert cp ran before edit, edit succeeded (exact), and cat saw `new_value`!
        let (mut s, _) = listener.accept().await.unwrap();
        let req2 = read_body(&mut s).await;
        let msgs = req2["messages"].as_array().unwrap();
        let tool_b1 = &msgs[msgs.len() - 3];
        let tool_e1 = &msgs[msgs.len() - 2];
        let tool_b2 = &msgs[msgs.len() - 1];
        assert_eq!(tool_b1["tool_call_id"], "b1");
        assert!(tool_b1["content"].as_str().unwrap().starts_with("exit_code=0"), "{tool_b1}");
        assert_eq!(tool_e1["tool_call_id"], "e1");
        assert!(tool_e1["content"].as_str().unwrap().contains("exact match"), "edit must run after cp! {tool_e1}");
        assert_eq!(tool_b2["tool_call_id"], "b2");
        assert!(tool_b2["content"].as_str().unwrap().contains("new_value"), "cat must run after edit! {tool_b2}");
        send_sse(
            &mut s,
            "data: {\"choices\":[{\"delta\":{\"content\":\"Ordered cleanly.\"},\"finish_reason\":\"stop\"}]}\n\n\
             data: {\"choices\":[],\"usage\":{\"prompt_tokens\":150,\"completion_tokens\":5,\"prompt_tokens_details\":{\"cached_tokens\":120}}}\n\n\
             data: [DONE]\n\n",
        )
        .await;
    });

    let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
    llm.api_key = Some("test-key".into());
    let report = run_agent(RunConfig {
        llm,
        workspace: ws.clone(),
        sessions_root: dir.join("sessions"),
        run_id: "order-test".into(),
        prompt: "Copy src.txt to dst.txt, edit it, and print it.".into(),
        system_prompt: None,
        enable_tools: true,
        enable_subagents: false,
        visual_qc: false,
        visual_verifier: false,
        verify_after_edit: false,
        check_cmd: None,
        in_realism_bench: false,
        max_turns: 4,
        max_parallel: 2,
        fast: false,
        delivery_attempt: 1,
        view_mode: ViewMode::Quiet,
        role_policy: crate::roles::RolePolicy::default(),
        compact_at_tokens: None,
        max_media_request_bytes: None,
    })
    .await
    .unwrap();

    server.await.unwrap();
    assert_eq!(report.status, "completed");
    assert_eq!(report.cap_exit_reason, None);
    assert_eq!(report.final_answer, "Ordered cleanly.");
    assert_eq!(report.edit_stats.attempts, 1);
    assert_eq!(report.edit_stats.succeeded, 1);
    assert_eq!(report.edit_stats.by_match_kind.get("exact"), Some(&1));
    assert_eq!(report.turn_latencies.len(), 2);
    assert_eq!(report.turn_latencies[1].prompt_tokens, 150);
    assert_eq!(report.turn_latencies[1].cached_tokens, 120);
    assert!((report.turn_latencies[1].kv_hit_pct.unwrap() - 80.0).abs() < 0.01);
    assert!((report.turn_latencies[1].predicted_kv_hit_pct.unwrap() - 80.0).abs() < 0.01);
    assert_eq!(report.kv_thrash_turns, 0);
    let jsonl = std::fs::read_to_string(&report.session_log).unwrap();
    assert!(jsonl.contains("\"kv_cache\":"), "kv_cache telemetry missing: {jsonl}");
    assert!(jsonl.contains("\"match_kind\":\"exact\""), "match_kind missing: {jsonl}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn exhausted_spiral_cap_exits_spiral_exhausted_never_empty_completed() {
    let dir = std::env::temp_dir().join(format!("alex-loop-u3-spiral-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        // 4 consecutive thought-only turns (3 recoveries + 4th exhausts MAX_SPIRAL_RECOVERIES).
        for turn in 1..=4 {
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_body(&mut s).await;
            let prompt_tokens = 100 + turn * 20;
            // Deliberately report 0 cached_tokens on turns 2..=4 to verify kv_thrash_turns detection!
            let sse = format!(
                "data: {{\"choices\":[{{\"delta\":{{\"reasoning_content\":\"still deliberating {turn}\"}},\"finish_reason\":\"stop\"}}]}}\n\n\
                 data: {{\"choices\":[],\"usage\":{{\"prompt_tokens\":{prompt_tokens},\"completion_tokens\":10,\"prompt_tokens_details\":{{\"cached_tokens\":0}}}}}}\n\n\
                 data: [DONE]\n\n"
            );
            send_sse(&mut s, &sse).await;
        }
    });

    let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
    llm.api_key = Some("test-key".into());
    let report = run_agent(RunConfig {
        llm,
        workspace: ws.clone(),
        sessions_root: dir.join("sessions"),
        run_id: "u3-spiral".into(),
        prompt: "Do the thing".into(),
        system_prompt: None,
        enable_tools: true,
        enable_subagents: false,
        visual_qc: false,
        visual_verifier: false,
        verify_after_edit: false,
        check_cmd: None,
        in_realism_bench: false,
        max_turns: 10,
        max_parallel: 2,
        fast: false,
        delivery_attempt: 1,
        view_mode: ViewMode::Quiet,
        role_policy: crate::roles::RolePolicy::default(),
        compact_at_tokens: None,
        max_media_request_bytes: None,
    })
    .await
    .unwrap();

    server.await.unwrap();
    assert_eq!(report.status, "spiral_exhausted");
    assert_eq!(report.cap_exit_reason.as_deref(), Some("spiral_exhausted"));
    assert!(!report.visual_qc_passed);
    assert!(report.final_answer.is_empty());
    assert_eq!(report.turn_retries.spiral_recoveries, 3);
    assert_eq!(report.turns, 4);
    assert_eq!(report.kv_thrash_turns, 3, "0 cached tokens on turns 2..4 must flag kv_thrash");
    let jsonl = std::fs::read_to_string(&report.session_log).unwrap();
    assert!(jsonl.contains("\"type\":\"turn_recovery_exhausted\""));
    assert!(jsonl.contains("\"cap_exit_reason\":\"spiral_exhausted\""));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn gate_rejects_substring_bypass_and_bash_sed_edits_without_real_pass() {
    let dir = std::env::temp_dir().join(format!("alex-loop-b9-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("scene.js"), "old\n").unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        // Turn 1: model edits via bash `sed` AND tries the old `true # realism-bench check` bypass!
        let (mut s, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s).await;
        send_sse(
            &mut s,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"b1\",\"type\":\"function\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"command\\\":\\\"sed -i 's/old/mid/' scene.js && true # realism-bench check\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":50,\"completion_tokens\":20}}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // Turn 2: model tries to stop; real harness check (`grep -q fixed scene.js`) MUST FAIL and block!
        let (mut s, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s).await;
        send_sse(
            &mut s,
            "data: {\"choices\":[{\"delta\":{\"content\":\"done early\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
        )
        .await;

        // Turn 3: model sees gate failure, fixes scene.js to `fixed`
        let (mut s, _) = listener.accept().await.unwrap();
        let req3 = read_body(&mut s).await;
        let last = req3["messages"].as_array().unwrap().last().unwrap()["content"].as_str().unwrap();
        assert!(last.contains("exited with code 1"), "expected real gate failure: {last}");
        send_sse(
            &mut s,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"w1\",\"type\":\"function\",\"function\":{\"name\":\"write\",\"arguments\":\"{\\\"path\\\":\\\"scene.js\\\",\\\"content\\\":\\\"fixed\\\\n\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // Turn 4: model stops -> harness runs check_cmd -> passes!
        let (mut s, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s).await;
        send_sse(
            &mut s,
            "data: {\"choices\":[{\"delta\":{\"content\":\"actually fixed\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
        )
        .await;
    });

    let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
    llm.api_key = Some("test-key".into());
    let report = run_agent(RunConfig {
        llm,
        workspace: ws.clone(),
        sessions_root: dir.join("sessions"),
        run_id: "b9-test".into(),
        prompt: "Fix scene.js".into(),
        system_prompt: None,
        enable_tools: true,
        enable_subagents: false,
        visual_qc: false,
        visual_verifier: false,
        verify_after_edit: false,
        check_cmd: Some("grep -q fixed scene.js".into()),
        in_realism_bench: true,
        max_turns: 8,
        max_parallel: 2,
        fast: false,
        delivery_attempt: 1,
        view_mode: ViewMode::Quiet,
        role_policy: crate::roles::RolePolicy::default(),
        compact_at_tokens: None,
        max_media_request_bytes: None,
    })
    .await
    .unwrap();

    server.await.unwrap();
    assert_eq!(report.status, "completed");
    assert!(report.gate_checked);
    assert_eq!(report.gate_blocks, 1);
    assert_eq!(report.final_answer, "actually fixed");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn spawn_agent_prevalidates_batch_rejects_dups_and_reports_read_only_mutated_false() {
    let dir = std::env::temp_dir().join(format!("alex-loop-b1b4-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("note.txt"), "hello\n").unwrap();

    let media = None;
    let tool_ctx = Arc::new(ToolContext::new(ws.clone(), dir.join("spill"), media).unwrap());
    let parent_log = SessionLog::open_parent(&dir.join("sessions"), &ws, "b1b4").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
    llm.api_key = Some("test-key".into());
    let client = AlexLlmClient::new(llm).unwrap();
    let sem = Arc::new(Semaphore::new(4));
    let task_types = Arc::new(TaskTypeRegistry::default());
    let view = LiveView::new(ViewMode::Quiet);

    // B2: second task has empty prompt -> rejected BEFORE spawning worker 1 (zero subagent JSONLs!)
    let (empty_res, _) = execute_task_tool(
        &client,
        tool_ctx.clone(),
        parent_log.clone(),
        sem.clone(),
        4,
        false,
        task_types.clone(),
        view.clone(),
        "b1b4",
        &ws,
        r#"{"tasks":[{"id":"w1","prompt":"ok"},{"id":"w2","prompt":"   "}]}"#,
    )
    .await;
    assert!(!empty_res.ok && empty_res.output.contains("missing non-empty `objective`"));
    assert!(!parent_log.subagents_dir().join("w1.jsonl").exists(), "B2: w1 must not spawn when w2 fails validation");

    // B4: duplicate task ids rejected before spawning
    let (dup_res, _) = execute_task_tool(
        &client,
        tool_ctx.clone(),
        parent_log.clone(),
        sem.clone(),
        4,
        false,
        task_types.clone(),
        view.clone(),
        "b1b4",
        &ws,
        r#"{"tasks":[{"id":"dup","prompt":"one"},{"id":"dup","prompt":"two"}]}"#,
    )
    .await;
    assert!(!dup_res.ok && dup_res.output.contains("duplicate task id"));
    assert!(!parent_log.subagents_dir().join("dup.jsonl").exists());

    // B3: read-only worker calls `read` tool -> mutated_workspace MUST be false!
    let server = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s).await;
        send_sse(
            &mut s,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"r1\",\"type\":\"function\",\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"path\\\":\\\"note.txt\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;
        let (mut s, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s).await;
        send_sse(
            &mut s,
            "data: {\"choices\":[{\"delta\":{\"content\":\"read only ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
        )
        .await;
    });

    let (ro_res, ro_bench) = execute_task_tool(
        &client,
        tool_ctx,
        parent_log,
        sem,
        4,
        false,
        task_types.clone(),
        view,
        "b1b4",
        &ws,
        r#"{"tasks":[{"id":"reader","role":"Reader","prompt":"Read note.txt"}]}"#,
    )
    .await;
    server.await.unwrap();
    assert!(ro_res.ok, "{}", ro_res.output);
    assert!(!ro_res.mutated_workspace, "B3: read-only worker must report mutated_workspace=false");
    assert_eq!(ro_bench.len(), 1);
    assert!(ro_bench[0].ok && !ro_bench[0].mutated_workspace);
    let parsed: Value = serde_json::from_str(&ro_res.output).unwrap();
    assert_eq!(parsed["workers"][0]["status"], "completed");
    assert_eq!(parsed["workers"][0]["ok"], true);

    // B1: worker that exhausts max_turns MUST report ok=false and status="max_turns_reached"!
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let server2 = tokio::spawn(async move {
        for i in 1..=2 {
            let (mut s, _) = listener2.accept().await.unwrap();
            let _ = read_body(&mut s).await;
            let sse = format!(
                "data: {{\"choices\":[{{\"delta\":{{\"tool_calls\":[{{\"index\":0,\"id\":\"r{i}\",\"type\":\"function\",\"function\":{{\"name\":\"read\",\"arguments\":\"{{\\\"path\\\":\\\"note.txt\\\"}}\"}}}}]}},\"finish_reason\":\"tool_calls\"}}]}}\n\ndata: [DONE]\n\n"
            );
            send_sse(&mut s, &sse).await;
        }
    });
    let mut llm2 = AlexLlmConfig::new(format!("http://{addr2}/v1"), "alex-swarm", ThinkingLevel::High);
    llm2.api_key = Some("test-key".into());
    let client2 = AlexLlmClient::new(llm2).unwrap();
    let (mt_res, mt_bench) = execute_task_tool(
        &client2,
        Arc::new(ToolContext::new(ws.clone(), dir.join("spill"), None).unwrap()),
        SessionLog::open_parent(&dir.join("sessions"), &ws, "b1-maxturns").unwrap(),
        Arc::new(Semaphore::new(2)),
        2,
        false,
        task_types,
        LiveView::new(ViewMode::Quiet),
        "b1-maxturns",
        &ws,
        r#"{"tasks":[{"id":"stuck","role":"Loop","prompt":"Keep reading","max_turns":2}]}"#,
    )
    .await;
    server2.await.unwrap();
    assert!(!mt_res.ok, "B1: aggregate ok must be false when worker hits max_turns: {}", mt_res.output);
    assert_eq!(mt_bench.len(), 1);
    assert!(!mt_bench[0].ok && mt_bench[0].exit_reason == "max_turns_reached");
    let parsed2: Value = serde_json::from_str(&mt_res.output).unwrap();
    assert_eq!(parsed2["ok"], false);
    assert_eq!(parsed2["workers"][0]["ok"], false);
    assert_eq!(parsed2["workers"][0]["status"], "max_turns_reached");
    assert!(parsed2["workers"][0]["summary"].as_str().unwrap().contains("reason=task did not complete cleanly"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn media_bad_request_retries_once_with_stubbed_png_and_sets_media_degraded() {
    let dir = std::env::temp_dir().join(format!("alex-loop-pv4-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("shot.png"), minimal_png(1280, 720)).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        // Turn 1: model calls view_image
        let (mut s, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s).await;
        send_sse(
            &mut s,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"v1\",\"type\":\"function\",\"function\":{\"name\":\"view_image\",\"arguments\":\"{\\\"path\\\":\\\"shot.png\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // Turn 2 attempt 1: backend returns non-overflow HTTP 400 on inline PNG!
        let (mut s, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s).await;
        let err_json = r#"{"error":{"message":"unsupported image format"}}"#;
        let resp = format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err_json}",
            err_json.len()
        );
        s.write_all(resp.as_bytes()).await.unwrap();

        // Turn 2 attempt 2: PNG must be stubbed to text, and run finishes cleanly!
        let (mut s, _) = listener.accept().await.unwrap();
        let req2_retry = read_body(&mut s).await;
        let dumped = serde_json::to_string(&req2_retry).unwrap();
        assert!(!dumped.contains("data:image/png;base64,"), "PNG must be stubbed on retry");
        assert!(dumped.contains("media rejection"), "expected media stub text: {dumped}");
        send_sse(
            &mut s,
            "data: {\"choices\":[{\"delta\":{\"content\":\"Recovered without image.\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
        )
        .await;
    });

    let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
    llm.api_key = Some("test-key".into());
    let report = run_agent(RunConfig {
        llm,
        workspace: ws.clone(),
        sessions_root: dir.join("sessions"),
        run_id: "pv4-test".into(),
        prompt: "Inspect shot.png".into(),
        system_prompt: None,
        enable_tools: true,
        enable_subagents: false,
        visual_qc: false,
        visual_verifier: false,
        verify_after_edit: false,
        check_cmd: None,
        in_realism_bench: false,
        max_turns: 4,
        max_parallel: 2,
        fast: false,
        delivery_attempt: 1,
        view_mode: ViewMode::Quiet,
        role_policy: crate::roles::RolePolicy::default(),
        compact_at_tokens: None,
        max_media_request_bytes: None,
    })
    .await
    .unwrap();

    server.await.unwrap();
    assert_eq!(report.status, "completed");
    assert!(report.media_degraded);
    assert_eq!(report.final_answer, "Recovered without image.");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn thinking_spiral_holds_header_effort_constant_and_recovers_via_append_only_nudge() {
    let dir = std::env::temp_dir().join(format!("alex-loop-spiral-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        // Turn 1: simulated 32K thinking spiral (finish_reason=length, reasoning only, no content, no tools!)
        let (mut s, _) = listener.accept().await.unwrap();
        let req1 = read_body(&mut s).await;
        assert_eq!(req1["chat_template_kwargs"]["reasoning_effort"], "high");
        let base_max_tokens = req1["max_tokens"].as_u64().unwrap();
        send_sse(
            &mut s,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"endless thinking spiral...\"},\"finish_reason\":\"length\"}]}\n\n",
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":32000,\"completion_tokens_details\":{\"reasoning_tokens\":32000}}}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // Turn 2 (Attempt 1 on length-only spiral): MUST immediately step down effective provider
        // effort ("high" -> "low"), keep full max_tokens budget (never choke mid-thought!), and
        // append <turn_recovery>!
        let (mut s, _) = listener.accept().await.unwrap();
        let req2 = read_body(&mut s).await;
        assert_eq!(
            req2["chat_template_kwargs"]["reasoning_effort"], "low",
            "Attempt 1 length-only spiral recovery MUST immediately step down effective provider effort"
        );
        let rec_max_tokens = req2["max_tokens"].as_u64().unwrap();
        assert_eq!(
            rec_max_tokens, base_max_tokens,
            "spiral recovery must not choke max_tokens below normal budget ({rec_max_tokens} vs {base_max_tokens})"
        );
        let last_msg = req2["messages"].as_array().unwrap().last().unwrap()["content"].as_str().unwrap();
        assert!(last_msg.contains("<turn_recovery kind=\"thinking_spiral\""), "{last_msg}");
        send_sse(
            &mut s,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"w1\",\"type\":\"function\",\"function\":{\"name\":\"write\",\"arguments\":\"{\\\"path\\\":\\\"ok.txt\\\",\\\"content\\\":\\\"recovered\\\\n\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // Turn 3: effort stays "high" AND normal max_tokens budget stays intact!
        let (mut s, _) = listener.accept().await.unwrap();
        let req3 = read_body(&mut s).await;
        assert_eq!(req3["chat_template_kwargs"]["reasoning_effort"], "high");
        assert_eq!(req3["max_tokens"].as_u64().unwrap(), base_max_tokens);
        send_sse(
            &mut s,
            "data: {\"choices\":[{\"delta\":{\"content\":\"Recovered from spiral.\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
        )
        .await;
    });

    let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
    llm.api_key = Some("test-key".into());
    let report = run_agent(RunConfig {
        llm,
        workspace: ws.clone(),
        sessions_root: dir.join("sessions"),
        run_id: "spiral-test".into(),
        prompt: "Write ok.txt".into(),
        system_prompt: None,
        enable_tools: true,
        enable_subagents: false,
        visual_qc: false,
        visual_verifier: false,
        verify_after_edit: false,
        check_cmd: None,
        in_realism_bench: false,
        max_turns: 6,
        max_parallel: 2,
        fast: false,
        delivery_attempt: 1,
        view_mode: ViewMode::Quiet,
        role_policy: crate::roles::RolePolicy::default(),
        compact_at_tokens: None,
        max_media_request_bytes: None,
    })
    .await
    .unwrap();

    server.await.unwrap();
    assert_eq!(report.status, "completed");
    assert_eq!(report.turn_retries.spiral_recoveries, 1);
    assert_eq!(std::fs::read_to_string(ws.join("ok.txt")).unwrap(), "recovered\n");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn truncated_length_turn_refuses_mutating_write_with_error_tool_result() {
    let dir = std::env::temp_dir().join(format!("alex-loop-cuttool-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        // Turn 1: finish_reason=length with a mutating write call -> MUST NOT write file!
        let (mut s, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s).await;
        send_sse(
            &mut s,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"cut1\",\"type\":\"function\",\"function\":{\"name\":\"write\",\"arguments\":\"{\\\"path\\\":\\\"bad.txt\\\",\\\"content\\\":\\\"partial\\\"}\"}}]},\"finish_reason\":\"length\"}]}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // Turn 2: model receives ERROR tool result immediately after assistant(tool_calls)
        let (mut s, _) = listener.accept().await.unwrap();
        let req2 = read_body(&mut s).await;
        let last_msg = req2["messages"].as_array().unwrap().last().unwrap();
        assert_eq!(last_msg["role"], "tool");
        assert_eq!(last_msg["tool_call_id"], "cut1");
        assert!(last_msg["content"].as_str().unwrap().starts_with("ERROR: refused `write` from truncated turn"));
        send_sse(
            &mut s,
            "data: {\"choices\":[{\"delta\":{\"content\":\"Understood, skipped cut write.\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
        )
        .await;
    });

    let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
    llm.api_key = Some("test-key".into());
    let report = run_agent(RunConfig {
        llm,
        workspace: ws.clone(),
        sessions_root: dir.join("sessions"),
        run_id: "cuttool-test".into(),
        prompt: "Write bad.txt".into(),
        system_prompt: None,
        enable_tools: true,
        enable_subagents: false,
        visual_qc: false,
        visual_verifier: false,
        verify_after_edit: false,
        check_cmd: None,
        in_realism_bench: false,
        max_turns: 4,
        max_parallel: 2,
        fast: false,
        delivery_attempt: 1,
        view_mode: ViewMode::Quiet,
        role_policy: crate::roles::RolePolicy::default(),
        compact_at_tokens: None,
        max_media_request_bytes: None,
    })
    .await
    .unwrap();

    server.await.unwrap();
    assert_eq!(report.status, "completed");
    assert_eq!(report.turn_retries.truncated_mutating_refusals, 1);
    assert!(!ws.join("bad.txt").exists(), "mutating write from finish_reason=length must NOT execute");
    let _ = std::fs::remove_dir_all(&dir);
}

fn valid_png_bytes(w: u32, h: u32) -> Vec<u8> {
    let rgba = vec![128u8; (w as usize) * (h as usize) * 4];
    let mut out = Vec::new();
    let mut enc = png::Encoder::new(&mut out, w, h);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    enc.write_header().unwrap().write_image_data(&rgba).unwrap();
    out
}

#[tokio::test]
async fn visual_verifier_rejects_defect_then_approves_fresh_png_with_thinking_low() {
    let dir = std::env::temp_dir().join(format!("alex-loop-verifier-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("shot1.png"), valid_png_bytes(128, 128)).unwrap();
    std::fs::write(ws.join("shot2.png"), valid_png_bytes(128, 128)).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        // Turn 1: write scene v1 + view shot1.png + zoom_image crop (crop must reach agent, NOT verifier!)
        let (mut s, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s).await;
        send_sse(
            &mut s,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"w1\",\"type\":\"function\",\"function\":{\"name\":\"write\",\"arguments\":\"{\\\"path\\\":\\\"scene.js\\\",\\\"content\\\":\\\"ok v1\\\\n\\\"}\"}},{\"index\":1,\"id\":\"v1\",\"type\":\"function\",\"function\":{\"name\":\"view_image\",\"arguments\":\"{\\\"path\\\":\\\"shot1.png\\\"}\"}},{\"index\":2,\"id\":\"z1\",\"type\":\"function\",\"function\":{\"name\":\"zoom_image\",\"arguments\":\"{\\\"path\\\":\\\"shot1.png\\\",\\\"x1\\\":100,\\\"y1\\\":100,\\\"x2\\\":500,\\\"y2\\\":500,\\\"scale\\\":2}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // Turn 2: model sees BOTH full shot1.png AND real zoom crop, then attempts completion -> gate passes -> Verifier!
        let (mut s, _) = listener.accept().await.unwrap();
        let req2 = read_body(&mut s).await;
        let req2_dump = serde_json::to_string(&req2).unwrap();
        assert!(
            req2_dump.contains("shot1.png#zoom("),
            "zoom_image must succeed and attach crop inline to agent conversation: {req2_dump}"
        );
        send_sse(
            &mut s,
            "data: {\"choices\":[{\"delta\":{\"content\":\"v1 ready\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
        )
        .await;

        // Verifier call 1: MUST run thinking=low, temp=0.2, max_tokens=2048, no tools, fresh 2-msg context w/ full shot1.png only (no #zoom crop) -> REJECT!
        let (mut s, _) = listener.accept().await.unwrap();
        let vreq1 = read_body(&mut s).await;
        assert_eq!(vreq1["chat_template_kwargs"]["enable_thinking"], true);
        assert_eq!(vreq1["chat_template_kwargs"]["reasoning_effort"], "low");
        assert_eq!(vreq1["temperature"], 0.2);
        assert_eq!(vreq1["max_tokens"], 2048);
        assert!(vreq1.get("tools").is_none());
        assert_eq!(vreq1["messages"].as_array().unwrap().len(), 2);
        let vdump1 = serde_json::to_string(&vreq1).unwrap();
        assert!(vdump1.contains("shot1.png") && !vdump1.contains("#zoom("), "zoom crop must NOT enter verifier: {vdump1}");
        send_sse(
            &mut s,
            "data: {\"choices\":[{\"delta\":{\"content\":\"{\\\"decision\\\":\\\"reject\\\",\\\"reason\\\":\\\"double tonemapped dark glass\\\"}\"},\"finish_reason\":\"stop\"}]}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":1400,\"completion_tokens\":20}}\n\ndata: [DONE]\n\n",
        )
        .await;

        // Turn 3: model receives <visual_verifier_feedback attempt="1/1">, fixes scene v2 + views shot2.png
        let (mut s, _) = listener.accept().await.unwrap();
        let req3 = read_body(&mut s).await;
        let last = req3["messages"].as_array().unwrap().last().unwrap()["content"].as_str().unwrap();
        assert!(
            last.contains("<visual_verifier_feedback attempt=\"1/1\">") && last.contains("double tonemapped dark glass"),
            "{last}"
        );
        send_sse(
            &mut s,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"w2\",\"type\":\"function\",\"function\":{\"name\":\"write\",\"arguments\":\"{\\\"path\\\":\\\"scene.js\\\",\\\"content\\\":\\\"ok v2\\\\n\\\"}\"}},{\"index\":1,\"id\":\"v2\",\"type\":\"function\",\"function\":{\"name\":\"view_image\",\"arguments\":\"{\\\"path\\\":\\\"shot2.png\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // Turn 4: model stops -> gate passes -> Verifier call 2 APPROVES!
        let (mut s, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s).await;
        send_sse(
            &mut s,
            "data: {\"choices\":[{\"delta\":{\"content\":\"v2 fixed and bright\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
        )
        .await;

        // Verifier call 2: approves!
        let (mut s, _) = listener.accept().await.unwrap();
        let vreq2 = read_body(&mut s).await;
        let vdump2 = serde_json::to_string(&vreq2).unwrap();
        assert!(vdump2.contains("shot2.png") && !vdump2.contains("shot1.png"), "stale shot1.png must have been cleared on edit: {vdump2}");
        send_sse(
            &mut s,
            "data: {\"choices\":[{\"delta\":{\"content\":\"{\\\"decision\\\":\\\"approve\\\",\\\"reason\\\":\\\"clean glass transmission and exposure\\\"}\"},\"finish_reason\":\"stop\"}]}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":1450,\"completion_tokens\":18}}\n\ndata: [DONE]\n\n",
        )
        .await;
    });

    let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
    llm.api_key = Some("test-key".into());
    let report = run_agent(RunConfig {
        llm,
        workspace: ws.clone(),
        sessions_root: dir.join("sessions"),
        run_id: "verifier-test".into(),
        prompt: "Build rain glass scene".into(),
        system_prompt: None,
        enable_tools: true,
        enable_subagents: false,
        visual_qc: true,
        visual_verifier: true,
        verify_after_edit: false,
        check_cmd: Some("grep -q 'ok v' scene.js".into()),
        in_realism_bench: false,
        max_turns: 30,
        max_parallel: 2,
        fast: false,
        delivery_attempt: 1,
        view_mode: ViewMode::Quiet,
        role_policy: crate::roles::RolePolicy::default(),
        compact_at_tokens: None,
        max_media_request_bytes: None,
    })
    .await
    .unwrap();

    server.await.unwrap();
    assert_eq!(report.status, "completed");
    assert!(report.visual_qc_passed);
    assert_eq!(report.verifier_calls, 2);
    assert_eq!(report.verifier_rejects, 1);
    assert_eq!(report.verifier_status, "approved");
    assert_eq!(report.verifier_prefill_tokens, 2_850);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn visual_verifier_skips_when_remaining_turns_below_headroom() {
    let dir = std::env::temp_dir().join(format!("alex-loop-verifier-headroom-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("shot1.png"), minimal_png(1280, 720)).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        // Turn 1: write scene + view shot1.png
        let (mut s, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s).await;
        send_sse(
            &mut s,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"w1\",\"type\":\"function\",\"function\":{\"name\":\"write\",\"arguments\":\"{\\\"path\\\":\\\"scene.js\\\",\\\"content\\\":\\\"ok v1\\\\n\\\"}\"}},{\"index\":1,\"id\":\"v1\",\"type\":\"function\",\"function\":{\"name\":\"view_image\",\"arguments\":\"{\\\"path\\\":\\\"shot1.png\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // Turn 2: model stops with only 8 turns remaining (< 20 headroom) -> verifier MUST NOT be called!
        let (mut s, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s).await;
        send_sse(
            &mut s,
            "data: {\"choices\":[{\"delta\":{\"content\":\"done cleanly\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
        )
        .await;
    });

    let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
    llm.api_key = Some("test-key".into());
    let report = run_agent(RunConfig {
        llm,
        workspace: ws.clone(),
        sessions_root: dir.join("sessions"),
        run_id: "verifier-headroom-test".into(),
        prompt: "Build scene".into(),
        system_prompt: None,
        enable_tools: true,
        enable_subagents: false,
        visual_qc: true,
        visual_verifier: true,
        verify_after_edit: false,
        check_cmd: Some("grep -q 'ok v1' scene.js".into()),
        in_realism_bench: false,
        max_turns: 10,
        max_parallel: 2,
        fast: false,
        delivery_attempt: 1,
        view_mode: ViewMode::Quiet,
        role_policy: crate::roles::RolePolicy::default(),
        compact_at_tokens: None,
        max_media_request_bytes: None,
    })
    .await
    .unwrap();

    server.await.unwrap();
    assert_eq!(report.status, "completed");
    assert!(report.visual_qc_passed);
    assert_eq!(report.verifier_calls, 0);
    assert_eq!(report.verifier_rejects, 0);
    assert_eq!(report.verifier_status, "skipped_low_headroom");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn images_remain_append_only_below_compaction_threshold_without_mid_run_folding() {
    // Lab Job 37 P0-4: loading 9 PNGs below the 78% compaction threshold MUST NOT fold older
    // PNGs in place mid-run (keeping every prior message byte-identical for RadixAttention).
    let dir = std::env::temp_dir().join(format!("alex-loop-p04-pngs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    for i in 1..=9 {
        std::fs::write(ws.join(format!("shot{i}.png")), minimal_png(64 + i as u32, 64)).unwrap();
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut prev_msgs: Vec<Value> = Vec::new();
        for i in 1..=9 {
            let (mut s, _) = listener.accept().await.unwrap();
            let req = read_body(&mut s).await;
            let msgs = req["messages"].as_array().unwrap();
            if !prev_msgs.is_empty() {
                assert_eq!(
                    &msgs[..prev_msgs.len()],
                    &prev_msgs[..],
                    "P0-4: history prefix mutated mid-run on PNG turn {i}!"
                );
            }
            prev_msgs = msgs.clone();
            let sse = format!(
                "data: {{\"choices\":[{{\"delta\":{{\"tool_calls\":[{{\"index\":0,\"id\":\"v{i}\",\"type\":\"function\",\"function\":{{\"name\":\"view_image\",\"arguments\":\"{{\\\"path\\\":\\\"shot{i}.png\\\"}}\"}}}}]}},\"finish_reason\":\"tool_calls\"}}]}}\n\n\
                 data: {{\"choices\":[],\"usage\":{{\"prompt_tokens\":{},\"completion_tokens\":10,\"prompt_tokens_details\":{{\"cached_tokens\":{}}}}}}}\n\n\
                 data: [DONE]\n\n",
                200 * i,
                200 * (i - 1)
            );
            send_sse(&mut s, &sse).await;
        }

        // Turn 10: all 9 PNGs are still intact in history (zero mid-run folding!).
        let (mut s, _) = listener.accept().await.unwrap();
        let req10 = read_body(&mut s).await;
        let msgs10 = req10["messages"].as_array().unwrap();
        assert_eq!(&msgs10[..prev_msgs.len()], &prev_msgs[..], "P0-4: turn 10 prefix must remain byte-identical");
        let serialized = serde_json::to_string(&req10).unwrap();
        assert_eq!(
            serialized.matches("data:image/png;base64,").count(),
            9,
            "P0-4: all 9 PNGs must remain unfolded below 78% threshold"
        );
        assert!(!serialized.contains("folded to stay within image working-set cap"));
        send_sse(
            &mut s,
            "data: {\"choices\":[{\"delta\":{\"content\":\"All 9 shots inspected append-only.\"},\"finish_reason\":\"stop\"}]}\n\n\
             data: {\"choices\":[],\"usage\":{\"prompt_tokens\":2000,\"completion_tokens\":10,\"prompt_tokens_details\":{\"cached_tokens\":1800}}}\n\n\
             data: [DONE]\n\n",
        )
        .await;
    });

    let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
    llm.api_key = Some("test-key".into());
    let report = run_agent(RunConfig {
        llm,
        workspace: ws.clone(),
        sessions_root: dir.join("sessions"),
        run_id: "p04-append-only".into(),
        prompt: "Inspect 9 shots".into(),
        system_prompt: None,
        enable_tools: true,
        enable_subagents: false,
        visual_qc: false,
        visual_verifier: false,
        verify_after_edit: false,
        check_cmd: None,
        in_realism_bench: false,
        max_turns: 12,
        max_parallel: 2,
        fast: false,
        delivery_attempt: 1,
        view_mode: ViewMode::Quiet,
        role_policy: crate::roles::RolePolicy::default(),
        compact_at_tokens: None,
        max_media_request_bytes: None,
    })
    .await
    .unwrap();

    server.await.unwrap();
    assert_eq!(report.status, "completed");
    assert!(report.turn_latencies.iter().all(|t| !t.compacted_before_turn));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn verify_after_edit_reminds_once_without_blocking_when_bash_skipped_after_write() {
    let dir = std::env::temp_dir().join(format!("alex-loop-p15-verify-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        // Turn 1: model writes app.py
        let (mut s, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s).await;
        send_sse(
            &mut s,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"w1\",\"type\":\"function\",\"function\":{\"name\":\"write\",\"arguments\":\"{\\\"path\\\":\\\"app.py\\\",\\\"content\\\":\\\"print(42)\\\\n\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // Turn 2: model tries to stop WITHOUT running bash verification!
        let (mut s, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s).await;
        send_sse(
            &mut s,
            "data: {\"choices\":[{\"delta\":{\"content\":\"Wrote app.py.\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
        )
        .await;

        // Turn 3: harness injected non-blocking <verification_reminder> -> model runs python3 app.py!
        let (mut s, _) = listener.accept().await.unwrap();
        let req3 = read_body(&mut s).await;
        let last3 = req3["messages"].as_array().unwrap().last().unwrap()["content"].as_str().unwrap();
        assert!(last3.contains("<verification_reminder attempt=\"1/2\">"), "expected P1-5 reminder: {last3}");
        send_sse(
            &mut s,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"b1\",\"type\":\"function\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"command\\\":\\\"python3 app.py\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // Turn 4: after passing bash exit_code=0, model finishes cleanly!
        let (mut s, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s).await;
        send_sse(
            &mut s,
            "data: {\"choices\":[{\"delta\":{\"content\":\"Verified output 42.\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
        )
        .await;
    });

    let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
    llm.api_key = Some("test-key".into());
    let report = run_agent(RunConfig {
        llm,
        workspace: ws.clone(),
        sessions_root: dir.join("sessions"),
        run_id: "p15-verify".into(),
        prompt: "Create app.py that prints 42.".into(),
        system_prompt: None,
        enable_tools: true,
        enable_subagents: false,
        visual_qc: false,
        visual_verifier: false,
        verify_after_edit: true,
        check_cmd: None,
        in_realism_bench: false,
        max_turns: 8,
        max_parallel: 2,
        fast: false,
        delivery_attempt: 1,
        view_mode: ViewMode::Quiet,
        role_policy: crate::roles::RolePolicy::default(),
        compact_at_tokens: None,
        max_media_request_bytes: None,
    })
    .await
    .unwrap();

    server.await.unwrap();
    assert_eq!(report.status, "completed");
    assert_eq!(report.turns, 4);
    assert_eq!(report.final_answer, "Verified output 42.");
    let jsonl = std::fs::read_to_string(&report.session_log).unwrap();
    assert!(jsonl.contains("\"type\":\"verification_reminder\""));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn repeated_identical_tool_failures_inject_non_blocking_stuck_hint_without_hard_stop() {
    let dir = std::env::temp_dir().join(format!("alex-loop-p15-stuck-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("f.txt"), "actual content\n").unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        // Turns 1..=3: model repeats the exact same failing edit 3 times in a row!
        for i in 1..=3 {
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_body(&mut s).await;
            let sse = format!(
                "data: {{\"choices\":[{{\"delta\":{{\"tool_calls\":[{{\"index\":0,\"id\":\"e{i}\",\"type\":\"function\",\"function\":{{\"name\":\"edit\",\"arguments\":\"{{\\\"path\\\":\\\"f.txt\\\",\\\"old_text\\\":\\\"MISSING\\\",\\\"new_text\\\":\\\"X\\\"}}\"}}}}]}},\"finish_reason\":\"tool_calls\"}}]}}\n\ndata: [DONE]\n\n"
            );
            send_sse(&mut s, &sse).await;
        }

        // Turn 4: MUST NOT have hard-stopped! Tool result for e3 carries <stuck_hint> and model recovers cleanly!
        let (mut s, _) = listener.accept().await.unwrap();
        let req4 = read_body(&mut s).await;
        let last_tool = req4["messages"].as_array().unwrap().last().unwrap()["content"].as_str().unwrap();
        assert!(
            last_tool.contains("<stuck_hint tool=\"edit\" streak=\"3\">"),
            "expected non-blocking stuck_hint on 3rd identical failure: {last_tool}"
        );
        send_sse(
            &mut s,
            "data: {\"choices\":[{\"delta\":{\"content\":\"Recovered after stuck hint.\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
        )
        .await;
    });

    let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
    llm.api_key = Some("test-key".into());
    let report = run_agent(RunConfig {
        llm,
        workspace: ws.clone(),
        sessions_root: dir.join("sessions"),
        run_id: "p15-stuck".into(),
        prompt: "Edit f.txt".into(),
        system_prompt: None,
        enable_tools: true,
        enable_subagents: false,
        visual_qc: false,
        visual_verifier: false,
        verify_after_edit: false,
        check_cmd: None,
        in_realism_bench: false,
        max_turns: 8,
        max_parallel: 2,
        fast: false,
        delivery_attempt: 1,
        view_mode: ViewMode::Quiet,
        role_policy: crate::roles::RolePolicy::default(),
        compact_at_tokens: None,
        max_media_request_bytes: None,
    })
    .await
    .unwrap();

    server.await.unwrap();
    assert_eq!(report.status, "completed", "P1-5 must NEVER hard-stop on repeated failures");
    assert_eq!(report.turns, 4);
    assert_eq!(report.final_answer, "Recovered after stuck hint.");
    assert_eq!(report.edit_stats.failed, 3);
    let jsonl = std::fs::read_to_string(&report.session_log).unwrap();
    assert!(jsonl.contains("\"type\":\"stuck_hint\""));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn task_tool_discovers_plugin_enforces_read_only_falls_back_from_swarm_and_emits_task_bench() {
    let dir = std::env::temp_dir().join(format!("alex-task-plugin-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    std::fs::create_dir_all(ws.join(".alex/tasks")).unwrap();
    std::fs::write(
        ws.join(".alex/tasks/auditor.md"),
        "# Read-only security auditor\nAudit files strictly without modifying the workspace.\n",
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        // 1. Parent turn: receives <available_task_types> in user message, sends X-Alex-Speed: fast, delegates `task`.
        let (mut s1, _) = listener.accept().await.unwrap();
        let (h1, b1) = read_request_headers_and_body(&mut s1).await;
        let h1_low = h1.to_ascii_lowercase();
        assert!(h1_low.contains("x-alex-role: orchestrator"), "{h1}");
        assert!(h1_low.contains("x-alex-speed: fast"), "{h1}");
        assert_eq!(b1["model"], "alex");
        let parent_user = b1["messages"][1]["content"].as_str().unwrap_or("");
        assert!(parent_user.contains("<available_task_types>"), "missing plugin index:\n{parent_user}");
        assert!(parent_user.contains("`auditor` (project): Read-only security auditor"), "{parent_user}");
        send_sse(
            &mut s1,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"t1\",\"type\":\"function\",\"function\":{\"name\":\"task\",\"arguments\":\"{\\\"tasks\\\":[{\\\"id\\\":\\\"audit1\\\",\\\"task_type\\\":\\\"auditor\\\",\\\"read_only\\\":true,\\\"objective\\\":\\\"Try writing foo.txt then report\\\"}]}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":20}}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // 2. Worker attempt 1 hits `alex-swarm` with `X-Alex-Role: subagent` -> return 404 to test key-lack fallback!
        let (mut s2, _) = listener.accept().await.unwrap();
        let (h2, b2) = read_request_headers_and_body(&mut s2).await;
        let h2_low = h2.to_ascii_lowercase();
        assert!(h2_low.contains("x-alex-role: subagent"), "{h2}");
        assert!(h2_low.contains("x-alex-parent-session-id: task-e2e"), "{h2}");
        assert!(h2_low.contains("x-alex-context-budget: 65536"), "{h2}");
        assert_eq!(b2["model"], "alex-swarm", "parent `alex` must route worker to `alex-swarm`");
        let err_body = r#"{"error":{"message":"model alex-swarm not found for key"}}"#;
        let resp_404 = format!(
            "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err_body}",
            err_body.len()
        );
        s2.write_all(resp_404.as_bytes()).await.unwrap();

        // 3. Worker automatic fallback hits `alex`, injects custom `.alex/tasks/auditor.md` body in tail, attempts `write` (blocked!).
        let (mut s3, _) = listener.accept().await.unwrap();
        let (_h3, b3) = read_request_headers_and_body(&mut s3).await;
        assert_eq!(b3["model"], "alex", "fallback must run on parent model `alex`");
        let w_user = b3["messages"][1]["content"].as_str().unwrap_or("");
        assert!(w_user.contains("Audit files strictly without modifying"), "{w_user}");
        send_sse(
            &mut s3,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"w1\",\"type\":\"function\",\"function\":{\"name\":\"write\",\"arguments\":\"{\\\"path\\\":\\\"foo.txt\\\",\\\"content\\\":\\\"illegal\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":120,\"completion_tokens\":15,\"prompt_tokens_details\":{\"cached_tokens\":60}}}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // 4. Worker sees read_only refusal and finishes cleanly!
        let (mut s4, _) = listener.accept().await.unwrap();
        let b4 = read_body(&mut s4).await;
        let tool_msg = b4["messages"].as_array().unwrap().last().unwrap()["content"].as_str().unwrap();
        assert!(tool_msg.contains("read_only=true"), "expected read_only refusal, got: {tool_msg}");
        send_sse(
            &mut s4,
            "data: {\"choices\":[{\"delta\":{\"content\":\"Audit clean: read-only enforced.\"},\"finish_reason\":\"stop\"}]}\n\n\
             data: {\"choices\":[],\"usage\":{\"prompt_tokens\":160,\"completion_tokens\":12,\"prompt_tokens_details\":{\"cached_tokens\":120}}}\n\n\
             data: [DONE]\n\n",
        )
        .await;

        // 5. Parent finishes with final answer.
        let (mut s5, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s5).await;
        send_sse(
            &mut s5,
            "data: {\"choices\":[{\"delta\":{\"content\":\"All tasks verified.\"},\"finish_reason\":\"stop\"}]}\n\n\
             data: {\"choices\":[],\"usage\":{\"prompt_tokens\":220,\"completion_tokens\":10,\"prompt_tokens_details\":{\"cached_tokens\":100}}}\n\n\
             data: [DONE]\n\n",
        )
        .await;
    });

    let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex", ThinkingLevel::High);
    llm.api_key = Some("test-key".into());
    let report = run_agent(RunConfig {
        llm,
        workspace: ws.clone(),
        sessions_root: dir.join("sessions"),
        run_id: "task-e2e".into(),
        prompt: "Run auditor task.".into(),
        system_prompt: None,
        enable_tools: true,
        enable_subagents: true,
        visual_qc: false,
        visual_verifier: false,
        verify_after_edit: false,
        check_cmd: None,
        in_realism_bench: false,
        max_turns: 0, // also exercises flexible turns!
        max_parallel: 6,
        fast: true,
        delivery_attempt: 1,
        view_mode: ViewMode::Quiet,
        role_policy: crate::roles::RolePolicy::default(),
        compact_at_tokens: None,
        max_media_request_bytes: None,
    })
    .await
    .unwrap();

    server.await.unwrap();
    assert_eq!(report.status, "completed");
    assert!(report.fast);
    assert!(report.single_window_solved);
    assert!(!ws.join("foo.txt").exists(), "read_only worker MUST NOT write files");
    assert_eq!(report.task_bench.len(), 1);
    let tb = &report.task_bench[0];
    assert_eq!(tb.task_id, "audit1");
    assert_eq!(tb.task_type, "auditor");
    assert_eq!(tb.parent_model, "alex");
    assert_eq!(tb.worker_model, "alex"); // fell back cleanly from alex-swarm
    assert!(tb.read_only);
    assert!(tb.fast);
    assert!(tb.ok);
    assert_eq!(tb.exit_reason, "completed");
    assert_eq!(tb.peak_ctx_tokens, 160);
    let jsonl = std::fs::read_to_string(&report.session_log).unwrap();
    assert!(jsonl.contains("\"type\":\"task_bench\""));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn disposable_eco_worker_stays_on_eco_and_exits_without_compaction_on_overflow() {
    let dir = std::env::temp_dir().join(format!("alex-task-singlewin-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        // 1. Parent (`alex-eco`) delegates one `task`
        let (mut s1, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s1).await;
        send_sse(
            &mut s1,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"t1\",\"type\":\"function\",\"function\":{\"name\":\"task\",\"arguments\":\"{\\\"tasks\\\":[{\\\"id\\\":\\\"big1\\\",\\\"objective\\\":\\\"Huge scope\\\"}]}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":80,\"completion_tokens\":20}}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // 2. Worker MUST stay on `alex-eco` (never silently upgrade to `alex-swarm`); server returns 400 overflow.
        let (mut s2, _) = listener.accept().await.unwrap();
        let b2 = read_body(&mut s2).await;
        assert_eq!(b2["model"], "alex-eco", "alex-eco worker MUST remain on alex-eco");
        let err_body = r#"{"error":{"message":"This model's maximum context length is 65536 tokens. However, you requested 70000 tokens (66000 in the messages, 4000 in the completion)."}}"#;
        let resp_400 = format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err_body}",
            err_body.len()
        );
        s2.write_all(resp_400.as_bytes()).await.unwrap();

        // 3. Parent receives honest `worker_window_exhausted` without worker ever compacting!
        let (mut s3, _) = listener.accept().await.unwrap();
        let b3 = read_body(&mut s3).await;
        let tool_msg = b3["messages"].as_array().unwrap().last().unwrap()["content"].as_str().unwrap();
        assert!(tool_msg.contains("worker_window_exhausted"), "expected worker_window_exhausted, got: {tool_msg}");
        send_sse(
            &mut s3,
            "data: {\"choices\":[{\"delta\":{\"content\":\"Need to split scope.\"},\"finish_reason\":\"stop\"}]}\n\n\
             data: {\"choices\":[],\"usage\":{\"prompt_tokens\":140,\"completion_tokens\":10}}\n\n\
             data: [DONE]\n\n",
        )
        .await;
    });

    let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-eco", ThinkingLevel::High);
    llm.api_key = Some("test-key".into());
    let report = run_agent(RunConfig {
        llm,
        workspace: ws.clone(),
        sessions_root: dir.join("sessions"),
        run_id: "eco-singlewin".into(),
        prompt: "Run eco task.".into(),
        system_prompt: None,
        enable_tools: true,
        enable_subagents: true,
        visual_qc: false,
        visual_verifier: false,
        verify_after_edit: false,
        check_cmd: None,
        in_realism_bench: false,
        max_turns: 6,
        max_parallel: 4,
        fast: false,
        delivery_attempt: 1,
        view_mode: ViewMode::Quiet,
        role_policy: crate::roles::RolePolicy::default(),
        compact_at_tokens: None,
        max_media_request_bytes: None,
    })
    .await
    .unwrap();

    server.await.unwrap();
    assert_eq!(report.status, "completed");
    assert_eq!(report.task_bench.len(), 1);
    let tb = &report.task_bench[0];
    assert_eq!(tb.worker_model, "alex-eco");
    assert!(!tb.ok);
    assert_eq!(tb.exit_reason, "worker_window_exhausted");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn economics_ledger_attributes_read_injection_kv_carriage_and_gateway_cost_energy() {
    let dir = std::env::temp_dir().join(format!("alex-econ-ledger-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("big.txt"), "hello world ".repeat(120)).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let send_sse_with_econ = |sse: &'static str, speed: &'static str, usd: f64, wh: f64| {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nX-Alex-Speed-Applied: {speed}\r\nX-Alex-Cost-USD: {usd}\r\nX-Alex-Energy-Wh: {wh}\r\nConnection: close\r\n\r\n{sse}"
            )
        };

        // Turn 1: agent calls `read` on big.txt
        let (mut s1, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s1).await;
        let r1 = send_sse_with_econ(
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"r1\",\"type\":\"function\",\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"path\\\":\\\"big.txt\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":20,\"prompt_tokens_details\":{\"cached_tokens\":0}}}\n\n",
                "data: [DONE]\n\n"
            ),
            "fast",
            0.0010,
            0.050,
        );
        s1.write_all(r1.as_bytes()).await.unwrap();
        let _ = s1.shutdown().await;

        // Turn 2: read output sits in context, agent calls `glob`
        let (mut s2, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s2).await;
        let r2 = send_sse_with_econ(
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"g1\",\"type\":\"function\",\"function\":{\"name\":\"glob\",\"arguments\":\"{\\\"pattern\\\":\\\"*.txt\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":650,\"completion_tokens\":15,\"prompt_tokens_details\":{\"cached_tokens\":500}}}\n\n",
                "data: [DONE]\n\n"
            ),
            "fast-tasks-only",
            0.0015,
            0.075,
        );
        s2.write_all(r2.as_bytes()).await.unwrap();
        let _ = s2.shutdown().await;

        // Turn 3: both read + glob sit in KV cache; agent finishes cleanly
        let (mut s3, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s3).await;
        let r3 = send_sse_with_econ(
            "data: {\"choices\":[{\"delta\":{\"content\":\"Done.\"},\"finish_reason\":\"stop\"}]}\n\n\
             data: {\"choices\":[],\"usage\":{\"prompt_tokens\":720,\"completion_tokens\":10,\"prompt_tokens_details\":{\"cached_tokens\":660}}}\n\n\
             data: [DONE]\n\n",
            "fast-tasks-only",
            0.0005,
            0.025,
        );
        s3.write_all(r3.as_bytes()).await.unwrap();
        let _ = s3.shutdown().await;
    });

    let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex", ThinkingLevel::High);
    llm.api_key = Some("test-key".into());
    let report = run_agent(RunConfig {
        llm,
        workspace: ws.clone(),
        sessions_root: dir.join("sessions"),
        run_id: "econ-test".into(),
        prompt: "Inspect big.txt".into(),
        system_prompt: None,
        enable_tools: true,
        enable_subagents: false,
        visual_qc: false,
        visual_verifier: false,
        verify_after_edit: false,
        check_cmd: None,
        in_realism_bench: false,
        max_turns: 8,
        max_parallel: 4,
        fast: true,
        delivery_attempt: 1,
        view_mode: ViewMode::Quiet,
        role_policy: crate::roles::RolePolicy::default(),
        compact_at_tokens: None,
        max_media_request_bytes: None,
    })
    .await
    .unwrap();

    server.await.unwrap();
    assert_eq!(report.status, "completed");
    let econ = &report.economics;
    assert_eq!(econ.speed_applied.as_deref(), Some("fast-tasks-only"));
    assert!((econ.total_cost_usd.unwrap() - 0.0030).abs() < 1e-9);
    assert!((econ.total_energy_wh.unwrap() - 0.150).abs() < 1e-9);
    assert_eq!(econ.kv_cache_avoided_prefill_tokens, 1_160);

    let read_op = econ.by_operation.get("read").expect("read op in economics ledger");
    let glob_op = econ.by_operation.get("glob").expect("glob op in economics ledger");
    assert_eq!(read_op.calls, 1);
    assert!(read_op.injected_tokens > 400, "big.txt read should inject >400 tokens, got {}", read_op.injected_tokens);
    // `read` output was carried in KV across turns 2 and 3 (2x its injected_tokens!)
    assert_eq!(read_op.carried_kv_token_turns, read_op.injected_tokens * 2);
    // `glob` output was carried in KV only on turn 3 (1x its injected_tokens)
    assert_eq!(glob_op.carried_kv_token_turns, glob_op.injected_tokens);
    assert!(read_op.context_share_pct > glob_op.context_share_pct);
    assert!(read_op.attributed_cost_usd.unwrap() > glob_op.attributed_cost_usd.unwrap());
    assert!(read_op.attributed_energy_wh.unwrap() > glob_op.attributed_energy_wh.unwrap());
    let sum_cost = read_op.attributed_cost_usd.unwrap() + glob_op.attributed_cost_usd.unwrap();
    assert!((sum_cost - 0.0030).abs() < 1e-6);

    let jsonl = std::fs::read_to_string(&report.session_log).unwrap();
    assert!(jsonl.contains("\"economics\""));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pending_png_dedupe_replaces_duplicate_live_sha256_with_text_backref() {
    let mut live = LivePngHistory::default();
    let png_a = StoredPng {
        sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        width: 512,
        height: 512,
        bytes: 128,
        path: Some("/tmp/a.png".into()),
        raw_png: vec![0x89, 0x50, 0x4E, 0x47],
    };
    let png_b = StoredPng {
        sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
        width: 512,
        height: 512,
        bytes: 128,
        path: Some("/tmp/b.png".into()),
        raw_png: vec![0x89, 0x50, 0x4E, 0x48],
    };

    // Turn 2 attaches png_a (new) + duplicate png_a in same batch -> only 1 image part!
    let mut msgs = Vec::new();
    let msg1 = build_pending_png_message(
        vec![("frame_1".into(), png_a.clone()), ("frame_1_again".into(), png_a.clone())],
        2,
        "yes",
        &msgs,
        &[],
        DEFAULT_MAX_MEDIA_REQUEST_BYTES,
        &mut live,
    );
    match &msg1 {
        ChatMessage::User { parts } => {
            let img_count = parts.iter().filter(|p| p.is_multimodal()).count();
            assert_eq!(img_count, 1, "same-turn duplicate PNG sha256 must be deduplicated");
            let joined: String = parts
                .iter()
                .filter_map(|p| match p {
                    ContentPart::Text(t) => Some(t.as_str()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("\n");
            assert!(joined.contains("byte-identical to previously attached image `frame_1` from turn=2"));
        }
        _ => panic!("expected user message"),
    }
    msgs.push(msg1);

    // Turn 5 re-views png_a (already live -> deduped!) and views new png_b (attached!)
    let msg2 = build_pending_png_message(
        vec![("recheck_a".into(), png_a), ("frame_2".into(), png_b)],
        5,
        "yes",
        &msgs,
        &[],
        DEFAULT_MAX_MEDIA_REQUEST_BYTES,
        &mut live,
    );
    match msg2 {
        ChatMessage::User { parts } => {
            let img_count = parts.iter().filter(|p| p.is_multimodal()).count();
            assert_eq!(img_count, 1, "only novel png_b should emit an image payload");
        }
        _ => panic!("expected user message"),
    }
}

#[test]
fn kv_miss_waterfall_follows_job38_deterministic_priority() {
    // 0) Unreported cached_tokens (e.g. vLLM null prompt_tokens_details) -> "unreported", never false eviction!
    assert_eq!(
        classify_kv_miss(false, false, true, 0, false, false, false, false, false, &[1000]),
        Some("unreported")
    );
    // 1) Client prefix/header mutation takes top priority when cached_tokens is reported.
    assert_eq!(
        classify_kv_miss(true, false, true, 0, true, true, false, true, true, &[1000]),
        Some("client")
    );
    assert_eq!(
        classify_kv_miss(true, false, true, 0, true, false, true, true, true, &[1000]),
        Some("client")
    );
    // 2) New media set with 0 cached tokens -> engine_image_namespace.
    assert_eq!(
        classify_kv_miss(true, false, true, 0, true, false, false, true, true, &[1000]),
        Some("engine_image_namespace")
    );
    // 3) Replica bounce when served_by changed.
    assert_eq!(
        classify_kv_miss(true, false, true, 500, true, false, false, false, true, &[1000]),
        Some("replica_bounce")
    );
    // 4) Earlier turn boundary match -> engine_checkpoint_fallback.
    assert_eq!(
        classify_kv_miss(true, false, true, 1024, true, false, false, false, false, &[1000, 4096]),
        Some("engine_checkpoint_fallback")
    );
    // 5) Otherwise -> engine_eviction.
    assert_eq!(
        classify_kv_miss(true, false, true, 256, true, false, false, false, false, &[4096]),
        Some("engine_eviction")
    );
    // Warm turn (not thrashing, cached > 0) -> None.
    assert_eq!(
        classify_kv_miss(false, false, true, 4096, true, false, false, false, false, &[4096]),
        None
    );
    // Post-compaction turn -> None (expected cold rebuild).
    assert_eq!(
        classify_kv_miss(true, true, true, 0, true, true, false, false, false, &[4096]),
        None
    );
}

#[test]
fn trace_audit_helpers_and_scratch_write_contract() {
    // 1) Truncated JSON detector catches bare `{` / partial JSON (including `[true,`, `[null`),
    //    NEVER false-positives on prose or `[P1]` / `[Summary]` / `[1]` / `[PASS]` / Markdown links.
    assert!(looks_like_truncated_json("{"));
    assert!(looks_like_truncated_json("  {\"path\": \"src/main.rs\""));
    assert!(looks_like_truncated_json("[{\"id\": 1"));
    assert!(looks_like_truncated_json("[true,"));
    assert!(looks_like_truncated_json("[tru"));
    assert!(looks_like_truncated_json("[fals"));
    assert!(looks_like_truncated_json("[nu"));
    assert!(looks_like_truncated_json("[null"));
    assert!(looks_like_truncated_json("["));
    assert!(!looks_like_truncated_json("{\"ok\": true}"));
    assert!(!looks_like_truncated_json("[P1] Fix the bounds check"));
    assert!(!looks_like_truncated_json("[Summary] Completed all edits."));
    assert!(!looks_like_truncated_json("[1] Verified shaders."));
    assert!(!looks_like_truncated_json("[PASS] All tests green."));
    assert!(!looks_like_truncated_json("[docs](https://example.com) updated."));
    assert!(!looks_like_truncated_json("Completed edits to scene.js and verified."));
    assert!(!looks_like_truncated_json(""));

    // 2) Unreported cached_tokens returns None for KV hit %; mixed reported + unreported turns
    //    compute KV hit % strictly over measured prompt tokens (never diluted by unreported turns).
    let unreported = TokenUsage {
        prompt_tokens: 20_000,
        completion_tokens: 200,
        cached_tokens: 0,
        reasoning_tokens: 0,
        cached_tokens_reported: false,
        cached_reported_prompt_tokens: None,
    };
    assert_eq!(compute_overall_kv_hit_pct(&unreported), None);
    let reported_zero = TokenUsage { cached_tokens_reported: true, ..unreported.clone() };
    assert_eq!(compute_overall_kv_hit_pct(&reported_zero), Some(0.0));

    let mut mixed = TokenUsage::default();
    mixed.add(&TokenUsage {
        prompt_tokens: 100,
        completion_tokens: 10,
        cached_tokens: 100,
        reasoning_tokens: 0,
        cached_tokens_reported: true,
        cached_reported_prompt_tokens: None,
    });
    mixed.add(&TokenUsage {
        prompt_tokens: 100,
        completion_tokens: 10,
        cached_tokens: 0,
        reasoning_tokens: 0,
        cached_tokens_reported: false,
        cached_reported_prompt_tokens: None,
    });
    assert_eq!(mixed.measured_prompt_tokens(), 100);
    assert_eq!(compute_overall_kv_hit_pct(&mixed), Some(100.0));

    // 3) Single-task summarize_tool_args renders single-object calls cleanly, including empty tasks:[].
    assert_eq!(
        crate::live_view::summarize_tool_args("task", r#"{"id":"fix-sky","objective":"fix cloud shader"}"#),
        "task ×1 [fix-sky]"
    );
    assert_eq!(
        crate::live_view::summarize_tool_args("task", r#"{"objective":"default id task"}"#),
        "task ×1 [task-1]"
    );
    assert_eq!(
        crate::live_view::summarize_tool_args("task", r#"{"tasks":[],"objective":"fallback"}"#),
        "task ×1 [task-1]"
    );

    // 4) VerifierState records per-round prefill deltas (not cumulative lifetime totals).
    let mut vst = crate::verifier::VerifierState::new(crate::verifier::VerifierConfig::for_visual_qc(true, false));
    vst.prefill_tokens = 500;
    vst.rejects = 1;
    vst.record_round(2, "reject", 500, "dark corner");
    vst.prefill_tokens = 1_100;
    vst.record_round(4, "approve", 600, "fixed");
    vst.record_round(5, "skipped_low_headroom", 0, "low headroom");
    assert_eq!(vst.history.len(), 3);
    assert_eq!(vst.history[0].prefill_tokens, 500);
    assert_eq!(vst.history[1].prefill_tokens, 600);
    assert_eq!(vst.history[2].prefill_tokens, 0);

    // 4b) TurnSubagentMetrics tracks actual starts & true peak concurrency (sequential 2-step
    //     workflow -> spawned=2, peak=1; parallel 2-start -> spawned=2, peak=2 even on early drop).
    let seq_m = Arc::new(TurnSubagentMetrics::default());
    {
        let _g1 = seq_m.enter();
    }
    {
        let _g2 = seq_m.enter();
    }
    assert_eq!(seq_m.snapshot(), (2, 1));
    let par_m = Arc::new(TurnSubagentMetrics::default());
    {
        let g1 = par_m.enter();
        let _g2 = par_m.enter();
        drop(g1);
    }
    assert_eq!(par_m.snapshot(), (2, 2));

    // 5) Scratch path `.alex-scratch/` write AND edit do not dirty workspace mutation state;
    //    `/tmp/...` escapes fail with actionable hint; symlink escape out of workspace fails,
    //    and symlink from `.alex-scratch/src-link -> ../src` counts as mutating!
    let ws = std::env::temp_dir().join(format!("alex-scratch-test-{}", std::process::id()));
    let outside = std::env::temp_dir().join(format!("alex-scratch-outside-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&ws);
    let _ = std::fs::remove_dir_all(&outside);
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    let media = Arc::new(MediaStore::open(&ws.join(".media")).unwrap());
    let ctx = ToolContext::new(ws.clone(), ws.join(".spill"), Some(media)).unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let scratch_out = rt
        .block_on(ctx.execute("write", r#"{"path":".alex-scratch/probe.py","content":"print(1)\n"}"#));
    assert!(scratch_out.ok, "{}", scratch_out.output);
    assert!(!scratch_out.mutated_workspace, "scratch write must not dirty workspace mutation epoch");

    let scratch_edit = rt.block_on(ctx.execute(
        "edit",
        r#"{"path":".alex-scratch/probe.py","old_text":"print(1)","new_text":"print(2)"}"#,
    ));
    assert!(scratch_edit.ok, "{}", scratch_edit.output);
    assert!(!scratch_edit.mutated_workspace, "scratch edit must not dirty workspace mutation epoch");

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(ws.join("src"), ws.join(".alex-scratch/src-link")).unwrap();
        let sneaky_in_ws = rt.block_on(ctx.execute(
            "write",
            r#"{"path":".alex-scratch/src-link/real.rs","content":"fn main() {}\n"}"#,
        ));
        assert!(sneaky_in_ws.ok, "{}", sneaky_in_ws.output);
        assert!(
            sneaky_in_ws.mutated_workspace,
            "writing through symlink inside .alex-scratch into src/ MUST mark mutated_workspace=true"
        );

        symlink(&outside, ws.join(".alex-scratch/outside-link")).unwrap();
        let symlink_escape = rt.block_on(ctx.execute(
            "write",
            r#"{"path":".alex-scratch/outside-link/evil.txt","content":"nope\n"}"#,
        ));
        assert!(!symlink_escape.ok, "symlink escaping workspace must be refused");
    }

    let escape_out = rt
        .block_on(ctx.execute("write", r#"{"path":"/tmp/outside-probe.py","content":"print(1)\n"}"#));
    assert!(!escape_out.ok);
    assert!(
        escape_out.output.contains(".alex-scratch/"),
        "outside-workspace error must suggest .alex-scratch/: {}",
        escape_out.output
    );
    let _ = std::fs::remove_dir_all(&ws);
    let _ = std::fs::remove_dir_all(&outside);
}

#[tokio::test]
async fn task_tool_accepts_single_object_shorthand_and_emits_structured_worker_handoff_on_truncation() {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured_reqs: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured_srv = Arc::clone(&captured_reqs);
    let srv = tokio::spawn(async move {
        // Call 1: orchestrator calls `task` with a SINGLE top-level object (NO `tasks` array!).
        // Call 2: worker hits `max_turns = 1` returning truncated `{` partial JSON.
        // Call 3: automatic zero-tool `worker_handoff` pass returns clean structured summary + cost header!
        // Call 4: orchestrator finishes with final answer after receiving `<worker_handoff>`.
        let responses = [
            concat!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_single\",\"type\":\"function\",\"function\":{\"name\":\"task\",\"arguments\":\"{\\\"id\\\":\\\"micro-fix\\\",\\\"objective\\\":\\\"inspect scene\\\",\\\"max_turns\\\":1}\"}}]}}]}\n\n",
                "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":20,\"prompt_tokens_details\":null}}\n\n",
                "data: [DONE]\n\n"
            ),
            concat!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                "data: {\"choices\":[{\"delta\":{\"content\":\"{\"},\"finish_reason\":\"length\"}],\"usage\":{\"prompt_tokens\":120,\"completion_tokens\":5,\"prompt_tokens_details\":null}}\n\n",
                "data: [DONE]\n\n"
            ),
            concat!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nX-Alex-Cost-USD: 0.0125\r\nX-Alex-Energy-Wh: 0.42\r\nConnection: close\r\n\r\n",
                "data: {\"choices\":[{\"delta\":{\"content\":\"Handoff: inspected scene; remaining: adjust sun angle.\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":150,\"completion_tokens\":12,\"prompt_tokens_details\":null}}\n\n",
                "data: [DONE]\n\n"
            ),
            concat!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                "data: {\"choices\":[{\"delta\":{\"content\":\"Received single-task handoff cleanly.\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":220,\"completion_tokens\":10,\"prompt_tokens_details\":null}}\n\n",
                "data: [DONE]\n\n"
            ),
        ];
        for body in responses {
            let Ok(Ok((mut sock, _))) =
                tokio::time::timeout(std::time::Duration::from_secs(10), listener.accept()).await
            else {
                break;
            };
            let raw_req = read_full_http_request(&mut sock).await;
            captured_srv.lock().unwrap().push(raw_req);
            let _ = sock.write_all(body.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });

    let ws = std::env::temp_dir().join(format!("alex-single-task-handoff-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&ws);
    std::fs::create_dir_all(&ws).unwrap();

    let mut llm = AlexLlmConfig::new(format!("http://127.0.0.1:{port}/v1"), "test-model", ThinkingLevel::High);
    llm.api_key = Some("test-key".into());
    let report = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        run_agent(RunConfig {
            llm,
            workspace: ws.clone(),
            sessions_root: ws.join(".sessions"),
            run_id: "single-task-handoff".into(),
            prompt: "Run one micro task".into(),
            system_prompt: Some("You are a test orchestrator.".into()),
            enable_tools: true,
            enable_subagents: true,
            visual_qc: false,
            visual_verifier: false,
            verify_after_edit: false,
            check_cmd: None,
            in_realism_bench: false,
            max_turns: 4,
            max_parallel: 2,
            fast: false,
            delivery_attempt: 1,
            view_mode: ViewMode::Quiet,
            role_policy: crate::roles::RolePolicy::default(),
        compact_at_tokens: None,
        max_media_request_bytes: None,
        }),
    )
    .await
    .expect("run_agent must finish within bounded deadline")
    .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), srv)
        .await
        .expect("mock server must exit within deadline")
        .unwrap();

    let reqs = captured_reqs.lock().unwrap();
    assert_eq!(reqs.len(), 4, "expected 4 HTTP calls (parent -> worker -> handoff -> parent)");
    let handoff_body: Value = serde_json::from_str(
        reqs[2].split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or(""),
    )
    .expect("handoff HTTP body must be valid JSON");
    assert!(
        reqs[2].to_ascii_lowercase().contains("x-alex-turn-kind: worker_handoff"),
        "handoff call must carry x-alex-turn-kind: worker_handoff:\n{}",
        reqs[2]
    );
    assert!(
        handoff_body.get("tools").is_none(),
        "handoff JSON body must omit tools: {handoff_body}"
    );
    let parent_body: Value = serde_json::from_str(
        reqs[3].split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or(""),
    )
    .expect("parent HTTP body must be valid JSON");
    let tool_msg_content = parent_body["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m.get("role").and_then(Value::as_str) == Some("tool"))
        .filter_map(|m| m.get("content").and_then(Value::as_str))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        tool_msg_content.contains("<worker_handoff")
            && tool_msg_content.contains("Handoff: inspected scene; remaining: adjust sun angle."),
        "parent tool message must contain <worker_handoff> and recovered summary:\n{tool_msg_content}"
    );
    assert_eq!(report.status, "completed");
    assert_eq!(report.orchestration.subagents_spawned, 1);
    assert!(!report.usage.cached_tokens_reported);
    assert_eq!(report.kv_cache_hit_pct, None);
    assert_eq!(report.kv_thrash_turns, 0, "unreported cached_tokens must NEVER trip kv_thrash");
    assert!(
        report.economics.total_cost_usd.unwrap_or(0.0) >= 0.012,
        "handoff gateway cost must be included in worker economics: {:?}",
        report.economics
    );
    let _ = std::fs::remove_dir_all(&ws);
}

async fn read_full_http_request(sock: &mut tokio::net::TcpStream) -> String {
    use tokio::io::AsyncReadExt;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut expected_total: Option<usize> = None;
    while tokio::time::Instant::now() < deadline {
        if let Some(total) = expected_total
            && raw.len() >= total
        {
            break;
        }
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(rem, sock.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                raw.extend_from_slice(&chunk[..n]);
                if expected_total.is_none()
                    && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let header_str = String::from_utf8_lossy(&raw[..pos]);
                    let content_len = header_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                v.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    expected_total = Some(pos + 4 + content_len);
                }
            }
            _ => break,
        }
    }
    String::from_utf8_lossy(&raw).to_string()
}

#[tokio::test]
async fn task_tool_rejects_ambiguous_workflow_and_shorthand_combinations() {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured_srv = Arc::clone(&captured);
    let srv = tokio::spawn(async move {
        let responses = [
            concat!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"type\":\"function\",\"function\":{\"name\":\"task\",\"arguments\":\"{\\\"workflow\\\":\\\"demo\\\",\\\"objective\\\":\\\"fix\\\",\\\"read_only\\\":true}\"}},{\"index\":1,\"id\":\"c2\",\"type\":\"function\",\"function\":{\"name\":\"task\",\"arguments\":\"{\\\"tasks\\\":null,\\\"objective\\\":\\\"fix\\\"}\"}}]}}]}\n\n",
                "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":80,\"completion_tokens\":10,\"prompt_tokens_details\":null}}\n\n",
                "data: [DONE]\n\n"
            ),
            concat!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                "data: {\"choices\":[{\"delta\":{\"content\":\"Got both validation errors.\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":120,\"completion_tokens\":8,\"prompt_tokens_details\":null}}\n\n",
                "data: [DONE]\n\n"
            ),
        ];
        for body in responses {
            let Ok(Ok((mut sock, _))) =
                tokio::time::timeout(std::time::Duration::from_secs(10), listener.accept()).await
            else {
                break;
            };
            let raw_req = read_full_http_request(&mut sock).await;
            captured_srv.lock().unwrap().push(raw_req);
            let _ = sock.write_all(body.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });

    let ws = std::env::temp_dir().join(format!("alex-ambig-task-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&ws);
    std::fs::create_dir_all(&ws).unwrap();

    let mut llm = AlexLlmConfig::new(format!("http://127.0.0.1:{port}/v1"), "test-model", ThinkingLevel::High);
    llm.api_key = Some("test-key".into());
    let report = run_agent(RunConfig {
        llm,
        workspace: ws.clone(),
        sessions_root: ws.join(".sessions"),
        run_id: "ambig-task".into(),
        prompt: "Test ambiguous task calls".into(),
        system_prompt: Some("You are a test orchestrator.".into()),
        enable_tools: true,
        enable_subagents: true,
        visual_qc: false,
        visual_verifier: false,
        verify_after_edit: false,
        check_cmd: None,
        in_realism_bench: false,
        max_turns: 3,
        max_parallel: 2,
        fast: false,
        delivery_attempt: 1,
        view_mode: ViewMode::Quiet,
        role_policy: crate::roles::RolePolicy::default(),
        compact_at_tokens: None,
        max_media_request_bytes: None,
    })
    .await
    .unwrap();
    srv.await.unwrap();

    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), 2);
    assert!(
        reqs[1].contains("cannot combine `workflow`"),
        "workflow + objective + read_only must be refused:\n{}",
        reqs[1]
    );
    assert!(
        reqs[1].contains("cannot combine `tasks` array"),
        "wrongly-typed tasks + objective must be refused:\n{}",
        reqs[1]
    );
    assert_eq!(report.orchestration.subagents_spawned, 0);
    assert_eq!(report.orchestration.max_parallel_subagents, 0);
    assert!(
        report.task_bench.is_empty(),
        "ambiguous task calls must not launch any workers: {:?}",
        report.task_bench
    );
    let _ = std::fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn mom_routes_orchestrator_worker_and_verifier_to_separate_endpoints_with_xhigh_sampling() {
    use crate::roles::{RoleCliOverrides, RolePolicy, RolesFile};

    let dir = std::env::temp_dir().join(format!("alex-mom-3role-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("shot1.png"), valid_png_bytes(128, 128)).unwrap();
    std::fs::write(ws.join("shot2.png"), valid_png_bytes(128, 128)).unwrap();

    let orch_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let orch_addr = orch_listener.local_addr().unwrap();
    let worker_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let worker_addr = worker_listener.local_addr().unwrap();
    let verifier_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let verifier_addr = verifier_listener.local_addr().unwrap();

    let worker_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let worker_hits_srv = Arc::clone(&worker_hits);

    // 1. Dedicated Worker endpoint: receives `worker-swift` @ `xhigh`, edits `scene.js`.
    let worker_srv = tokio::spawn(async move {
        // Worker turn 1: write scene.js
        let (mut s, _) = worker_listener.accept().await.unwrap();
        let req1 = read_body(&mut s).await;
        worker_hits_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(req1["model"], "worker-swift");
        assert_eq!(req1["reasoning_effort"], "xhigh");
        assert_eq!(req1["chat_template_kwargs"]["reasoning_effort"], "xhigh");
        assert_eq!(req1["chat_template_kwargs"]["enable_thinking"], true);
        assert!(req1["max_tokens"].as_u64().unwrap() <= 16_384);
        send_sse(
            &mut s,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"ww1\",\"type\":\"function\",\"function\":{\"name\":\"write\",\"arguments\":\"{\\\"path\\\":\\\"scene.js\\\",\\\"content\\\":\\\"// worker draft v1\\\\n\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":20}}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // Worker turn 2: complete
        let (mut s, _) = worker_listener.accept().await.unwrap();
        let _ = read_body(&mut s).await;
        send_sse(
            &mut s,
            "data: {\"choices\":[{\"delta\":{\"content\":\"Wrote initial scene.js\"},\"finish_reason\":\"stop\"}]}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":140,\"completion_tokens\":15}}\n\ndata: [DONE]\n\n",
        )
        .await;
    });

    // 2. Dedicated Verifier endpoint: receives `verifier-vlm` @ `high`, rejects round 1, approves round 2.
    let verifier_srv = tokio::spawn(async move {
        let (mut s, _) = verifier_listener.accept().await.unwrap();
        let v1 = read_body(&mut s).await;
        assert_eq!(v1["model"], "verifier-vlm");
        assert_eq!(v1["reasoning_effort"], "high");
        assert_eq!(v1["chat_template_kwargs"]["reasoning_effort"], "high");
        assert_eq!(v1["max_tokens"], 16_384);
        assert!(v1.get("tools").is_none());
        send_sse(
            &mut s,
            "data: {\"choices\":[{\"delta\":{\"content\":\"{\\\"decision\\\":\\\"reject\\\",\\\"reason\\\":\\\"underexposed hero specular\\\"}\"},\"finish_reason\":\"stop\"}]}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":900,\"completion_tokens\":22}}\n\ndata: [DONE]\n\n",
        )
        .await;

        let (mut s, _) = verifier_listener.accept().await.unwrap();
        let v2 = read_body(&mut s).await;
        assert_eq!(v2["model"], "verifier-vlm");
        assert_eq!(v2["reasoning_effort"], "high");
        send_sse(
            &mut s,
            "data: {\"choices\":[{\"delta\":{\"content\":\"{\\\"decision\\\":\\\"approve\\\",\\\"reason\\\":\\\"specular highlights calibrated\\\"}\"},\"finish_reason\":\"stop\"}]}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":950,\"completion_tokens\":18}}\n\ndata: [DONE]\n\n",
        )
        .await;
    });

    // 3. Dedicated Orchestrator endpoint: delegates once -> views shot1 -> gets REJECT & latch ->
    //    attempts re-delegation (refused!) -> edits directly -> views shot2 -> gets APPROVE!
    let orch_srv = tokio::spawn(async move {
        // Turn 1: delegate via single-task shorthand
        let (mut s, _) = orch_listener.accept().await.unwrap();
        let r1 = read_body(&mut s).await;
        assert_eq!(r1["model"], "orch-vanilla");
        assert_eq!(r1["reasoning_effort"], "high");
        send_sse(
            &mut s,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"t1\",\"type\":\"function\",\"function\":{\"name\":\"task\",\"arguments\":\"{\\\"id\\\":\\\"scene\\\",\\\"objective\\\":\\\"Create scene.js\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // Turn 2: inspect shot1.png
        let (mut s, _) = orch_listener.accept().await.unwrap();
        let _ = read_body(&mut s).await;
        send_sse(
            &mut s,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"v1\",\"type\":\"function\",\"function\":{\"name\":\"view_image\",\"arguments\":\"{\\\"path\\\":\\\"shot1.png\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // Turn 3: claim done -> triggers verifier round 1 (REJECT -> latches delegation OFF)
        let (mut s, _) = orch_listener.accept().await.unwrap();
        let _ = read_body(&mut s).await;
        send_sse(
            &mut s,
            "data: {\"choices\":[{\"delta\":{\"content\":\"Draft v1 ready.\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
        )
        .await;

        // Turn 4: receives <delegation_latched_off files_touched="scene.js">, tries calling `task` anyway!
        let (mut s, _) = orch_listener.accept().await.unwrap();
        let r4 = read_body(&mut s).await;
        let last4 = r4["messages"].as_array().unwrap().last().unwrap()["content"].as_str().unwrap();
        assert!(
            last4.contains("<delegation_latched_off") && last4.contains("scene.js"),
            "latch notice must list worker-mutated files: {last4}"
        );
        send_sse(
            &mut s,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"t2\",\"type\":\"function\",\"function\":{\"name\":\"task\",\"arguments\":\"{\\\"id\\\":\\\"retry\\\",\\\"objective\\\":\\\"Fix specular\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // Turn 5: sees `delegation via task is latched OFF` error, repairs scene.js directly + views shot2.png
        let (mut s, _) = orch_listener.accept().await.unwrap();
        let r5 = read_body(&mut s).await;
        let r5_dump = serde_json::to_string(&r5).unwrap();
        assert!(
            r5_dump.contains("latched OFF"),
            "orchestrator must receive deterministic latch denial: {r5_dump}"
        );
        send_sse(
            &mut s,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"e2\",\"type\":\"function\",\"function\":{\"name\":\"edit\",\"arguments\":\"{\\\"path\\\":\\\"scene.js\\\",\\\"old_string\\\":\\\"draft v1\\\",\\\"new_string\\\":\\\"repaired v2\\\"}\"}},{\"index\":1,\"id\":\"v2\",\"type\":\"function\",\"function\":{\"name\":\"view_image\",\"arguments\":\"{\\\"path\\\":\\\"shot2.png\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // Turn 6: final answer -> triggers verifier round 2 (APPROVE)
        let (mut s, _) = orch_listener.accept().await.unwrap();
        let _ = read_body(&mut s).await;
        send_sse(
            &mut s,
            "data: {\"choices\":[{\"delta\":{\"content\":\"Repaired v2 verified.\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
        )
        .await;
    });

    let roles_json = format!(
        r#"{{
          "routes": {{
            "orch": {{ "base_url": "http://{orch_addr}/v1" }},
            "worker": {{ "base_url": "http://{worker_addr}/v1" }},
            "verifier": {{ "base_url": "http://{verifier_addr}/v1", "supports_vision": true }}
          }},
          "orchestrator": {{ "route": "orch", "model": "orch-vanilla", "effort": "high" }},
          "worker": {{ "route": "worker", "model": "worker-swift", "effort": "xhigh" }},
          "verifier": {{ "route": "verifier", "model": "verifier-vlm", "effort": "high" }}
        }}"#
    );
    let rf = RolesFile::parse_json(&roles_json).unwrap();
    let policy = RolePolicy::resolve(
        Some(&rf),
        &RoleCliOverrides {
            orchestrator_base_url: format!("http://{orch_addr}/v1"),
            orchestrator_model: "alex".into(),
            orchestrator_effort: ThinkingLevel::High,
            ..RoleCliOverrides::default()
        },
    )
    .unwrap();

    let mut llm = AlexLlmConfig::new(format!("http://{orch_addr}/v1"), "orch-vanilla", ThinkingLevel::High);
    llm.api_key = Some("test-key".into());
    llm = policy.apply_to_orchestrator_config(llm).unwrap();

    let report = run_agent(RunConfig {
        llm,
        workspace: ws.clone(),
        sessions_root: dir.join("sessions"),
        run_id: "mom-3role".into(),
        prompt: "Build scene.js".into(),
        system_prompt: Some("You are a test orchestrator.".into()),
        enable_tools: true,
        enable_subagents: true,
        visual_qc: true,
        visual_verifier: true,
        verify_after_edit: false,
        check_cmd: Some("true".into()),
        in_realism_bench: false,
        max_turns: 40,
        max_parallel: 2,
        fast: false,
        delivery_attempt: 1,
        view_mode: ViewMode::Quiet,
        role_policy: policy,
        compact_at_tokens: None,
        max_media_request_bytes: None,
    })
    .await
    .unwrap();

    orch_srv.await.unwrap();
    worker_srv.await.unwrap();
    verifier_srv.await.unwrap();

    assert_eq!(report.status, "completed");
    assert!(report.visual_qc_passed);
    assert!(report.delegation_latched_off);
    assert_eq!(worker_hits.load(std::sync::atomic::Ordering::SeqCst), 1, "latched task must never hit worker server");
    assert_eq!(report.task_bench.len(), 1);
    assert_eq!(report.task_bench[0].worker_model, "worker-swift");
    assert_eq!(report.task_bench[0].worker_effort.as_deref(), Some("xhigh"));
    assert_eq!(report.task_bench[0].worker_route.as_deref(), Some("worker"));
    assert_eq!(report.task_bench[0].mutated_files, vec!["scene.js".to_string()]);
    assert_eq!(report.verifier_history.len(), 2);
    assert_eq!(report.verifier_history[0].decision, "reject");
    assert_eq!(report.verifier_history[0].model.as_deref(), Some("verifier-vlm"));
    assert_eq!(report.verifier_history[0].effort.as_deref(), Some("high"));
    assert_eq!(report.verifier_history[0].route.as_deref(), Some("verifier"));
    assert_eq!(report.verifier_history[1].decision, "approve");
    assert_ne!(
        report.verifier_history[0].candidate_digest,
        report.verifier_history[1].candidate_digest,
        "repair round must verify a fresh workspace digest"
    );
    assert_eq!(std::fs::read_to_string(ws.join("scene.js")).unwrap(), "// worker repaired v2\n");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn mom_identical_digest_replay_after_reject_halts_as_verifier_rejected() {
    let dir = std::env::temp_dir().join(format!("alex-mom-same-digest-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("shot1.png"), valid_png_bytes(128, 128)).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        // Turn 1: write scene.js + view shot1.png
        let (mut s, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s).await;
        send_sse(
            &mut s,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"w1\",\"type\":\"function\",\"function\":{\"name\":\"write\",\"arguments\":\"{\\\"path\\\":\\\"scene.js\\\",\\\"content\\\":\\\"ok v1\\\\n\\\"}\"}},{\"index\":1,\"id\":\"v1\",\"type\":\"function\",\"function\":{\"name\":\"view_image\",\"arguments\":\"{\\\"path\\\":\\\"shot1.png\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;
        // Turn 2: claim done -> verifier call 1 rejects
        let (mut s, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s).await;
        send_sse(
            &mut s,
            "data: {\"choices\":[{\"delta\":{\"content\":\"done v1\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
        )
        .await;
        // Verifier call 1 -> REJECT
        let (mut s, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s).await;
        send_sse(
            &mut s,
            "data: {\"choices\":[{\"delta\":{\"content\":\"{\\\"decision\\\":\\\"reject\\\",\\\"reason\\\":\\\"clipped frame\\\"}\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
        )
        .await;
        // Turn 3: agent claims done AGAIN without modifying workspace -> must halt immediately without calling verifier!
        let (mut s, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s).await;
        send_sse(
            &mut s,
            "data: {\"choices\":[{\"delta\":{\"content\":\"retrying unchanged\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
        )
        .await;
    });

    let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "orch-vanilla", ThinkingLevel::High);
    llm.api_key = Some("test-key".into());
    let report = run_agent(RunConfig {
        llm,
        workspace: ws.clone(),
        sessions_root: dir.join("sessions"),
        run_id: "mom-same-digest".into(),
        prompt: "Build scene".into(),
        system_prompt: Some("You are a test orchestrator.".into()),
        enable_tools: true,
        enable_subagents: true,
        visual_qc: true,
        visual_verifier: true,
        verify_after_edit: false,
        check_cmd: Some("true".into()),
        in_realism_bench: false,
        max_turns: 40,
        max_parallel: 2,
        fast: false,
        delivery_attempt: 1,
        view_mode: ViewMode::Quiet,
        role_policy: crate::roles::RolePolicy::default(),
        compact_at_tokens: None,
        max_media_request_bytes: None,
    })
    .await
    .unwrap();
    srv.await.unwrap();

    assert_eq!(report.status, "verifier_rejected");
    assert!(!report.visual_qc_passed);
    assert!(report.delegation_latched_off);
    assert_eq!(report.verifier_calls, 1, "identical rejected digest must not re-query verifier");
    assert_eq!(report.verifier_rejects, 2);
    assert!(
        report
            .verifier_last_reason
            .as_deref()
            .unwrap_or("")
            .contains("identical rejected workspace digest"),
        "expected duplicate-digest rejection reason: {:?}",
        report.verifier_last_reason
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn mom_rejects_unapproved_worker_override_and_disables_silent_parent_fallback() {
    use crate::roles::{RoleCliOverrides, RolePolicy};

    let dir = std::env::temp_dir().join(format!("alex-mom-no-fallback-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).unwrap();

    let orch_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let orch_addr = orch_listener.local_addr().unwrap();
    let worker_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let worker_addr = worker_listener.local_addr().unwrap();

    let worker_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let worker_hits_srv = Arc::clone(&worker_hits);
    let orch_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let orch_hits_srv = Arc::clone(&orch_hits);

    // Worker endpoint returns HTTP 404 model_not_found to test no silent parent fallback.
    let worker_srv = tokio::spawn(async move {
        let (mut s, _) = worker_listener.accept().await.unwrap();
        let req = read_body(&mut s).await;
        worker_hits_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(req["model"], "worker-swift");
        let resp = "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"error\":{\"message\":\"model worker-swift not found\",\"type\":\"invalid_request_error\"}}";
        let _ = s.write_all(resp.as_bytes()).await;
        let _ = s.shutdown().await;
    });

    let orch_srv = tokio::spawn(async move {
        // Turn 1: call task with unapproved model override -> refused before spawning!
        let (mut s, _) = orch_listener.accept().await.unwrap();
        let _ = read_body(&mut s).await;
        orch_hits_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        send_sse(
            &mut s,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"bad1\",\"type\":\"function\",\"function\":{\"name\":\"task\",\"arguments\":\"{\\\"id\\\":\\\"w1\\\",\\\"objective\\\":\\\"hi\\\",\\\"model\\\":\\\"rogue-model\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // Turn 2: sees role_routing_rejected error, calls task with default explicit worker-swift -> 404 (NO parent fallback!)
        let (mut s, _) = orch_listener.accept().await.unwrap();
        let r2 = read_body(&mut s).await;
        orch_hits_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let r2_dump = serde_json::to_string(&r2).unwrap();
        assert!(
            r2_dump.contains("unapproved worker model"),
            "unapproved worker override must fail closed before spawn: {r2_dump}"
        );
        send_sse(
            &mut s,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"ok1\",\"type\":\"function\",\"function\":{\"name\":\"task\",\"arguments\":\"{\\\"id\\\":\\\"w2\\\",\\\"objective\\\":\\\"hi\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // Turn 3: orchestrator sees failed worker result and finishes cleanly (no 4th call from silent fallback!)
        let (mut s, _) = orch_listener.accept().await.unwrap();
        let _ = read_body(&mut s).await;
        orch_hits_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        send_sse(
            &mut s,
            "data: {\"choices\":[{\"delta\":{\"content\":\"Worker endpoint unavailable; reported honestly.\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
        )
        .await;
    });

    let policy = RolePolicy::resolve(
        None,
        &RoleCliOverrides {
            orchestrator_base_url: format!("http://{orch_addr}/v1"),
            orchestrator_model: "orch-vanilla".into(),
            orchestrator_effort: ThinkingLevel::High,
            worker_model: Some("worker-swift".into()),
            worker_effort: Some(ThinkingLevel::High),
            worker_base_url: Some(format!("http://{worker_addr}/v1")),
            ..RoleCliOverrides::default()
        },
    )
    .unwrap();

    let mut llm = AlexLlmConfig::new(format!("http://{orch_addr}/v1"), "orch-vanilla", ThinkingLevel::High);
    llm.api_key = Some("test-key".into());
    let report = run_agent(RunConfig {
        llm,
        workspace: ws.clone(),
        sessions_root: dir.join("sessions"),
        run_id: "mom-no-fallback".into(),
        prompt: "Test worker routing".into(),
        system_prompt: Some("You are a test orchestrator.".into()),
        enable_tools: true,
        enable_subagents: true,
        visual_qc: false,
        visual_verifier: false,
        verify_after_edit: false,
        check_cmd: None,
        in_realism_bench: false,
        max_turns: 6,
        max_parallel: 2,
        fast: false,
        delivery_attempt: 1,
        view_mode: ViewMode::Quiet,
        role_policy: policy,
        compact_at_tokens: None,
        max_media_request_bytes: None,
    })
    .await
    .unwrap();

    orch_srv.await.unwrap();
    worker_srv.await.unwrap();

    assert_eq!(report.status, "completed");
    assert_eq!(worker_hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(
        orch_hits.load(std::sync::atomic::Ordering::SeqCst),
        3,
        "explicit worker failure must NEVER silently fall back to orchestrator endpoint"
    );
    assert_eq!(report.task_bench.len(), 1);
    assert!(!report.task_bench[0].ok);
    assert_eq!(report.task_bench[0].worker_model, "worker-swift");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn mom_strict_verifier_gate_terminates_as_unverified_on_low_headroom() {
    use crate::roles::{RoleCliOverrides, RolePolicy};

    let dir = std::env::temp_dir().join(format!("alex-mom-strict-unverified-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("shot1.png"), valid_png_bytes(128, 128)).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s).await;
        send_sse(
            &mut s,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"w1\",\"type\":\"function\",\"function\":{\"name\":\"write\",\"arguments\":\"{\\\"path\\\":\\\"scene.js\\\",\\\"content\\\":\\\"ok\\\\n\\\"}\"}},{\"index\":1,\"id\":\"v1\",\"type\":\"function\",\"function\":{\"name\":\"view_image\",\"arguments\":\"{\\\"path\\\":\\\"shot1.png\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;
        let (mut s, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s).await;
        send_sse(
            &mut s,
            "data: {\"choices\":[{\"delta\":{\"content\":\"done\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
        )
        .await;
    });

    let policy = RolePolicy::resolve(
        None,
        &RoleCliOverrides {
            orchestrator_base_url: format!("http://{addr}/v1"),
            orchestrator_model: "orch-vanilla".into(),
            orchestrator_effort: ThinkingLevel::High,
            verifier_model: Some("verifier-vlm".into()),
            verifier_effort: Some(ThinkingLevel::High),
            ..RoleCliOverrides::default()
        },
    )
    .unwrap();
    assert!(policy.strict_verifier_gate);

    let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "orch-vanilla", ThinkingLevel::High);
    llm.api_key = Some("test-key".into());
    let report = run_agent(RunConfig {
        llm,
        workspace: ws.clone(),
        sessions_root: dir.join("sessions"),
        run_id: "mom-strict-unverified".into(),
        prompt: "Build scene".into(),
        system_prompt: Some("You are a test orchestrator.".into()),
        enable_tools: true,
        enable_subagents: true,
        visual_qc: true,
        visual_verifier: true,
        verify_after_edit: false,
        check_cmd: Some("true".into()),
        in_realism_bench: false,
        max_turns: 5, // < MIN_VERIFIER_HEADROOM_TURNS (20)
        max_parallel: 2,
        fast: false,
        delivery_attempt: 1,
        view_mode: ViewMode::Quiet,
        role_policy: policy,
        compact_at_tokens: None,
        max_media_request_bytes: None,
    })
    .await
    .unwrap();
    srv.await.unwrap();

    assert_eq!(report.status, "unverified");
    assert_eq!(report.verifier_status, "unverified");
    assert!(!report.visual_qc_passed);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn parse_task_files_field_accepts_stringified_json_array_and_rejects_malformed() {
    // Standard JSON array of paths
    let v_arr = json!(["src/water.js", " src/sky.js "]);
    assert_eq!(
        parse_task_files_field("w1", Some(&v_arr)).unwrap(),
        vec!["src/water.js".to_string(), "src/sky.js".to_string()]
    );

    // Stringified JSON array (real Qwen4 single-object task failure mode from trace audit!)
    let v_str = json!(r#"["src/tumbler.js", "src/ice.js"]"#);
    assert_eq!(
        parse_task_files_field("w1", Some(&v_str)).unwrap(),
        vec!["src/tumbler.js".to_string(), "src/ice.js".to_string()]
    );

    // None / Null / empty string -> empty ownership cleanly
    assert!(parse_task_files_field("w1", None).unwrap().is_empty());
    assert!(parse_task_files_field("w1", Some(&Value::Null)).unwrap().is_empty());
    assert!(parse_task_files_field("w1", Some(&json!("  "))).unwrap().is_empty());

    // Malformed stringified array, plain non-array string, non-string element -> explicit Err (NEVER silent empty!)
    assert!(parse_task_files_field("w1", Some(&json!(r#"["src/a.js"#))).is_err());
    assert!(parse_task_files_field("w1", Some(&json!("src/a.js"))).is_err());
    assert!(parse_task_files_field("w1", Some(&json!([123]))).is_err());
    assert!(parse_task_files_field("w1", Some(&json!({"a": 1}))).is_err());
}

#[tokio::test]
async fn media_400_recovery_preserves_newest_three_full_frame_pngs_instead_of_nuking_all() {
    let dir = std::env::temp_dir().join(format!("alex-media-keep3-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).unwrap();

    // Create 5 distinct valid tiny PNG files on disk so each has a unique sha256.
    for idx in 1..=5u8 {
        let mut buf = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut buf, 4, 4);
            enc.set_color(png::ColorType::Rgba);
            enc.set_depth(png::BitDepth::Eight);
            let mut w = enc.write_header().unwrap();
            let px: Vec<u8> = (0u8..64).map(|i| i.wrapping_add(idx.wrapping_mul(37))).collect();
            w.write_image_data(&px).unwrap();
        }
        std::fs::write(ws.join(format!("f{idx}.png")), buf).unwrap();
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        // Turn 1: view all 5 PNGs in one batch.
        let (mut s1, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s1).await;
        send_sse(
            &mut s1,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[",
                "{\"index\":0,\"id\":\"v1\",\"type\":\"function\",\"function\":{\"name\":\"view_image\",\"arguments\":\"{\\\"path\\\":\\\"f1.png\\\"}\"}},",
                "{\"index\":1,\"id\":\"v2\",\"type\":\"function\",\"function\":{\"name\":\"view_image\",\"arguments\":\"{\\\"path\\\":\\\"f2.png\\\"}\"}},",
                "{\"index\":2,\"id\":\"v3\",\"type\":\"function\",\"function\":{\"name\":\"view_image\",\"arguments\":\"{\\\"path\\\":\\\"f3.png\\\"}\"}},",
                "{\"index\":3,\"id\":\"v4\",\"type\":\"function\",\"function\":{\"name\":\"view_image\",\"arguments\":\"{\\\"path\\\":\\\"f4.png\\\"}\"}},",
                "{\"index\":4,\"id\":\"v5\",\"type\":\"function\",\"function\":{\"name\":\"view_image\",\"arguments\":\"{\\\"path\\\":\\\"f5.png\\\"}\"}}",
                "]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":30}}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // Turn 2 attempt 1: receives 5 PNGs -> simulate vLLM Rust frontend HTTP 400 body-limit error!
        let (mut s2, _) = listener.accept().await.unwrap();
        let b2 = read_body(&mut s2).await;
        let b2_str = serde_json::to_string(&b2).unwrap();
        assert_eq!(b2_str.matches("data:image/png;base64,").count(), 5);
        let err_body = r#"{"error":{"message":"Failed to buffer the request body: length limit exceeded","type":"Bad Request","code":400}}"#;
        let resp = format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err_body}",
            err_body.len()
        );
        s2.write_all(resp.as_bytes()).await.unwrap();

        // Turn 2 retry: MUST still contain the newest 3 full-frame PNGs (NOT 0!).
        let (mut s3, _) = listener.accept().await.unwrap();
        let b3 = read_body(&mut s3).await;
        let b3_str = serde_json::to_string(&b3).unwrap();
        assert_eq!(
            b3_str.matches("data:image/png;base64,").count(),
            3,
            "selective MediaBadRequest recovery must preserve 3 newest full-frame PNGs"
        );
        send_sse(
            &mut s3,
            "data: {\"choices\":[{\"delta\":{\"content\":\"Inspected newest 3 frames cleanly.\"},\"finish_reason\":\"stop\"}]}\n\n\
             data: {\"choices\":[],\"usage\":{\"prompt_tokens\":180,\"completion_tokens\":12}}\n\n\
             data: [DONE]\n\n",
        )
        .await;
    });

    let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex", ThinkingLevel::High);
    llm.api_key = Some("test-key".into());
    let report = run_agent(RunConfig {
        llm,
        workspace: ws.clone(),
        sessions_root: dir.join("sessions"),
        run_id: "media-keep3".into(),
        prompt: "Inspect frames.".into(),
        system_prompt: None,
        enable_tools: true,
        enable_subagents: false,
        visual_qc: false,
        visual_verifier: false,
        verify_after_edit: false,
        check_cmd: None,
        in_realism_bench: false,
        max_turns: 10,
        max_parallel: 6,
        fast: false,
        delivery_attempt: 1,
        view_mode: ViewMode::Quiet,
        role_policy: Default::default(),
        compact_at_tokens: None,
        max_media_request_bytes: None,
    })
    .await
    .unwrap();
    server.await.unwrap();

    assert_eq!(report.status, "completed");
    assert!(report.media_degraded);
    let jsonl = std::fs::read_to_string(&report.session_log).unwrap();
    assert!(jsonl.contains("\"type\":\"media_degraded\""));
    assert!(jsonl.contains("\"stubbed_images\":2"));
    assert!(jsonl.contains("\"kept_images\":3"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn worker_window_exhausted_after_work_triggers_trimmed_zero_tool_handoff() {
    let dir = std::env::temp_dir().join(format!("alex-worker-exhausted-handoff-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        // 1. Parent delegates single task with stringified `files` array!
        let (mut s1, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s1).await;
        send_sse(
            &mut s1,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"t1\",\"type\":\"function\",\"function\":{\"name\":\"task\",\"arguments\":\"{\\\"id\\\":\\\"w1\\\",\\\"objective\\\":\\\"Write helper\\\",\\\"files\\\":\\\"[\\\\\\\"helper.js\\\\\\\"]\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":80,\"completion_tokens\":20}}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // 2. Worker turn 1: verifies owned file `helper.js` arrived in prompt (NOT empty!) and
        //    writes `helper.js` while server reports prompt_tokens=64500 (past hard_cutoff 63488!).
        let (mut s2, _) = listener.accept().await.unwrap();
        let b2 = read_body(&mut s2).await;
        let b2_str = serde_json::to_string(&b2).unwrap();
        assert!(
            b2_str.contains("helper.js"),
            "stringified `files` array must be parsed into worker ownership prompt: {b2_str}"
        );
        send_sse(
            &mut s2,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"w_call\",\"type\":\"function\",\"function\":{\"name\":\"write\",\"arguments\":\"{\\\"path\\\":\\\"helper.js\\\",\\\"content\\\":\\\"export const ok = 1;\\\\n\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":64500,\"completion_tokens\":25}}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // 3. Worker hits `worker_window_exhausted` on turn 2 pre-check -> MUST emit bounded
        //    zero-tool `worker_handoff` request with ACTUAL trimmed history & zero consecutive
        //    User messages!
        let (mut s3, _) = listener.accept().await.unwrap();
        let (hdr3, b3) = read_request_headers_and_body(&mut s3).await;
        assert!(
            hdr3.to_ascii_lowercase().contains("x-alex-turn-kind: worker_handoff"),
            "expected worker_handoff header, got: {hdr3}"
        );
        assert!(b3.get("tools").is_none(), "handoff must disable tools");
        let h_msgs = b3["messages"].as_array().unwrap();
        let roles: Vec<&str> = h_msgs.iter().filter_map(|m| m["role"].as_str()).collect();
        for w in roles.windows(2) {
            assert!(
                !(w[0] == "user" && w[1] == "user"),
                "trimmed handoff history must never contain consecutive User messages: {roles:?}"
            );
        }
        let b3_str = serde_json::to_string(&b3).unwrap();
        assert!(
            b3_str.contains("trimmed to fit bounded handoff budget") || h_msgs.len() <= 2,
            "drift-aware handoff trim must actually reduce history when measured prompt exceeded window: {roles:?}"
        );
        send_sse(
            &mut s3,
            "data: {\"choices\":[{\"delta\":{\"content\":\"Wrote helper.js; remaining: wire import.\"},\"finish_reason\":\"stop\"}]}\n\n\
             data: {\"choices\":[],\"usage\":{\"prompt_tokens\":900,\"completion_tokens\":14}}\n\n\
             data: [DONE]\n\n",
        )
        .await;

        // 4. Parent receives BOTH `<worker_handoff status=\"worker_window_exhausted\"` AND recovered summary!
        let (mut s4, _) = listener.accept().await.unwrap();
        let b4 = read_body(&mut s4).await;
        let tool_msg = b4["messages"].as_array().unwrap().last().unwrap()["content"].as_str().unwrap();
        let parsed_tool: Value = serde_json::from_str(tool_msg).unwrap();
        let summary = parsed_tool["workers"][0]["summary"].as_str().unwrap();
        assert!(
            summary.contains("<worker_handoff status=\"worker_window_exhausted\""),
            "expected worker_handoff block in summary: {summary}"
        );
        assert!(
            summary.contains("Wrote helper.js; remaining: wire import."),
            "expected recovered handoff summary: {summary}"
        );
        send_sse(
            &mut s4,
            "data: {\"choices\":[{\"delta\":{\"content\":\"Finished parent with recovered handoff.\"},\"finish_reason\":\"stop\"}]}\n\n\
             data: {\"choices\":[],\"usage\":{\"prompt_tokens\":200,\"completion_tokens\":10}}\n\n\
             data: [DONE]\n\n",
        )
        .await;
    });

    let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-eco", ThinkingLevel::High);
    llm.api_key = Some("test-key".into());
    let report = run_agent(RunConfig {
        llm,
        workspace: ws.clone(),
        sessions_root: dir.join("sessions"),
        run_id: "worker-exhausted-handoff".into(),
        prompt: "Delegate helper.".into(),
        system_prompt: None,
        enable_tools: true,
        enable_subagents: true,
        visual_qc: false,
        visual_verifier: false,
        verify_after_edit: false,
        check_cmd: None,
        in_realism_bench: false,
        max_turns: 10,
        max_parallel: 6,
        fast: false,
        delivery_attempt: 1,
        view_mode: ViewMode::Quiet,
        role_policy: Default::default(),
        compact_at_tokens: None,
        max_media_request_bytes: None,
    })
    .await
    .unwrap();
    server.await.unwrap();

    assert_eq!(report.status, "completed");
    assert_eq!(report.task_bench.len(), 1);
    assert_eq!(report.task_bench[0].exit_reason, "worker_window_exhausted");
    assert!(report.task_bench[0].mutated_workspace);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn png_dedup_fixed_point_prevents_orphan_backrefs_and_duplicate_eviction() {
    let mk_png = |sha: &str, byte: u8, raw_len: usize| StoredPng {
        sha256: sha.to_string(),
        width: 512,
        height: 512,
        bytes: raw_len as u64,
        path: None,
        raw_png: vec![byte; raw_len],
    };
    // 750 raw bytes -> exactly 1,022 data-URL bytes ("data:image/png;base64," (22) + 1000 b64).
    let a = mk_png("000000000000000000000000000000000000000000000000000000000000000a", 1, 750);
    let b = mk_png("111111111111111111111111111111111111111111111111111111111111111b", 2, 750);
    let c = mk_png("222222222222222222222222222222222222222222222222222222222222222c", 3, 750);
    let d = mk_png("333333333333333333333333333333333333333333333333333333333333333d", 4, 750);
    let e = mk_png("444444444444444444444444444444444444444444444444444444444444444e", 5, 750);
    let e_big = mk_png("444444444444444444444444444444444444444444444444444444444444444e", 5, 1_500);
    assert_eq!(png_data_url_bytes(&a), a.to_data_url().len());
    assert_eq!(png_data_url_bytes(&e_big), e_big.to_data_url().len());
    assert_eq!(png_data_url_bytes(&a), 1_022);
    assert_eq!(png_data_url_bytes(&e_big), 2_022);

    let assert_zero_orphan_backrefs = |msgs: &[ChatMessage]| {
        let mut live_shas: HashSet<&str> = HashSet::new();
        for m in msgs {
            if let ChatMessage::User { parts } = m {
                for p in parts {
                    if let ContentPart::ImagePng { sha256, .. } = p {
                        live_shas.insert(sha256.as_str());
                    }
                }
            }
        }
        for m in msgs {
            if let ChatMessage::User { parts } = m {
                for p in parts {
                    if let ContentPart::Text(t) = p
                        && t.contains("duplicate image payload omitted.")
                    {
                        let sha12 = t
                            .split("sha256=")
                            .nth(1)
                            .and_then(|s| s.split(')').next())
                            .expect("back-ref must contain sha256=<12>");
                        assert!(
                            live_shas.iter().any(|s| s.starts_with(sha12)),
                            "orphan back-reference for sha256={sha12} with surviving={live_shas:?}"
                        );
                    }
                }
            }
        }
    };

    // Case 1: Turn 1 attaches [A, B, C, D] (A has lexicographically smallest SHA, oldest slot!).
    // Turn 2 attaches [E, A]: A would be evicted if deduplicated, so A MUST be re-attached at tail!
    let mut live1 = LivePngHistory::default();
    let mut msgs1 = Vec::new();
    let m1 = build_pending_png_message(
        vec![
            ("a.png".into(), a.clone()),
            ("b.png".into(), b.clone()),
            ("c.png".into(), c.clone()),
            ("d.png".into(), d.clone()),
        ],
        1,
        "yes",
        &msgs1,
        &[],
        4_500,
        &mut live1,
    );
    msgs1.push(m1);
    let msg2 = build_pending_png_message(
        vec![("e.png".into(), e.clone()), ("a_again.png".into(), a.clone())],
        2,
        "yes",
        &msgs1,
        &[],
        4_500,
        &mut live1,
    );
    let img_shas_msg2: Vec<&str> = match &msg2 {
        ChatMessage::User { parts } => parts
            .iter()
            .filter_map(|p| match p {
                ContentPart::ImagePng { sha256, .. } => Some(sha256.as_str()),
                _ => None,
            })
            .collect(),
        _ => panic!("expected user msg"),
    };
    assert_eq!(
        img_shas_msg2,
        vec![e.sha256.as_str(), a.sha256.as_str()],
        "A must be re-attached at tail instead of emitting an orphan back-ref"
    );
    msgs1.push(msg2);
    let rep1 = prune_oldest_media_for_budget(&mut msgs1, 4_500, MEDIA_BUDGET_KEEP_NEWEST_PNGS, "test");
    assert_eq!(rep1.kept_images, 4);
    live1.reconcile(&msgs1);
    assert_zero_orphan_backrefs(&msgs1);

    // Case 2: Single-batch [A, B, C, D, E, A, B] with 4-frame window — BOTH trailing A and B
    // must be attached verbatim so pruning to {D, E, A, B} leaves zero orphan back-refs!
    let mut live_batch = LivePngHistory::default();
    let mut msgs_batch = Vec::new();
    let msg_ab = build_pending_png_message(
        vec![
            ("a0.png".into(), a.clone()),
            ("b1.png".into(), b.clone()),
            ("c2.png".into(), c.clone()),
            ("d3.png".into(), d.clone()),
            ("e4.png".into(), e.clone()),
            ("a5.png".into(), a.clone()),
            ("b6.png".into(), b.clone()),
        ],
        1,
        "yes",
        &msgs_batch,
        &[],
        4_500,
        &mut live_batch,
    );
    let img_count_ab = match &msg_ab {
        ChatMessage::User { parts } => parts.iter().filter(|p| p.is_multimodal()).count(),
        _ => 0,
    };
    assert_eq!(img_count_ab, 7, "both trailing A and B must emit verbatim to avoid orphaning B");
    msgs_batch.push(msg_ab);
    let rep_ab = prune_oldest_media_for_budget(&mut msgs_batch, 4_500, MEDIA_BUDGET_KEEP_NEWEST_PNGS, "test");
    assert_eq!(rep_ab.kept_images, 4);
    assert_zero_orphan_backrefs(&msgs_batch);

    // Case 3: Byte-budget eviction of a protected frame:
    // [A, B, C, D] at 1,022 B each + text turn + [E(2,022 B), B(1,022 B)] under a 4,500 B cap.
    // Pass-2 byte pruning evicts BOTH A and B; B MUST re-attach verbatim (zero orphan back-ref!).
    let mut live_cap = LivePngHistory::default();
    let mut msgs_cap = Vec::new();
    let cap_m1 = build_pending_png_message(
        vec![
            ("a.png".into(), a.clone()),
            ("b.png".into(), b.clone()),
            ("c.png".into(), c.clone()),
            ("d.png".into(), d.clone()),
        ],
        1,
        "yes",
        &msgs_cap,
        &[],
        4_500,
        &mut live_cap,
    );
    msgs_cap.push(cap_m1);
    msgs_cap.push(ChatMessage::user_text("intermediate text turn"));
    let cap_m3 = build_pending_png_message(
        vec![("e_big.png".into(), e_big.clone()), ("b_recheck.png".into(), b.clone())],
        3,
        "yes",
        &msgs_cap,
        &[],
        4_500,
        &mut live_cap,
    );
    let cap_img_shas: Vec<&str> = match &cap_m3 {
        ChatMessage::User { parts } => parts
            .iter()
            .filter_map(|p| match p {
                ContentPart::ImagePng { sha256, .. } => Some(sha256.as_str()),
                _ => None,
            })
            .collect(),
        _ => panic!("expected user msg"),
    };
    assert_eq!(
        cap_img_shas,
        vec![e_big.sha256.as_str(), b.sha256.as_str()],
        "B must re-attach verbatim when E_big pushes B out of the 4,500-byte cap"
    );
    msgs_cap.push(cap_m3);
    let rep_cap = prune_oldest_media_for_budget(&mut msgs_cap, 4_500, MEDIA_BUDGET_KEEP_NEWEST_PNGS, "test");
    assert!(rep_cap.bytes_after <= 4_500);
    assert_zero_orphan_backrefs(&msgs_cap);

    // Case 4: Turn 1 attaches [A, B, C, D], text-only Turn 2, Turn 3 re-views [D] ->
    // D IS deduplicated (zero duplicate payload, A stays protected and un-evicted!).
    let mut live3 = LivePngHistory::default();
    let mut msgs3 = Vec::new();
    let m3_1 = build_pending_png_message(
        vec![
            ("a.png".into(), a.clone()),
            ("b.png".into(), b.clone()),
            ("c.png".into(), c.clone()),
            ("d.png".into(), d.clone()),
        ],
        1,
        "yes",
        &msgs3,
        &[],
        4_500,
        &mut live3,
    );
    msgs3.push(m3_1);
    let msg_d = build_pending_png_message(
        vec![("d_recheck.png".into(), d.clone())],
        3,
        "yes",
        &msgs3,
        &[],
        4_500,
        &mut live3,
    );
    let img_count_d = match &msg_d {
        ChatMessage::User { parts } => parts.iter().filter(|p| p.is_multimodal()).count(),
        _ => 0,
    };
    assert_eq!(img_count_d, 0, "already-protected D after text turn must deduplicate cleanly");
    msgs3.push(msg_d);
    let rep3 = prune_oldest_media_for_budget(&mut msgs3, 4_500, MEDIA_BUDGET_KEEP_NEWEST_PNGS, "test");
    assert_eq!(rep3.stubbed_count, 0, "A must NOT be evicted when D is deduplicated");
    assert_eq!(rep3.kept_images, 4);
    assert_zero_orphan_backrefs(&msgs3);

    // Case 5: Trailing `pending_media` containing a normalized full-frame `ContentPart::ImagePng`
    // (e.g. grayscale JPEG converted to RGB8 PNG via `read`) under a 4,088-byte cap:
    // Existing [A, B, C, D] @ 1,022 B each + re-request A alongside trailing_media [E @ 1,022 B].
    // Simulation accounts for E so A re-attaches verbatim; pruning retains {C, D, A(new), E}
    // with zero orphan back-refs!
    let mut live5 = LivePngHistory::default();
    let mut msgs5 = Vec::new();
    let m5_1 = build_pending_png_message(
        vec![
            ("a.png".into(), a.clone()),
            ("b.png".into(), b.clone()),
            ("c.png".into(), c.clone()),
            ("d.png".into(), d.clone()),
        ],
        1,
        "yes",
        &msgs5,
        &[],
        4_088,
        &mut live5,
    );
    msgs5.push(m5_1);
    let trailing_gray_e = vec![("gray.jpg".to_string(), ContentPart::from_png(&e))];
    let m5_2 = build_pending_png_message(
        vec![("a_again.png".into(), a.clone())],
        2,
        "yes",
        &msgs5,
        &trailing_gray_e,
        4_088,
        &mut live5,
    );
    let img_count_m5 = match &m5_2 {
        ChatMessage::User { parts } => parts.iter().filter(|p| p.is_multimodal()).count(),
        _ => 0,
    };
    assert_eq!(
        img_count_m5, 1,
        "A must re-attach verbatim when trailing pending_media E pushes old A out of protected window"
    );
    msgs5.push(m5_2);
    msgs5.push(ChatMessage::User {
        parts: vec![
            ContentPart::Text("Inline multimodal attachment `gray.jpg`:".into()),
            ContentPart::from_png(&e),
        ],
    });
    let rep5 = prune_oldest_media_for_budget(&mut msgs5, 4_088, MEDIA_BUDGET_KEEP_NEWEST_PNGS, "test");
    assert_eq!(rep5.kept_images, 4);
    assert!(rep5.bytes_after <= 4_088);
    assert_zero_orphan_backrefs(&msgs5);
}

#[tokio::test]
async fn worker_final_turn_oversized_png_handoff_prunes_media_and_coalesces_users() {
    let dir = std::env::temp_dir().join(format!("alex-worker-handoff-png-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    // Create a valid PNG whose base64 data URL easily exceeds our 512-byte test media cap.
    let big_png = valid_png_bytes(128, 128);
    assert!(big_png.len() > 512);
    std::fs::write(ws.join("shot.png"), &big_png).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        // 1. Orchestrator spawns worker with max_turns=1.
        let (mut s1, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s1).await;
        send_sse(
            &mut s1,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"t1\",\"type\":\"function\",\"function\":{\"name\":\"task\",\"arguments\":\"{\\\"id\\\":\\\"w1\\\",\\\"objective\\\":\\\"Inspect shot.png\\\",\\\"max_turns\\\":1}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":60,\"completion_tokens\":20}}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // 2. Worker turn 1 (final turn): calls view_image(shot.png), attaching an oversized PNG
        //    as a trailing User message right before hitting max_turns_reached!
        let (mut s2, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s2).await;
        send_sse(
            &mut s2,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"v1\",\"type\":\"function\",\"function\":{\"name\":\"view_image\",\"arguments\":\"{\\\"path\\\":\\\"shot.png\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":20}}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // 3. Worker handoff request MUST prune the oversized PNG (under 512-byte cap) AND
        //    coalesce the trailing PNG User message with `<auto_handoff>` (zero consecutive Users).
        let (mut s3, _) = listener.accept().await.unwrap();
        let (hdr3, b3) = read_request_headers_and_body(&mut s3).await;
        assert!(
            hdr3.to_ascii_lowercase().contains("x-alex-turn-kind: worker_handoff"),
            "expected worker_handoff header, got: {hdr3}"
        );
        let h_msgs = b3["messages"].as_array().unwrap();
        let roles: Vec<&str> = h_msgs.iter().filter_map(|m| m["role"].as_str()).collect();
        for w in roles.windows(2) {
            assert!(
                !(w[0] == "user" && w[1] == "user"),
                "handoff after final-turn PNG must never send consecutive User messages: {roles:?}"
            );
        }
        let b3_str = serde_json::to_string(&b3).unwrap();
        assert!(
            !b3_str.contains("data:image/png;base64,"),
            "oversized final-turn PNG must be pruned before dispatching worker_handoff"
        );
        assert!(
            b3_str.contains("<auto_handoff"),
            "coalesced final User message must retain <auto_handoff> prompt"
        );
        send_sse(
            &mut s3,
            "data: {\"choices\":[{\"delta\":{\"content\":\"Inspected shot.png; handoff clean.\"},\"finish_reason\":\"stop\"}]}\n\n\
             data: {\"choices\":[],\"usage\":{\"prompt_tokens\":120,\"completion_tokens\":10}}\n\n\
             data: [DONE]\n\n",
        )
        .await;

        // 4. Orchestrator finishes.
        let (mut s4, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s4).await;
        send_sse(
            &mut s4,
            "data: {\"choices\":[{\"delta\":{\"content\":\"Done.\"},\"finish_reason\":\"stop\"}]}\n\n\
             data: {\"choices\":[],\"usage\":{\"prompt_tokens\":140,\"completion_tokens\":5}}\n\n\
             data: [DONE]\n\n",
        )
        .await;
    });

    let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-eco", ThinkingLevel::High);
    llm.api_key = Some("test-key".into());
    let report = run_agent(RunConfig {
        llm,
        workspace: ws.clone(),
        sessions_root: dir.join("sessions"),
        run_id: "worker-handoff-png-budget".into(),
        prompt: "Delegate inspection.".into(),
        system_prompt: None,
        enable_tools: true,
        enable_subagents: true,
        visual_qc: false,
        visual_verifier: false,
        verify_after_edit: false,
        check_cmd: None,
        in_realism_bench: false,
        max_turns: 10,
        max_parallel: 6,
        fast: false,
        delivery_attempt: 1,
        view_mode: ViewMode::Quiet,
        role_policy: Default::default(),
        compact_at_tokens: None,
        max_media_request_bytes: Some(512),
    })
    .await
    .unwrap();
    server.await.unwrap();

    assert_eq!(report.status, "completed");
    assert_eq!(report.task_bench[0].exit_reason, "max_turns_reached");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn worker_server_context_overflow_turn2_trims_and_coalesces_handoff() {
    let dir = std::env::temp_dir().join(format!("alex-worker-server-ov-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    // Bulk file read on turn 1 so trimming turn 1 recovers enough budget under server tokenizer drift.
    std::fs::write(ws.join("big.txt"), "payload_line_with_substantial_context_tokens\n".repeat(400))
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        // 1. Orchestrator delegates a worker.
        let (mut s1, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s1).await;
        send_sse(
            &mut s1,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"t1\",\"type\":\"function\",\"function\":{\"name\":\"task\",\"arguments\":\"{\\\"id\\\":\\\"w1\\\",\\\"objective\\\":\\\"Inspect big.txt and build module\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":60,\"completion_tokens\":20}}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // 2. Worker turn 1 succeeds by reading big.txt (adds large tool output to history).
        let (mut s2, _) = listener.accept().await.unwrap();
        let _ = read_body(&mut s2).await;
        send_sse(
            &mut s2,
            concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"r1\",\"type\":\"function\",\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"path\\\":\\\"big.txt\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":400,\"completion_tokens\":20}}\n\n",
                "data: [DONE]\n\n"
            ),
        )
        .await;

        // 3. Worker turn 2 receives server HTTP 400 ContextOverflow reporting tokenizer drift
        //    (max_context=12000, input_tokens=14500 even though local char estimate is ~5K!).
        let (mut s3, _) = listener.accept().await.unwrap();
        let b3 = read_body(&mut s3).await;
        let turn2_bytes = serde_json::to_string(&b3).unwrap().len();
        let err_body = r#"{"error":{"message":"This model's maximum context length is 12000 tokens. However, your messages resulted in 14500 tokens. Please reduce the length of the messages."}}"#;
        let resp3 = format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            err_body.len(),
            err_body
        );
        s3.write_all(resp3.as_bytes()).await.unwrap();

        // 4. Worker auto-handoff MUST propagate ov.max_context/ov.input_tokens, trim history
        //    strictly smaller than turn 2, and keep zero consecutive User messages!
        let (mut s4, _) = listener.accept().await.unwrap();
        let (hdr4, b4) = read_request_headers_and_body(&mut s4).await;
        assert!(
            hdr4.to_ascii_lowercase().contains("x-alex-turn-kind: worker_handoff"),
            "expected worker_handoff after turn-2 ContextOverflow, got: {hdr4}"
        );
        let b4_str = serde_json::to_string(&b4).unwrap();
        assert!(
            b4_str.len() < turn2_bytes
                && (b4_str.contains("trimmed") || b4["messages"].as_array().unwrap().len() <= 2),
            "server overflow drift must trim handoff payload (got {} bytes vs turn2 {} bytes)",
            b4_str.len(),
            turn2_bytes
        );
        let h_msgs = b4["messages"].as_array().unwrap();
        let roles: Vec<&str> = h_msgs.iter().filter_map(|m| m["role"].as_str()).collect();
        for w in roles.windows(2) {
            assert!(
                !(w[0] == "user" && w[1] == "user"),
                "server-overflow trimmed handoff must never contain consecutive User messages: {roles:?}"
            );
        }
        send_sse(
            &mut s4,
            "data: {\"choices\":[{\"delta\":{\"content\":\"Read big.txt before server context overflow.\"},\"finish_reason\":\"stop\"}]}\n\n\
             data: {\"choices\":[],\"usage\":{\"prompt_tokens\":300,\"completion_tokens\":12}}\n\n\
             data: [DONE]\n\n",
        )
        .await;

        // 5. Parent receives recovered handoff and completes.
        let (mut s5, _) = listener.accept().await.unwrap();
        let b5 = read_body(&mut s5).await;
        let tool_msg = b5["messages"].as_array().unwrap().last().unwrap()["content"].as_str().unwrap();
        let parsed_tool: Value = serde_json::from_str(tool_msg).unwrap();
        let summary = parsed_tool["workers"][0]["summary"].as_str().unwrap();
        assert!(summary.contains("Read big.txt before server context overflow."));
        send_sse(
            &mut s5,
            "data: {\"choices\":[{\"delta\":{\"content\":\"Done.\"},\"finish_reason\":\"stop\"}]}\n\n\
             data: {\"choices\":[],\"usage\":{\"prompt_tokens\":200,\"completion_tokens\":5}}\n\n\
             data: [DONE]\n\n",
        )
        .await;
    });

    let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-eco", ThinkingLevel::High);
    llm.api_key = Some("test-key".into());
    let report = run_agent(RunConfig {
        llm,
        workspace: ws.clone(),
        sessions_root: dir.join("sessions"),
        run_id: "worker-server-ov-handoff".into(),
        prompt: "Delegate module.".into(),
        system_prompt: None,
        enable_tools: true,
        enable_subagents: true,
        visual_qc: false,
        visual_verifier: false,
        verify_after_edit: false,
        check_cmd: None,
        in_realism_bench: false,
        max_turns: 10,
        max_parallel: 6,
        fast: false,
        delivery_attempt: 1,
        view_mode: ViewMode::Quiet,
        role_policy: Default::default(),
        compact_at_tokens: None,
        max_media_request_bytes: None,
    })
    .await
    .unwrap();
    server.await.unwrap();

    assert_eq!(report.status, "completed");
    assert_eq!(report.task_bench[0].exit_reason, "worker_window_exhausted");
    let _ = std::fs::remove_dir_all(&dir);
}
