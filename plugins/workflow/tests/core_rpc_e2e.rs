//! End-to-end integration test proving Alex Core (`alex-harness`) <-> standalone `alex-workflow`
//! stdio JSON-RPC orchestration:
//! 1. Core discovers `.alex/workflows/mini-council.js` (zero JS eval) and injects `<available_workflows>`.
//! 2. Parent calls `task({ "workflow": "mini-council", "args": { "decision": "..." } })`.
//! 3. Core spawns `alex-workflow serve-rpc`, runs QuickJS-NG 6-primitive script (`phase`, `log`,
//!    concurrent `parallel([lens1, lens2])`, typed `agent(..., { schema })` synthesis).
//! 4. All workflow subagents share byte-identical `H_0` system prompt with Core workers, write
//!    the full disk journal, return a bounded projection, and report `TaskBenchRecord` telemetry.

use std::sync::{Arc, Mutex};

use alex_agentd::alex_llm::{AlexLlmConfig, ThinkingLevel};
use alex_harness::agent_loop::{RunConfig, run_agent};
use alex_harness::live_view::ViewMode;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn read_http_json(stream: &mut TcpStream) -> Value {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut header_end = None;
    let mut content_len = 0usize;
    loop {
        let n = stream.read(&mut tmp).await.unwrap();
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if header_end.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            header_end = Some(pos + 4);
            let hdr = String::from_utf8_lossy(&buf[..pos]);
            for line in hdr.lines() {
                if let Some((k, v)) = line.split_once(':')
                    && k.eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
        }
        if let Some(end) = header_end
            && buf.len() >= end + content_len
        {
            break;
        }
    }
    let body = &buf[header_end.unwrap_or(buf.len())..];
    serde_json::from_slice(body).unwrap()
}

async fn send_sse(stream: &mut TcpStream, body: &str) {
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
}

#[tokio::test]
async fn core_task_tool_runs_standalone_alex_workflow_over_stdio_rpc_end_to_end() {
    let dir = std::env::temp_dir().join(format!("alex-wf-core-rpc-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    std::fs::create_dir_all(ws.join(".alex/workflows")).unwrap();

    // Point Core's plugin resolver directly at the freshly compiled `alex-workflow` binary.
    // SAFETY: integration test runs in its own process and sets an isolated test env var.
    unsafe {
        std::env::set_var("ALEX_WORKFLOW_BIN", env!("CARGO_BIN_EXE_alex-workflow"));
        std::env::set_var("ALEX_WORKFLOWS_DIR", dir.join("empty-global-workflows"));
    }

    std::fs::write(
        ws.join(".alex/workflows/mini-council.js"),
        r#"
export const meta = {
  name: 'mini-council',
  description: 'Two-lens parallel review + synthesis',
  whenToUse: 'Architecture calls needing independent checks',
  phases: [{ title: 'Lenses' }, { title: 'Synthesis' }],
};

const LENS_SCHEMA = {
  type: 'object',
  required: ['lens', 'verdict'],
  properties: {
    lens: { type: 'string' },
    verdict: { type: 'string', enum: ['GO', 'HOLD'] },
  },
};
const SYNTH_SCHEMA = {
  type: 'object',
  required: ['decision', 'rationale'],
  properties: {
    decision: { type: 'string' },
    rationale: { type: 'string' },
  },
};

phase('Lenses');
log('Convening mini-council for: ' + args.decision);
const results = await parallel([
  () => agent('EVALUATE_TECH_LENS: ' + args.decision, {
    label: 'lens:tech',
    phase: 'Lenses',
    schema: LENS_SCHEMA,
    model: 'worker',
    effort: 'low',
    read_only: true,
  }),
  () => agent('EVALUATE_RISK_LENS: ' + args.decision, {
    label: 'lens:risk',
    phase: 'Lenses',
    schema: LENS_SCHEMA,
    model: 'worker',
    effort: 'low',
    read_only: true,
  }),
]);

phase('Synthesis');
const synth = await agent(
  'SYNTHESIZE_COUNCIL: ' + JSON.stringify(results),
  { label: 'synthesis', phase: 'Synthesis', schema: SYNTH_SCHEMA, model: 'reasoner', effort: 'high', read_only: true }
);

return {
  ok: Boolean(synth),
  decision: synth ? synth.decision : 'BLOCKED',
  rationale: synth ? synth.rationale : 'missing synthesis',
  lenses: results,
};
"#,
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let worker_sys_prompts: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_parent_tool_result: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let worker_sys_c = worker_sys_prompts.clone();
    let tool_res_c = seen_parent_tool_result.clone();

    let server = tokio::spawn(async move {
        // Expect 5 total turns: parent(1) + lens:tech + lens:risk (concurrent) + synthesis + parent(2).
        for _ in 0..5 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let worker_sys_inner = worker_sys_c.clone();
            let tool_res_inner = tool_res_c.clone();
            tokio::spawn(async move {
                let body = read_http_json(&mut stream).await;
                let msgs = body["messages"].as_array().unwrap();
                let sys = msgs[0]["content"].as_str().unwrap_or("").to_string();
                let user = msgs[1]["content"].as_str().unwrap_or("");
                let last_role = msgs.last().unwrap()["role"].as_str().unwrap_or("");

                if last_role == "tool" {
                    let tool_out = msgs.last().unwrap()["content"].as_str().unwrap_or("").to_string();
                    *tool_res_inner.lock().unwrap() = Some(tool_out);
                    send_sse(
                        &mut stream,
                        "data: {\"choices\":[{\"delta\":{\"content\":\"Council decided SHIP.\"},\"finish_reason\":\"stop\"}]}\n\n\
                         data: {\"choices\":[],\"usage\":{\"prompt_tokens\":240,\"completion_tokens\":8,\"prompt_tokens_details\":{\"cached_tokens\":160}}}\n\n\
                         data: [DONE]\n\n",
                    )
                    .await;
                    return;
                }

                if user.contains("EVALUATE_TECH_LENS") {
                    assert!(user.contains("<output_schema>"), "worker must receive JSON schema tail");
                    worker_sys_inner.lock().unwrap().push(sys);
                    let content = serde_json::to_string(&json!({ "lens": "tech", "verdict": "GO" })).unwrap();
                    let delta = serde_json::to_string(&json!({
                        "choices": [{"delta": {"content": content}, "finish_reason": "stop"}]
                    }))
                    .unwrap();
                    send_sse(
                        &mut stream,
                        &format!(
                            "data: {delta}\n\ndata: {{\"choices\":[],\"usage\":{{\"prompt_tokens\":100,\"completion_tokens\":12,\"prompt_tokens_details\":{{\"cached_tokens\":80}}}}}}\n\ndata: [DONE]\n\n"
                        ),
                    )
                    .await;
                    return;
                }

                if user.contains("EVALUATE_RISK_LENS") {
                    assert!(user.contains("<output_schema>"), "worker must receive JSON schema tail");
                    worker_sys_inner.lock().unwrap().push(sys);
                    let content = serde_json::to_string(&json!({ "lens": "risk", "verdict": "GO" })).unwrap();
                    let delta = serde_json::to_string(&json!({
                        "choices": [{"delta": {"content": content}, "finish_reason": "stop"}]
                    }))
                    .unwrap();
                    send_sse(
                        &mut stream,
                        &format!(
                            "data: {delta}\n\ndata: {{\"choices\":[],\"usage\":{{\"prompt_tokens\":100,\"completion_tokens\":12,\"prompt_tokens_details\":{{\"cached_tokens\":80}}}}}}\n\ndata: [DONE]\n\n"
                        ),
                    )
                    .await;
                    return;
                }

                if user.contains("SYNTHESIZE_COUNCIL") {
                    assert!(user.contains("\"lens\":\"tech\""), "synthesis must receive tech lens JSON: {user}");
                    assert!(user.contains("\"lens\":\"risk\""), "synthesis must receive risk lens JSON: {user}");
                    worker_sys_inner.lock().unwrap().push(sys);
                    let content = serde_json::to_string(&json!({
                        "decision": "SHIP",
                        "rationale": "Both tech and risk lenses returned GO."
                    }))
                    .unwrap();
                    let delta = serde_json::to_string(&json!({
                        "choices": [{"delta": {"content": content}, "finish_reason": "stop"}]
                    }))
                    .unwrap();
                    send_sse(
                        &mut stream,
                        &format!(
                            "data: {delta}\n\ndata: {{\"choices\":[],\"usage\":{{\"prompt_tokens\":140,\"completion_tokens\":18,\"prompt_tokens_details\":{{\"cached_tokens\":100}}}}}}\n\ndata: [DONE]\n\n"
                        ),
                    )
                    .await;
                    return;
                }

                // Parent turn 1: verify `<available_workflows>` index injected cleanly and invoke workflow task!
                assert!(
                    user.contains("<available_workflows>"),
                    "parent must see <available_workflows> index:\n{user}"
                );
                assert!(user.contains("`mini-council` (project): Two-lens parallel review + synthesis"));
                let tool_args = serde_json::to_string(&json!({
                    "workflow": "mini-council",
                    "args": { "decision": "Ship standalone Rust alex-workflow" }
                }))
                .unwrap();
                let chunk = serde_json::to_string(&json!({
                    "choices": [{
                        "delta": {
                            "tool_calls": [{
                                "index": 0,
                                "id": "wf_call_1",
                                "type": "function",
                                "function": { "name": "task", "arguments": tool_args }
                            }]
                        },
                        "finish_reason": "tool_calls"
                    }]
                }))
                .unwrap();
                send_sse(
                    &mut stream,
                    &format!(
                        "data: {chunk}\n\ndata: {{\"choices\":[],\"usage\":{{\"prompt_tokens\":110,\"completion_tokens\":22}}}}\n\ndata: [DONE]\n\n"
                    ),
                )
                .await;
            });
        }
    });

    let mut llm = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-bench-nvfp4", ThinkingLevel::High);
    llm.api_key = Some("test-key".into());
    let report = run_agent(RunConfig {
        llm,
        workspace: ws.clone(),
        sessions_root: dir.join("sessions"),
        run_id: "wf-rpc-e2e".into(),
        prompt: "Convene mini-council on shipping alex-workflow.".into(),
        system_prompt: None,
        enable_tools: true,
        enable_subagents: true,
        visual_qc: false,
        visual_verifier: false,
        verify_after_edit: false,
        check_cmd: None,
        in_realism_bench: false,
        max_turns: 10,
        max_parallel: 4,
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
    assert!(report.final_answer.contains("SHIP"));
    assert_eq!(report.task_bench.len(), 3, "expected 3 workflow agent records");
    assert!(report.task_bench.iter().all(|r| r.ok));

    // All 3 workflow workers MUST share 100% byte-identical H_0 system prompts!
    let syss = worker_sys_prompts.lock().unwrap();
    assert_eq!(syss.len(), 3);
    assert_eq!(syss[0], syss[1], "parallel workflow lenses must share byte-identical H_0");
    assert_eq!(syss[1], syss[2], "synthesis worker must share byte-identical H_0");

    // Verify bounded tool result + full disk journal written on disk!
    let tool_out = seen_parent_tool_result.lock().unwrap().clone().expect("parent received workflow output");
    let parsed: Value = serde_json::from_str(&tool_out).unwrap();
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["workflow"], "mini-council");
    assert_eq!(parsed["truncated"], false);
    assert_eq!(parsed["result"]["decision"], "SHIP");
    let jp = parsed["journal_path"].as_str().expect("journal_path present");
    assert!(std::path::Path::new(jp).is_file(), "full disk journal must exist at {jp}");
    let disk_json: Value = serde_json::from_str(&std::fs::read_to_string(jp).unwrap()).unwrap();
    assert_eq!(disk_json["decision"], "SHIP");
    assert_eq!(disk_json["lenses"].as_array().unwrap().len(), 2);

    let _ = std::fs::remove_dir_all(&dir);
}
