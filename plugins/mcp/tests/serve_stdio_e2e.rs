//! End-to-end integration test spawning the real `alex-mcp serve` binary and connecting to it
//! via `rmcp 3.12`'s `TokioChildProcess` MCP client (`initialize` -> `tools/list` -> `tools/call`
//! for all 5 read-only inspection tools).

use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, JsonObject};
use rmcp::transport::TokioChildProcess;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::process::Command;

fn json_obj(v: Value) -> JsonObject {
    v.as_object().cloned().unwrap_or_default()
}

#[tokio::test]
async fn real_alex_mcp_serve_binary_speaks_rmcp_stdio_for_all_five_tools() {
    let token = format!("alex_ins_{}", "aa".repeat(32));
    let expected_auth = format!("Bearer {token}");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let expected_for_srv = expected_auth.clone();

    let server_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let exp = expected_for_srv.clone();
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let Ok(n) = sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&tmp[..n]);
                    if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&raw).to_string();
                let mut lines = head.lines();
                let req_line = lines.next().unwrap_or("");
                let target = req_line.split_whitespace().nth(1).unwrap_or("");
                let mut got_auth = String::new();
                for line in lines {
                    if let Some((k, v)) = line.split_once(':')
                        && k.eq_ignore_ascii_case("authorization")
                    {
                        got_auth = v.trim().to_string();
                    }
                }
                let (code, body) = if got_auth != exp {
                    (401, json!({ "ok": false, "error": "unauthorized" }))
                } else if target == "/_alex/inspect/status" {
                    (200, json!({ "ok": true, "instance_id": "rmcp-e2e" }))
                } else if target.starts_with("/_alex/inspect/repo?") {
                    (200, json!({ "ok": true, "action": "log", "commits": [{ "sha": "abc123" }] }))
                } else if target.starts_with("/_alex/inspect/tasks") {
                    (200, json!({ "ok": true, "tasks": [{ "id": "t-1", "status": "succeeded" }] }))
                } else if target.starts_with("/_alex/inspect/traces?")
                    || target == "/_alex/inspect/traces"
                {
                    (
                        200,
                        json!({
                            "ok": true,
                            "episodes": [{ "episode_id": "ep-1", "split": "dev", "verdict": "fail" }]
                        }),
                    )
                } else if target == "/_alex/inspect/traces/ep-1" {
                    (
                        200,
                        json!({
                            "ok": true,
                            "episode_id": "ep-1",
                            "steps": [{ "seq": 1, "kind": "observation" }],
                            "outcomes": [{ "verdict": "fail" }]
                        }),
                    )
                } else {
                    (404, json!({ "ok": false, "error": "not found" }))
                };

                let body_str = body.to_string();
                let resp = format!(
                    "HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
                    body_str.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_alex-mcp"));
    cmd.args([
        "serve",
        "--target",
        &format!("http://{addr}"),
        "--token-env",
        "ALEX_TEST_RMCP_INSPECT_TOKEN",
    ]);
    cmd.env("ALEX_TEST_RMCP_INSPECT_TOKEN", token);

    let transport = TokioChildProcess::new(cmd).unwrap();
    let svc = ().serve(transport).await.unwrap();

    // 1. tools/list via rmcp 3.12 asserts EXACTLY 5 read-only tools.
    let listed = svc.list_all_tools().await.unwrap();
    let tool_names: Vec<&str> = listed.iter().map(|t| t.name.as_ref()).collect();
    assert_eq!(
        tool_names,
        vec![
            "alex_status",
            "repo_inspect",
            "task_inspect",
            "trace_query",
            "trace_episode"
        ]
    );

    // 2. Call all 5 tools through rmcp 3.12!
    let calls: [(&str, Value, &str); 5] = [
        ("alex_status", json!({}), "rmcp-e2e"),
        ("repo_inspect", json!({ "action": "log", "limit": 3 }), "abc123"),
        ("task_inspect", json!({ "state": "succeeded" }), "t-1"),
        ("trace_query", json!({ "split": "dev", "seed": 1 }), "ep-1"),
        ("trace_episode", json!({ "episode_id": "ep-1" }), "observation"),
    ];

    for (name, args, needle) in calls {
        let params = CallToolRequestParams::new(name.to_string()).with_arguments(json_obj(args));
        let res = svc.call_tool(params).await.unwrap();
        assert_ne!(res.is_error, Some(true), "tool `{name}` returned isError=true");
        let serialized = serde_json::to_string(&res.content).unwrap();
        assert!(
            serialized.contains(needle),
            "tool `{name}` response missing `{needle}`: {serialized}"
        );
    }

    let _ = svc.cancel().await;
    server_task.abort();
}
