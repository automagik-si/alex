//! Strict, zero-skip E2E integration tests spawning the compiled `alex-dataguard` binary
//! over real CLI & stdio JSON-RPC pipes (`CARGO_BIN_EXE_alex-dataguard`).

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use alex_protocol::dataguard::{
    DataGuardRpcRequest, DataGuardRpcResponse, InboundAction, OutboundAction,
};
use serde_json::{Value, json};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_alex-dataguard")
}

#[test]
fn manifest_validate_scrub_and_clean_cli_e2e() {
    let tmp = std::env::temp_dir().join(format!("alex-dg-cli-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(tmp.join(".alex")).unwrap();
    fs::write(
        tmp.join(".alex/dataguard.toml"),
        "enabled = true\nfail_closed = true\ntoken_style = \"tokens\"\nguard = [\"cpf\", \"email\", \"api_key\"]\ncustom = [\"Codename Aurora\"]\n",
    )
    .unwrap();

    // 1. --alex-manifest
    let man = Command::new(bin()).arg("--alex-manifest").output().unwrap();
    assert!(man.status.success());
    let man_json: Value = serde_json::from_slice(&man.stdout).unwrap();
    assert_eq!(man_json["name"], "dataguard");
    assert_eq!(man_json["binary"], "alex-dataguard");

    // 2. validate --json
    let val = Command::new(bin())
        .args(["validate", "--dir", tmp.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(val.status.success());
    let val_json: Value = serde_json::from_slice(&val.stdout).unwrap();
    assert_eq!(val_json["valid"], true);
    assert_eq!(val_json["active"], true);

    // 3. scrub --text
    let sc = Command::new(bin())
        .args([
            "scrub",
            "--dir",
            tmp.to_str().unwrap(),
            "--text",
            "CPF 529.982.247-25 Codename Aurora sk-ant-api03-aaaaaaaaaaaaaaaaaaaa",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(sc.status.success());
    let sc_json: Value = serde_json::from_slice(&sc.stdout).unwrap();
    assert_eq!(sc_json["tag_count"], 3);
    let scrubbed = sc_json["scrubbed_text"].as_str().unwrap();
    assert!(!scrubbed.contains("529.982.247-25"));
    assert!(!scrubbed.contains("Codename Aurora"));
    assert!(!scrubbed.contains("sk-ant-api03"));

    // 4. clean (one-way batch dataset sanitizer)
    let in_file = tmp.join("raw.txt");
    let out_file = tmp.join("clean.txt");
    fs::write(
        &in_file,
        "Linha 1: 529.982.247-25 maria@exemplo.com\nLinha 2: 52998224725 Codename Aurora\n",
    )
    .unwrap();
    let cl = Command::new(bin())
        .args([
            "clean",
            in_file.to_str().unwrap(),
            "--out",
            out_file.to_str().unwrap(),
            "--dir",
            tmp.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(cl.status.success());
    let cleaned = fs::read_to_string(&out_file).unwrap();
    assert!(!cleaned.contains("529.982.247-25"));
    assert!(!cleaned.contains("52998224725"));
    assert!(!cleaned.contains("maria@exemplo.com"));
    assert!(!cleaned.contains("Codename Aurora"));
    // Both lines share the same normalized CPF -> same [CPF_1] token!
    assert_eq!(cleaned.matches("[CPF_1]").count(), 2);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn serve_rpc_live_stdio_session_e2e() {
    let tmp = std::env::temp_dir().join(format!("alex-dg-rpc-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(tmp.join(".alex")).unwrap();
    fs::write(
        tmp.join(".alex/dataguard.toml"),
        "enabled = true\nfail_closed = true\ntoken_style = \"hmac\"\nguard = [\"cpf\", \"email\", \"phone\"]\nallow_unscrub_tools = [\"crm.save\"]\n",
    )
    .unwrap();

    let mut child = Command::new(bin())
        .args(["serve-rpc", "--dir", tmp.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    let mut send = |req: DataGuardRpcRequest| -> DataGuardRpcResponse {
        let line = serde_json::to_string(&req).unwrap();
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
        let mut resp = String::new();
        let n = reader.read_line(&mut resp).unwrap();
        assert!(n > 0, "unexpected EOF from serve-rpc");
        serde_json::from_str(resp.trim()).unwrap()
    };

    // Health
    match send(DataGuardRpcRequest::Health) {
        DataGuardRpcResponse::Health { enabled, fail_closed, .. } => {
            assert!(enabled);
            assert!(fail_closed);
        }
        other => panic!("unexpected health: {other:?}"),
    }

    // Inbound scrub
    let scrubbed = match send(DataGuardRpcRequest::Inbound {
        session_id: "s-live".into(),
        text: "CPF 529.982.247-25 tel (11) 98765-4321".into(),
        context: None,
    }) {
        DataGuardRpcResponse::InboundResult {
            action,
            scrubbed_text,
            tag_count,
            ..
        } => {
            assert_eq!(action, InboundAction::Allow);
            assert_eq!(tag_count, 2);
            assert!(!scrubbed_text.contains("529.982.247-25"));
            assert!(!scrubbed_text.contains("98765-4321"));
            scrubbed_text
        }
        other => panic!("unexpected inbound: {other:?}"),
    };

    // BeforeToolCall allow-listed vs blocked
    match send(DataGuardRpcRequest::BeforeToolCall {
        session_id: "s-live".into(),
        tool_name: "crm.save".into(),
        args_json: format!(r#"{{"body":"{scrubbed}"}}"#),
    }) {
        DataGuardRpcResponse::ToolResult { text, modified, .. } => {
            assert!(modified);
            assert!(text.contains("529.982.247-25"));
        }
        other => panic!("unexpected tool result: {other:?}"),
    }

    // Outbound clean + unscrub
    match send(DataGuardRpcRequest::Outbound {
        session_id: "s-live".into(),
        draft: format!("Confirmado {scrubbed} por R$ 512,00"),
        context: None,
        tool_payloads: vec![json!({"valor": 512.0})],
        unscrub_for_user: true,
    }) {
        DataGuardRpcResponse::OutboundResult {
            action,
            final_text,
            unscrubbed,
            orphan_tags,
            ..
        } => {
            assert_eq!(action, OutboundAction::Allow);
            assert!(unscrubbed);
            assert!(orphan_tags.is_empty());
            assert!(final_text.contains("529.982.247-25"));
            assert!(final_text.contains("(11) 98765-4321"));
        }
        other => panic!("unexpected outbound: {other:?}"),
    }

    // CloseSession wipes in-RAM vault
    assert!(matches!(
        send(DataGuardRpcRequest::CloseSession {
            session_id: "s-live".into()
        }),
        DataGuardRpcResponse::Ok
    ));

    drop(stdin);
    let st = child.wait().unwrap();
    assert!(st.success());
    let _ = fs::remove_dir_all(&tmp);
}
