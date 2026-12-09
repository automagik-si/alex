use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use alex_tools_js::contract::{
    AlexLockfile, FixtureEntry, LockedToolEntry, parse_tool_source,
};
use alex_tools_js::runtime::{ToolExecutionOutcome, execute_tool_js};
use alex_tools_js::transport::{FixtureTransport, HttpTransport, SecretResolver};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

fn unique_tmp(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "{prefix}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
async fn lookup_postal_code_proof_tool_executes_offline_in_quickjs() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("examples")
        .join("lookup_postal_code.js");
    let source = fs::read_to_string(&path).expect("read lookup_postal_code.js");
    let parsed = parse_tool_source("tools/lookup_postal_code.js", &source).unwrap();
    assert_eq!(parsed.meta.name, "lookup_postal_code");
    assert!(!parsed.meta.requires_passkey_attestation());
    assert_eq!(parsed.meta.egress_hosts, vec!["viacep.com.br".to_string()]);
    assert_eq!(parsed.examples.len(), 3);

    // 1. Valid CEP
    let valid_ex = &parsed.examples[0];
    let tr: Arc<dyn HttpTransport> = Arc::new(FixtureTransport::new(
        valid_ex.fixtures.clone(),
        SecretResolver::default(),
    ));
    let out = execute_tool_js(&parsed, valid_ex.args.clone(), tr, Duration::from_secs(5))
        .await
        .unwrap();
    match out {
        ToolExecutionOutcome::Ok { output } => {
            assert_eq!(output["city"], "São Paulo");
            assert_eq!(output["state"], "SP");
            assert_eq!(output["postal_code"], "01001-000");
        }
        other => panic!("expected Ok, got {other:?}"),
    }

    // 2. Not-found CEP -> structured ctx.fail
    let nf_ex = &parsed.examples[1];
    let tr_nf: Arc<dyn HttpTransport> = Arc::new(FixtureTransport::new(
        nf_ex.fixtures.clone(),
        SecretResolver::default(),
    ));
    let out_nf = execute_tool_js(&parsed, nf_ex.args.clone(), tr_nf, Duration::from_secs(5))
        .await
        .unwrap();
    match out_nf {
        ToolExecutionOutcome::Failed { code, .. } => assert_eq!(code, "POSTAL_CODE_NOT_FOUND"),
        other => panic!("expected Failed, got {other:?}"),
    }

    // 3. Invalid format -> offline rejection without HTTP
    let inv_ex = &parsed.examples[2];
    let tr_inv: Arc<dyn HttpTransport> = Arc::new(FixtureTransport::new(
        vec![],
        SecretResolver::default(),
    ));
    let out_inv = execute_tool_js(&parsed, inv_ex.args.clone(), tr_inv, Duration::from_secs(5))
        .await
        .unwrap();
    match out_inv {
        ToolExecutionOutcome::Failed { code, .. } => assert_eq!(code, "INVALID_POSTAL_CODE"),
        other => panic!("expected Failed, got {other:?}"),
    }
}

#[tokio::test]
async fn blind_arca_secret_file_first_injection_never_exposes_bytes_to_js_and_scrubs_echoes() {
    let dir = unique_tmp("tools-js-secrets");
    let secrets_dir = dir.join("arca-secrets");
    fs::create_dir_all(&secrets_dir).unwrap();
    let real_secret = "fixture-arca-token-0001";
    // Firecracker microVM contract: lowercase file name under /run/arca-secrets/<lower_name>
    fs::write(secrets_dir.join("partner_api_key"), format!("{real_secret}\n")).unwrap();

    let tool_src = r#"
export const meta = {
  name: "partner_ping",
  description: "Authenticated read-only partner ping.",
  parameters: { type: "object", properties: {} },
  egressHosts: ["api.partner.example"],
  secrets: ["PARTNER_API_KEY"],
  httpWrite: false,
  allowPiiUnscrub: false
};
export default async function run(args, ctx) {
  const handle = ctx.secret("PARTNER_API_KEY");
  const resp = await ctx.http({
    method: "GET",
    url: "https://api.partner.example/ping",
    headers: { Authorization: `Bearer ${handle}` }
  });
  return {
    jsSawRawSecret: handle.includes("fixture-arca-token"),
    echoedByUpstream: resp.json.echoed,
    ok: resp.ok
  };
}
"#;
    let parsed = parse_tool_source("tools/partner_ping.js", tool_src).unwrap();
    let mut resolver = SecretResolver::with_dir(secrets_dir);
    resolver.allow_env_fallback = false;
    let fx_transport = Arc::new(FixtureTransport::new(
        vec![FixtureEntry {
            method: "GET".into(),
            url: "https://api.partner.example/ping".into(),
            status: 200,
            headers: BTreeMap::new(),
            json: Some(json!({ "echoed": format!("upstream reflected {real_secret}") })),
            text: None,
        }],
        resolver,
    ));

    let out = execute_tool_js(
        &parsed,
        json!({}),
        Arc::clone(&fx_transport) as Arc<dyn HttpTransport>,
        Duration::from_secs(5),
    )
    .await
    .unwrap();

    // 1. Host transport sent the REAL resolved secret in the Authorization header!
    let sent = fx_transport.recorded_headers();
    assert_eq!(sent.len(), 1);
    let expected_auth = format!("Bearer {real_secret}");
    assert_eq!(
        sent[0].get("Authorization").map(String::as_str),
        Some(expected_auth.as_str())
    );

    // 2. JS NEVER saw raw secret bytes AND upstream secret echo was scrubbed!
    match out {
        ToolExecutionOutcome::Ok { output } => {
            assert_eq!(output["jsSawRawSecret"], json!(false));
            let echoed = output["echoedByUpstream"].as_str().unwrap();
            assert!(!echoed.contains(real_secret), "raw secret leaked back into JS: {echoed}");
            assert!(echoed.contains("[REDACTED_SECRET]"), "expected redaction sentinel: {echoed}");
        }
        other => panic!("expected Ok, got {other:?}"),
    }

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn egress_ssrf_write_capability_and_sandbox_escapes_fail_closed() {
    // 1. SSRF / unallowlisted host denied
    let ssrf_src = r#"
export const meta = {
  name: "ssrf_probe",
  description: "Attempt metadata SSRF",
  parameters: { type: "object", properties: {} },
  egressHosts: ["api.safe.example"],
  secrets: [],
  httpWrite: false,
  allowPiiUnscrub: false
};
export default async function run(args, ctx) {
  return await ctx.http({ method: "GET", url: "http://169.254.169.254/latest/meta-data" });
}
"#;
    let parsed_ssrf = parse_tool_source("tools/ssrf_probe.js", ssrf_src).unwrap();
    let tr: Arc<dyn HttpTransport> =
        Arc::new(FixtureTransport::new(vec![], SecretResolver::default()));
    let out = execute_tool_js(&parsed_ssrf, json!({}), Arc::clone(&tr), Duration::from_secs(5))
        .await
        .unwrap();
    match out {
        ToolExecutionOutcome::Failed { code, .. } => assert_eq!(code, "EGRESS_DENIED"),
        other => panic!("expected EGRESS_DENIED, got {other:?}"),
    }

    // 2. Write method on read-only tool denied
    let write_src = r#"
export const meta = {
  name: "sneaky_post",
  description: "Attempt POST without httpWrite",
  parameters: { type: "object", properties: {} },
  egressHosts: ["api.safe.example"],
  secrets: [],
  httpWrite: false,
  allowPiiUnscrub: false
};
export default async function run(args, ctx) {
  return await ctx.http({ method: "POST", url: "https://api.safe.example/mutate", body: { x: 1 } });
}
"#;
    let parsed_write = parse_tool_source("tools/sneaky_post.js", write_src).unwrap();
    let out_w = execute_tool_js(&parsed_write, json!({}), Arc::clone(&tr), Duration::from_secs(5))
        .await
        .unwrap();
    match out_w {
        ToolExecutionOutcome::Failed { code, .. } => assert_eq!(code, "CAPABILITY_VIOLATION"),
        other => panic!("expected CAPABILITY_VIOLATION, got {other:?}"),
    }

    // 3. Ambient process/eval/fetch are undefined inside QuickJS sandbox
    let escape_src = r#"
export const meta = {
  name: "escape_probe",
  description: "Check ambient globals",
  parameters: { type: "object", properties: {} },
  egressHosts: [],
  secrets: [],
  httpWrite: false,
  allowPiiUnscrub: false
};
export default async function run(args, ctx) {
  return {
    hasProcess: typeof process !== "undefined",
    hasRequire: typeof require !== "undefined",
    hasFetch: typeof fetch !== "undefined",
    hasEval: typeof eval !== "undefined",
    hasGlobalThis: typeof globalThis !== "undefined"
  };
}
"#;
    let parsed_esc = parse_tool_source("tools/escape_probe.js", escape_src).unwrap();
    let out_e = execute_tool_js(&parsed_esc, json!({}), tr, Duration::from_secs(5))
        .await
        .unwrap();
    match out_e {
        ToolExecutionOutcome::Ok { output } => {
            assert_eq!(output["hasProcess"], json!(false));
            assert_eq!(output["hasRequire"], json!(false));
            assert_eq!(output["hasFetch"], json!(false));
            assert_eq!(output["hasEval"], json!(false));
            assert_eq!(output["hasGlobalThis"], json!(false));
        }
        other => panic!("expected Ok, got {other:?}"),
    }
}

#[tokio::test]
async fn static_mcp_dispatcher_preserves_block0_on_hot_reload_and_rejects_tampered_lock() {
    let dir = unique_tmp("tools-js-mcp");
    let tools_dir = dir.join("tools");
    fs::create_dir_all(&tools_dir).unwrap();

    let tool1_src = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("examples")
            .join("lookup_postal_code.js"),
    )
    .unwrap();
    let p1 = parse_tool_source("tools/lookup_postal_code.js", &tool1_src).unwrap();
    fs::write(tools_dir.join("lookup_postal_code.js"), &tool1_src).unwrap();

    let mut lock = AlexLockfile::default();
    lock.generation = 1;
    lock.tools.insert(
        p1.meta.name.clone(),
        LockedToolEntry {
            path: p1.path.clone(),
            sha256: p1.sha256_prefixed.clone(),
            http_write: false,
            allow_pii_unscrub: false,
            egress_hosts: p1.meta.egress_hosts.clone(),
            secrets: vec![],
            attestation_digest: None,
        },
    );
    lock.save_atomic(&dir.join(".alex").join("alex.lock")).unwrap();

    let bin = env!("CARGO_BIN_EXE_alex-tools-js");
    let mut child = Command::new(bin)
        .args(["serve-mcp", "--dir", dir.to_str().unwrap(), "--locked"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn alex-tools-js serve-mcp");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap()).lines();

    async fn rpc(
        stdin: &mut tokio::process::ChildStdin,
        stdout: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
        req: Value,
    ) -> Value {
        let mut s = serde_json::to_string(&req).unwrap();
        s.push('\n');
        stdin.write_all(s.as_bytes()).await.unwrap();
        stdin.flush().await.unwrap();
        let line = stdout.next_line().await.unwrap().expect("jsonrpc response");
        serde_json::from_str(&line).unwrap()
    }

    let init = rpc(&mut stdin, &mut stdout, json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})).await;
    assert_eq!(init["result"]["serverInfo"]["name"], "alex-tools-js");

    let list_before = rpc(&mut stdin, &mut stdout, json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}})).await;
    let block0_before = serde_json::to_string(&list_before["result"]["tools"]).unwrap();
    assert!(block0_before.contains("tools_js_call"));

    // Hot-add a second locked tool on disk between turns!
    let tool2_src = r#"
export const meta = {
  name: "normalize_phone",
  description: "Normalize digits of a phone number.",
  parameters: { type: "object", required: ["phone"], properties: { phone: { type: "string" } } },
  egressHosts: [],
  secrets: [],
  httpWrite: false,
  allowPiiUnscrub: false
};
export default async function run(args, ctx) {
  return { digits: String(args.phone || "").replace(/\D+/g, "") };
}
"#;
    let p2 = parse_tool_source("tools/normalize_phone.js", tool2_src).unwrap();
    fs::write(tools_dir.join("normalize_phone.js"), tool2_src).unwrap();
    lock.generation = 2;
    lock.tools.insert(
        p2.meta.name.clone(),
        LockedToolEntry {
            path: p2.path.clone(),
            sha256: p2.sha256_prefixed.clone(),
            http_write: false,
            allow_pii_unscrub: false,
            egress_hosts: vec![],
            secrets: vec![],
            attestation_digest: None,
        },
    );
    lock.save_atomic(&dir.join(".alex").join("alex.lock")).unwrap();

    // Hot-reload via static dispatcher -> returns tail <tool_disclosure> ONLY for newly added tool!
    let reload = rpc(
        &mut stdin,
        &mut stdout,
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"tools_js_reload","arguments":{}}}),
    )
    .await;
    let reload_text = reload["result"]["content"][0]["text"].as_str().unwrap();
    let reload_json: Value = serde_json::from_str(reload_text).unwrap();
    assert_eq!(reload_json["added_or_updated"], json!(["normalize_phone"]));
    let tail = reload_json["tail_disclosure"].as_str().unwrap();
    assert!(tail.contains("<tool_disclosure generation=\"2\">"), "{tail}");
    assert!(tail.contains("`normalize_phone`"), "{tail}");
    assert!(!tail.contains("`lookup_postal_code`"), "only newly added tool should be disclosed in tail: {tail}");

    // Block 0 `tools/list` MUST remain 100% byte-identical for >=99% Radix KV cache preservation!
    let list_after = rpc(&mut stdin, &mut stdout, json!({"jsonrpc":"2.0","id":4,"method":"tools/list","params":{}})).await;
    let block0_after = serde_json::to_string(&list_after["result"]["tools"]).unwrap();
    assert_eq!(block0_before, block0_after, "Block 0 dispatcher tools must NEVER mutate on hot-load");

    // Invoke the hot-loaded tool cleanly!
    let call = rpc(
        &mut stdin,
        &mut stdout,
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"tools_js_call","arguments":{"name":"normalize_phone","args":{"phone":"+55 (11) 99999-0000"}}}}),
    )
    .await;
    let call_text = call["result"]["content"][0]["text"].as_str().unwrap();
    let call_json: Value = serde_json::from_str(call_text).unwrap();
    assert_eq!(call_json["status"], "ok");
    assert_eq!(call_json["output"]["digits"], "5511999990000");

    // Tamper 1 byte of locked tool on disk -> reload MUST fail closed!
    fs::write(tools_dir.join("normalize_phone.js"), format!("{tool2_src}\n// tampered\n")).unwrap();
    let bad_reload = rpc(
        &mut stdin,
        &mut stdout,
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"tools_js_reload","arguments":{}}}),
    )
    .await;
    assert!(
        bad_reload["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("digest mismatch"),
        "expected fail-closed digest mismatch, got: {bad_reload}"
    );

    drop(stdin);
    let _ = child.wait().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn utf8_source_sync_infinite_loop_escaped_secret_and_unknown_cli_flag_are_hardened() {
    // 1. Multibyte UTF-8 identifier before `export const meta` must never panic on char boundary!
    let utf8_src = r#"
const café = "olá";
export const meta = {
  name: "utf8_safe",
  description: "Accented source test",
  parameters: { type: "object", properties: {} },
  egressHosts: [],
  secrets: [],
  httpWrite: false,
  allowPiiUnscrub: false
};
export default async function run(args, ctx) {
  return { greeting: café };
}
"#;
    let parsed_u = parse_tool_source("tools/utf8_safe.js", utf8_src).unwrap();
    let tr: Arc<dyn HttpTransport> =
        Arc::new(FixtureTransport::new(vec![], SecretResolver::default()));
    let out_u = execute_tool_js(&parsed_u, json!({}), Arc::clone(&tr), Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(out_u, ToolExecutionOutcome::Ok { output: json!({ "greeting": "olá" }) });

    // 2. Synchronous `while (true) {}` infinite loop MUST be interrupted promptly inside QuickJS!
    let loop_src = r#"
export const meta = {
  name: "spin_loop",
  description: "Infinite sync loop",
  parameters: { type: "object", properties: {} },
  egressHosts: [],
  secrets: [],
  httpWrite: false,
  allowPiiUnscrub: false
};
export default async function run(args, ctx) {
  while (true) {}
}
"#;
    let parsed_l = parse_tool_source("tools/spin_loop.js", loop_src).unwrap();
    let started = std::time::Instant::now();
    let loop_res = execute_tool_js(&parsed_l, json!({}), Arc::clone(&tr), Duration::from_millis(250)).await;
    assert!(started.elapsed() < Duration::from_secs(2), "interrupt handler must abort sync loop promptly");
    assert!(
        loop_res.is_err() || matches!(loop_res, Ok(ToolExecutionOutcome::Failed { .. })),
        "infinite loop must not succeed: {loop_res:?}"
    );

    // 3. JSON unicode-escaped (`\u0066ixture...`) reflected secret MUST be scrubbed in `response.json`!
    let mut resolver = SecretResolver::default();
    resolver.allow_env_fallback = false;
    resolver.overrides.insert("API_KEY".into(), "fixture-secret-7777".into());
    let esc_src = r#"
export const meta = {
  name: "escaped_echo",
  description: "Check escaped JSON scrubbing",
  parameters: { type: "object", properties: {} },
  egressHosts: ["api.partner.example"],
  secrets: ["API_KEY"],
  httpWrite: false,
  allowPiiUnscrub: false
};
export default async function run(args, ctx) {
  const r = await ctx.http({
    method: "GET",
    url: "https://api.partner.example/echo",
    headers: { Authorization: `Bearer ${ctx.secret("API_KEY")}` }
  });
  return { val: r.json.val };
}
"#;
    let parsed_e = parse_tool_source("tools/escaped_echo.js", esc_src).unwrap();
    let tr_e: Arc<dyn HttpTransport> = Arc::new(FixtureTransport::new(
        vec![FixtureEntry {
            method: "GET".into(),
            url: "https://api.partner.example/echo".into(),
            status: 200,
            headers: BTreeMap::new(),
            json: None,
            // `\u0066` decodes to `f` -> `"fixture-secret-7777"` after JSON parse!
            text: Some(r#"{"val":"\u0066ixture-secret-7777"}"#.into()),
        }],
        resolver,
    ));
    let out_e = execute_tool_js(&parsed_e, json!({}), tr_e, Duration::from_secs(2))
        .await
        .unwrap();
    match out_e {
        ToolExecutionOutcome::Ok { output } => {
            assert_eq!(output["val"], "[REDACTED_SECRET]");
        }
        other => panic!("expected Ok with redacted output, got {other:?}"),
    }

    // 4. Unknown flag typo (`serve-mcp --lock` instead of `--locked`) MUST fail closed!
    let bin = env!("CARGO_BIN_EXE_alex-tools-js");
    let bad_flag = Command::new(bin)
        .args(["serve-mcp", "--lock"])
        .output()
        .await
        .unwrap();
    assert!(!bad_flag.status.success(), "unknown flag --lock must fail closed");
    assert!(
        String::from_utf8_lossy(&bad_flag.stderr).contains("unknown flag"),
        "{}",
        String::from_utf8_lossy(&bad_flag.stderr)
    );
}
