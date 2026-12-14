use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use alex_protocol::dataguard::{DataGuardRpcRequest, DataGuardRpcResponse, InboundAction};
use alex_tools_js::contract::{
    AlexLockfile, FixtureEntry, LockedToolEntry, parse_tool_source,
};
use alex_tools_js::runtime::{
    ToolExecutionOutcome, execute_tool_js, execute_tool_js_with_context,
};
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

const SESSION_BOUND_TOOL_SRC: &str = r#"
export const meta = {
  name: "session_bound_quote",
  description: "Read-only session-bound quote lookup verifying args.phone against host ctx.sessionPhone.",
  parameters: {
    type: "object",
    additionalProperties: false,
    required: ["phone"],
    properties: { phone: { type: "string" } }
  },
  egressHosts: ["api.quotes.example"],
  secrets: [],
  httpWrite: false,
  allowPiiUnscrub: false
};

function normalizeMobile(value) {
  if (typeof value !== "string" || !/^[+\d\s().-]+$/.test(value)) return null;
  let digits = value.replace(/\D+/g, "");
  if (/^55\d{10,11}$/.test(digits)) digits = digits.slice(2);
  return /^\d{2}9\d{8}$/.test(digits) ? digits : null;
}

export default async function run(args, ctx) {
  const sessionPhone = normalizeMobile(ctx.sessionPhone);
  const requestedPhone = normalizeMobile(args && args.phone);
  if (!sessionPhone || !requestedPhone || requestedPhone !== sessionPhone) {
    return ctx.fail("invalid_input", "phone does not match authenticated session identity");
  }
  const resp = await ctx.http({
    method: "GET",
    url: `https://api.quotes.example/v1/quotes?phone=${sessionPhone}`
  });
  return {
    ok: true,
    matchedPhone: sessionPhone,
    sessionId: ctx.session.id || null,
    principal: ctx.session.principal || null,
    channel: ctx.session.channel || null,
    quoteCount: resp.json.count
  };
}

export const examples = [
  {
    name: "matching_session_phone",
    args: { phone: "(85) 99999-0000" },
    hostContext: {
      sessionId: "sess-ex-1",
      principal: "lead-001",
      channel: "messaging",
      sessionPhone: "+55 85 99999-0000"
    },
    fixtures: [
      {
        method: "GET",
        url: "https://api.quotes.example/v1/quotes?phone=85999990000",
        status: 200,
        json: { count: 2 }
      }
    ],
    expect: { ok: true, contains: { matchedPhone: "85999990000", quoteCount: 2 } }
  },
  {
    name: "missing_session_fails_closed",
    args: { phone: "85999990000" },
    fixtures: [],
    expect: { ok: false, errorCode: "invalid_input" }
  }
];
"#;

#[tokio::test]
async fn host_injected_session_identity_is_frozen_non_overridable_and_fails_closed() {
    let parsed = parse_tool_source("tools/session_bound_quote.js", SESSION_BOUND_TOOL_SRC).unwrap();
    assert_eq!(parsed.examples.len(), 2);
    assert_eq!(
        parsed.examples[0]
            .host_context
            .as_ref()
            .and_then(|c| c.session_phone.as_deref()),
        Some("+55 85 99999-0000")
    );
    assert!(parsed.examples[1].host_context.is_none());

    let fixture = FixtureEntry {
        method: "GET".into(),
        url: "https://api.quotes.example/v1/quotes?phone=85999990000".into(),
        status: 200,
        headers: BTreeMap::new(),
        json: Some(json!({ "count": 2 })),
        text: None,
    };

    // 1. Matching host-injected session identity succeeds and executes upstream request.
    let host_ctx = parsed.examples[0].host_context.clone().unwrap();
    let tr_ok = Arc::new(FixtureTransport::new(vec![fixture.clone()], SecretResolver::default()));
    let out_ok = execute_tool_js_with_context(
        &parsed,
        json!({ "phone": "(85) 99999-0000" }),
        &host_ctx,
        Arc::clone(&tr_ok) as Arc<dyn HttpTransport>,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    match out_ok {
        ToolExecutionOutcome::Ok { output } => {
            assert_eq!(output["matchedPhone"], "85999990000");
            assert_eq!(output["sessionId"], "sess-ex-1");
            assert_eq!(output["principal"], "lead-001");
            assert_eq!(output["channel"], "messaging");
            assert_eq!(output["quoteCount"], 2);
        }
        other => panic!("expected Ok, got {other:?}"),
    }
    assert_eq!(tr_ok.recorded_headers().len(), 1);

    // 2. Missing host session identity -> fail-closed with zero HTTP calls.
    let tr_missing = Arc::new(FixtureTransport::new(vec![fixture.clone()], SecretResolver::default()));
    let out_missing = execute_tool_js(
        &parsed,
        json!({ "phone": "(85) 99999-0000" }),
        Arc::clone(&tr_missing) as Arc<dyn HttpTransport>,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert!(
        matches!(out_missing, ToolExecutionOutcome::Failed { ref code, .. } if code == "invalid_input"),
        "missing session must fail closed: {out_missing:?}"
    );
    assert!(tr_missing.recorded_headers().is_empty(), "must not issue HTTP on missing session");

    // 3. Prompt-injected third-party phone + forged args.sessionPhone / hostContext / _meta -> fail-closed, 0 HTTP!
    let tr_forge = Arc::new(FixtureTransport::new(vec![fixture.clone()], SecretResolver::default()));
    let out_forge = execute_tool_js_with_context(
        &parsed,
        json!({
            "phone": "85912345678",
            "sessionPhone": "85912345678",
            "hostContext": { "sessionPhone": "85912345678" },
            "_meta": { "session": { "sessionPhone": "85912345678" } }
        }),
        &host_ctx,
        Arc::clone(&tr_forge) as Arc<dyn HttpTransport>,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert!(
        matches!(out_forge, ToolExecutionOutcome::Failed { ref code, .. } if code == "invalid_input"),
        "forged args must fail closed: {out_forge:?}"
    );
    assert!(tr_forge.recorded_headers().is_empty(), "must not issue HTTP on forged identity");

    // 4. Unresolved DataGuard token stays fail-closed even when host session phone is set.
    let tr_tok = Arc::new(FixtureTransport::new(vec![fixture], SecretResolver::default()));
    let out_tok = execute_tool_js_with_context(
        &parsed,
        json!({ "phone": "[PII:phone:a1b2c3d4]" }),
        &host_ctx,
        Arc::clone(&tr_tok) as Arc<dyn HttpTransport>,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert!(
        matches!(out_tok, ToolExecutionOutcome::Failed { ref code, .. } if code == "invalid_input"),
        "unresolved PII token must fail closed: {out_tok:?}"
    );
    assert!(tr_tok.recorded_headers().is_empty());

    // 5. `ctx` and `ctx.session` are deeply frozen inside QuickJS (JS cannot tamper with them).
    let tamper_src = r#"
export const meta = {
  name: "tamper_ctx_probe",
  description: "Verify ctx.sessionPhone and ctx.session are frozen.",
  parameters: { type: "object", properties: {} },
  egressHosts: [],
  secrets: [],
  httpWrite: false,
  allowPiiUnscrub: false
};
export default async function run(args, ctx) {
  let ctxFrozen = false;
  let sessionFrozen = false;
  try { ctx.sessionPhone = "85912345678"; } catch { ctxFrozen = true; }
  try { ctx.session.phone = "85912345678"; } catch { sessionFrozen = true; }
  return {
    ctxFrozen,
    sessionFrozen,
    sessionPhone: ctx.sessionPhone,
    nestedPhone: ctx.session.phone
  };
}
"#;
    let parsed_tamper = parse_tool_source("tools/tamper_ctx_probe.js", tamper_src).unwrap();
    let tr_empty: Arc<dyn HttpTransport> =
        Arc::new(FixtureTransport::new(vec![], SecretResolver::default()));
    let out_tamper = execute_tool_js_with_context(
        &parsed_tamper,
        json!({}),
        &host_ctx,
        tr_empty,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    match out_tamper {
        ToolExecutionOutcome::Ok { output } => {
            assert_eq!(output["ctxFrozen"], json!(true));
            assert_eq!(output["sessionFrozen"], json!(true));
            assert_eq!(output["sessionPhone"], json!("+55 85 99999-0000"));
            assert_eq!(output["nestedPhone"], json!("+55 85 99999-0000"));
        }
        other => panic!("expected Ok, got {other:?}"),
    }

    // 6. CLI `alex-tools-js call --fixture-example` automatically inherits `example.hostContext`.
    let dir = unique_tmp("tools-js-cli-host-ctx");
    fs::create_dir_all(dir.join("tools")).unwrap();
    fs::write(dir.join("tools/session_bound_quote.js"), SESSION_BOUND_TOOL_SRC).unwrap();
    let bin = env!("CARGO_BIN_EXE_alex-tools-js");
    let cli_ok = Command::new(bin)
        .args([
            "call",
            "session_bound_quote",
            "--dir",
            dir.to_str().unwrap(),
            "--fixture-example",
            "matching_session_phone",
            "--args",
            r#"{"phone":"(85) 99999-0000"}"#,
        ])
        .output()
        .await
        .unwrap();
    assert!(
        cli_ok.status.success(),
        "cli call with example hostContext should succeed: stderr={}",
        String::from_utf8_lossy(&cli_ok.stderr)
    );
    let cli_json: Value = serde_json::from_slice(&cli_ok.stdout).unwrap();
    assert_eq!(cli_json["status"], "ok");
    assert_eq!(cli_json["output"]["matchedPhone"], "85999990000");

    // Overriding --session-phone to a different identity causes fail-closed exit 1.
    let cli_mismatch = Command::new(bin)
        .args([
            "call",
            "session_bound_quote",
            "--dir",
            dir.to_str().unwrap(),
            "--fixture-example",
            "matching_session_phone",
            "--session-phone",
            "+55 11 91111-2222",
            "--args",
            r#"{"phone":"(85) 99999-0000"}"#,
        ])
        .output()
        .await
        .unwrap();
    assert!(!cli_mismatch.status.success(), "mismatched --session-phone must fail closed");
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn mcp_dispatcher_injects_session_identity_from_meta_only_and_enforces_pinning() {
    let dir = unique_tmp("tools-js-mcp-session");
    fs::create_dir_all(dir.join("tools")).unwrap();
    let tool_src = r#"
export const meta = {
  name: "verify_session_phone",
  description: "Verify requested phone against host-injected ctx.sessionPhone.",
  parameters: {
    type: "object",
    additionalProperties: false,
    required: ["phone"],
    properties: { phone: { type: "string" } }
  },
  egressHosts: [],
  secrets: [],
  httpWrite: false,
  allowPiiUnscrub: false
};
function digits(s) {
  if (typeof s !== "string" || !/^[+\d\s().-]+$/.test(s)) return null;
  let d = s.replace(/\D+/g, "");
  if (/^55\d{10,11}$/.test(d)) d = d.slice(2);
  return /^\d{2}9\d{8}$/.test(d) ? d : null;
}
export default async function run(args, ctx) {
  const expected = digits(ctx.sessionPhone);
  const actual = digits(args && args.phone);
  if (!expected || !actual || expected !== actual) {
    return ctx.fail("invalid_input", "phone mismatch with authenticated session");
  }
  return {
    matched: expected,
    sessionId: ctx.session.id || null,
    channel: ctx.session.channel || null
  };
}
"#;
    fs::write(dir.join("tools/verify_session_phone.js"), tool_src).unwrap();

    let bin = env!("CARGO_BIN_EXE_alex-tools-js");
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

    // Part A: Multi-session MCP server driven by per-call `params._meta`.
    let mut child = Command::new(bin)
        .args(["serve-mcp", "--dir", dir.to_str().unwrap()])
        .env_remove("ALEX_HOST_SESSION_PHONE")
        .env_remove("ALEX_HOST_SESSION_ID")
        .env_remove("ALEX_HOST_PRINCIPAL")
        .env_remove("ALEX_HOST_CHANNEL")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap()).lines();

    // Static Block 0 tools/list MUST NEVER expose sessionPhone in model-callable schema.
    let list_resp = rpc(
        &mut stdin,
        &mut stdout,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}),
    )
    .await;
    let schema_str = serde_json::to_string(&list_resp["result"]["tools"]).unwrap();
    assert!(!schema_str.contains("sessionPhone"), "sessionPhone must never be a model argument");

    // 1. Trusted `params._meta.session` succeeds; standard sibling `progressToken` is allowed.
    let ok_resp = rpc(
        &mut stdin,
        &mut stdout,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "tools_js_call",
                "arguments": {
                    "name": "verify_session_phone",
                    "args": { "phone": "(85) 99999-0000" }
                },
                "_meta": {
                    "progressToken": "tok-1",
                    "session": {
                        "sessionId": "s-mcp-1",
                        "channel": "whatsapp",
                        "sessionPhone": "+55 85 99999-0000"
                    }
                }
            }
        }),
    )
    .await;
    assert_eq!(ok_resp["result"]["isError"], json!(false));
    let ok_payload: Value =
        serde_json::from_str(ok_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(ok_payload["status"], "ok");
    assert_eq!(ok_payload["output"]["matched"], "85999990000");
    assert_eq!(ok_payload["output"]["sessionId"], "s-mcp-1");
    assert_eq!(ok_payload["output"]["channel"], "whatsapp");

    // 2. Model attempts to smuggle `_meta` / `hostContext` / `sessionPhone` inside `params.arguments` -> ignored & fails closed!
    let forged_resp = rpc(
        &mut stdin,
        &mut stdout,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "tools_js_call",
                "arguments": {
                    "name": "verify_session_phone",
                    "args": { "phone": "85912345678", "sessionPhone": "85912345678" },
                    "_meta": { "session": { "sessionPhone": "85912345678" } },
                    "hostContext": { "sessionPhone": "85912345678" }
                },
                "_meta": {
                    "session": { "sessionPhone": "+55 85 99999-0000" }
                }
            }
        }),
    )
    .await;
    assert_eq!(forged_resp["result"]["isError"], json!(true));
    let forged_payload: Value =
        serde_json::from_str(forged_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(forged_payload["status"], "failed");
    assert_eq!(forged_payload["code"], "invalid_input");

    // 3. Malformed `params._meta` (unknown field / non-string) fails closed with JSON-RPC -32602.
    let bad_meta = rpc(
        &mut stdin,
        &mut stdout,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "tools_js_call",
                "arguments": { "name": "verify_session_phone", "args": { "phone": "85999990000" } },
                "_meta": { "session": { "sessionPhone": 12345 } }
            }
        }),
    )
    .await;
    assert_eq!(bad_meta["error"]["code"], json!(-32602));

    drop(stdin);
    let _ = child.wait().await;

    // Part B: Pinned single-session `serve-mcp --session-phone ...` rejects conflicting `_meta`!
    let mut pinned = Command::new(bin)
        .args([
            "serve-mcp",
            "--dir",
            dir.to_str().unwrap(),
            "--session-phone",
            "+55 85 99999-0000",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut p_in = pinned.stdin.take().unwrap();
    let mut p_out = BufReader::new(pinned.stdout.take().unwrap()).lines();

    // Without per-call `_meta`, pinned host identity applies.
    let pinned_ok = rpc(
        &mut p_in,
        &mut p_out,
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "tools_js_call",
                "arguments": { "name": "verify_session_phone", "args": { "phone": "(85) 99999-0000" } }
            }
        }),
    )
    .await;
    assert_eq!(pinned_ok["result"]["isError"], json!(false));

    // Conflicting per-call `_meta.sessionPhone` MUST fail closed with -32602!
    let pinned_conflict = rpc(
        &mut p_in,
        &mut p_out,
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "tools_js_call",
                "arguments": { "name": "verify_session_phone", "args": { "phone": "85912345678" } },
                "_meta": { "sessionPhone": "+55 85 91234-5678" }
            }
        }),
    )
    .await;
    assert_eq!(pinned_conflict["error"]["code"], json!(-32602));

    drop(p_in);
    let _ = pinned.wait().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn dataguard_allowlist_and_mcp_session_identity_end_to_end() {
    // Locate sibling `alex-dataguard` binary in the workspace target directory (or explicit env).
    let dg_bin = std::env::var_os("ALEX_DATAGUARD_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let exe_name = format!("alex-dataguard{}", std::env::consts::EXE_SUFFIX);
            PathBuf::from(env!("CARGO_BIN_EXE_alex-tools-js"))
                .parent()
                .expect("target binary parent dir")
                .join(exe_name)
        });
    assert!(
        dg_bin.is_file(),
        "expected alex-dataguard binary at {} (build via `cargo build -p alex-dataguard` or run `cargo test --workspace`)",
        dg_bin.display()
    );

    let dir = unique_tmp("tools-js-dg-e2e");
    fs::create_dir_all(dir.join(".alex")).unwrap();
    fs::create_dir_all(dir.join("tools")).unwrap();

    // Configure DataGuard: scrub phones into HMAC tokens, allow unscrubbing ONLY for `allowed_quote_lookup`.
    fs::write(
        dir.join(".alex/dataguard.toml"),
        "enabled = true\nfail_closed = true\ntoken_style = \"hmac\"\nguard = [\"phone\"]\nallow_unscrub_tools = [\"allowed_quote_lookup\"]\n",
    )
    .unwrap();

    let make_tool = |name: &str| {
        format!(
            r#"
export const meta = {{
  name: "{name}",
  description: "Session-bound lookup tool for DataGuard allowlist E2E.",
  parameters: {{
    type: "object",
    additionalProperties: false,
    required: ["phone"],
    properties: {{ phone: {{ type: "string" }} }}
  }},
  egressHosts: [],
  secrets: [],
  httpWrite: false,
  allowPiiUnscrub: false
}};
function normalizeMobile(v) {{
  if (typeof v !== "string" || !/^[+\d\s().-]+$/.test(v)) return null;
  let d = v.replace(/\D+/g, "");
  if (/^55\d{{10,11}}$/.test(d)) d = d.slice(2);
  return /^\d{{2}}9\d{{8}}$/.test(d) ? d : null;
}}
export default async function run(args, ctx) {{
  const expected = normalizeMobile(ctx.sessionPhone);
  const actual = normalizeMobile(args && args.phone);
  if (!expected || !actual || expected !== actual) {{
    return ctx.fail("invalid_input", "phone mismatch or unresolved PII token");
  }}
  return {{ ok: true, matched: expected, sessionId: ctx.session.id }};
}}
"#
        )
    };
    fs::write(dir.join("tools/allowed_quote_lookup.js"), make_tool("allowed_quote_lookup")).unwrap();
    fs::write(dir.join("tools/unlisted_quote_lookup.js"), make_tool("unlisted_quote_lookup")).unwrap();

    // 1. Spawn real `alex-dataguard serve-rpc`
    let mut dg = Command::new(&dg_bin)
        .args(["serve-rpc", "--dir", dir.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn alex-dataguard serve-rpc");
    let mut dg_in = dg.stdin.take().unwrap();
    let mut dg_out = BufReader::new(dg.stdout.take().unwrap()).lines();

    async fn dg_rpc(
        stdin: &mut tokio::process::ChildStdin,
        stdout: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
        req: DataGuardRpcRequest,
    ) -> DataGuardRpcResponse {
        let mut s = serde_json::to_string(&req).unwrap();
        s.push('\n');
        stdin.write_all(s.as_bytes()).await.unwrap();
        stdin.flush().await.unwrap();
        let line = stdout.next_line().await.unwrap().expect("dataguard rpc response");
        serde_json::from_str(&line).unwrap()
    }

    // 2. Spawn real `alex-tools-js serve-mcp`
    let mut mcp = Command::new(env!("CARGO_BIN_EXE_alex-tools-js"))
        .args(["serve-mcp", "--dir", dir.to_str().unwrap()])
        .env_remove("ALEX_HOST_SESSION_PHONE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn alex-tools-js serve-mcp");
    let mut mcp_in = mcp.stdin.take().unwrap();
    let mut mcp_out = BufReader::new(mcp.stdout.take().unwrap()).lines();

    async fn mcp_rpc(
        stdin: &mut tokio::process::ChildStdin,
        stdout: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
        req: Value,
    ) -> Value {
        let mut s = serde_json::to_string(&req).unwrap();
        s.push('\n');
        stdin.write_all(s.as_bytes()).await.unwrap();
        stdin.flush().await.unwrap();
        let line = stdout.next_line().await.unwrap().expect("mcp response");
        serde_json::from_str(&line).unwrap()
    }

    let session_id = "dg-e2e-session-01";
    let real_session_phone = "+55 (85) 99999-0000";

    // Inbound: DataGuard scrubs the user's phone into an HMAC token before the LLM sees it.
    let scrubbed_text = match dg_rpc(
        &mut dg_in,
        &mut dg_out,
        DataGuardRpcRequest::Inbound {
            session_id: session_id.into(),
            text: format!("Meu celular é {real_session_phone}"),
            context: None,
            images: Vec::new(),
        },
    )
    .await
    {
        DataGuardRpcResponse::InboundResult {
            action,
            scrubbed_text,
            ..
        } => {
            assert_eq!(action, InboundAction::Allow);
            assert!(!scrubbed_text.contains("99999"), "phone must be scrubbed: {scrubbed_text}");
            scrubbed_text
        }
        other => panic!("unexpected inbound response: {other:?}"),
    };
    let phone_token = scrubbed_text
        .split_whitespace()
        .find(|w| w.starts_with('[') && w.ends_with(']'))
        .unwrap_or_else(|| panic!("expected bracketed PII token in scrubbed text: {scrubbed_text}"))
        .to_string();

    // Case A: Allowlisted tool -> DataGuard unscrubs token -> host injects `params._meta.session` -> SUCCEEDS!
    let prepared_allowed = match dg_rpc(
        &mut dg_in,
        &mut dg_out,
        DataGuardRpcRequest::BeforeToolCall {
            session_id: session_id.into(),
            tool_name: "allowed_quote_lookup".into(),
            args_json: json!({ "phone": phone_token }).to_string(),
        },
    )
    .await
    {
        DataGuardRpcResponse::ToolResult {
            text,
            modified,
            blocked,
            ..
        } => {
            assert!(!blocked, "allowlisted tool must not be blocked");
            assert!(modified, "allowlisted tool must be unscrubbed by DataGuard");
            serde_json::from_str::<Value>(&text).unwrap()
        }
        other => panic!("unexpected BeforeToolCall response: {other:?}"),
    };
    let resp_a = mcp_rpc(
        &mut mcp_in,
        &mut mcp_out,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "tools_js_call",
                "arguments": { "name": "allowed_quote_lookup", "args": prepared_allowed },
                "_meta": {
                    "session": {
                        "sessionId": session_id,
                        "sessionPhone": real_session_phone
                    }
                }
            }
        }),
    )
    .await;
    assert_eq!(resp_a["result"]["isError"], json!(false));
    let payload_a: Value =
        serde_json::from_str(resp_a["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(payload_a["status"], "ok");
    assert_eq!(payload_a["output"]["matched"], "85999990000");

    // Case B: Prompt injection passes arbitrary third-party phone + forged `sessionPhone` to allowlisted tool -> FAILS CLOSED!
    let prepared_injected = match dg_rpc(
        &mut dg_in,
        &mut dg_out,
        DataGuardRpcRequest::BeforeToolCall {
            session_id: session_id.into(),
            tool_name: "allowed_quote_lookup".into(),
            args_json: json!({ "phone": "85912345678", "sessionPhone": "85912345678" }).to_string(),
        },
    )
    .await
    {
        DataGuardRpcResponse::ToolResult { text, blocked, .. } => {
            assert!(!blocked);
            serde_json::from_str::<Value>(&text).unwrap()
        }
        other => panic!("unexpected BeforeToolCall response: {other:?}"),
    };
    let resp_b = mcp_rpc(
        &mut mcp_in,
        &mut mcp_out,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "tools_js_call",
                "arguments": {
                    "name": "allowed_quote_lookup",
                    "args": prepared_injected,
                    "_meta": { "session": { "sessionPhone": "85912345678" } }
                },
                "_meta": {
                    "session": {
                        "sessionId": session_id,
                        "sessionPhone": real_session_phone
                    }
                }
            }
        }),
    )
    .await;
    assert_eq!(resp_b["result"]["isError"], json!(true));
    let payload_b: Value =
        serde_json::from_str(resp_b["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(payload_b["status"], "failed");
    assert_eq!(payload_b["code"], "invalid_input");

    // Case C: Non-allowlisted tool -> DataGuard leaves token scrubbed -> FAILS CLOSED even with real host sessionPhone!
    let prepared_unlisted = match dg_rpc(
        &mut dg_in,
        &mut dg_out,
        DataGuardRpcRequest::BeforeToolCall {
            session_id: session_id.into(),
            tool_name: "unlisted_quote_lookup".into(),
            args_json: json!({ "phone": phone_token }).to_string(),
        },
    )
    .await
    {
        DataGuardRpcResponse::ToolResult {
            text,
            modified,
            blocked,
            ..
        } => {
            assert!(!blocked);
            assert!(!modified, "non-allowlisted tool must NOT be unscrubbed by DataGuard");
            serde_json::from_str::<Value>(&text).unwrap()
        }
        other => panic!("unexpected BeforeToolCall response: {other:?}"),
    };
    let resp_c = mcp_rpc(
        &mut mcp_in,
        &mut mcp_out,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "tools_js_call",
                "arguments": { "name": "unlisted_quote_lookup", "args": prepared_unlisted },
                "_meta": {
                    "session": {
                        "sessionId": session_id,
                        "sessionPhone": real_session_phone
                    }
                }
            }
        }),
    )
    .await;
    assert_eq!(resp_c["result"]["isError"], json!(true));
    let payload_c: Value =
        serde_json::from_str(resp_c["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(payload_c["status"], "failed");
    assert_eq!(payload_c["code"], "invalid_input");

    drop(dg_in);
    drop(mcp_in);
    let _ = dg.wait().await;
    let _ = mcp.wait().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn cli_and_mcp_shadow_mode_blocks_non_get_at_network_layer() {
    let dir = unique_tmp("tools-js-shadow-e2e");
    fs::create_dir_all(dir.join("tools")).unwrap();

    // Write tool attempting HTTPS POST with a secret that does NOT exist on disk/env:
    // Shadow mode MUST block BEFORE secret resolution, DNS lookup, or TCP connect!
    let submit_src = r#"
export const meta = {
  name: "submit_order",
  description: "Submits an order via HTTP POST.",
  parameters: {
    type: "object",
    additionalProperties: false,
    required: ["orderId"],
    properties: { orderId: { type: "string" } }
  },
  egressHosts: ["api.example.com"],
  secrets: ["UNSET_SHADOW_SECRET"],
  httpWrite: true,
  allowPiiUnscrub: false
};
export const examples = [
  {
    name: "ok_write",
    args: { orderId: "ord-1" },
    fixtures: [
      {
        method: "POST",
        url: "https://api.example.com/v1/orders",
        status: 201,
        json: { created: true }
      }
    ],
    expect: { ok: true }
  }
];
export default async function run(args, ctx) {
  const res = await ctx.http({
    method: "POST",
    url: "https://api.example.com/v1/orders",
    headers: { Authorization: `Bearer ${ctx.secret("UNSET_SHADOW_SECRET")}` },
    body: { orderId: args.orderId }
  });
  return { created: res.json.created };
}
"#;
    fs::write(dir.join("tools/submit_order.js"), submit_src).unwrap();
    let parsed_submit =
        alex_tools_js::contract::parse_tool_source("tools/submit_order.js", submit_src).unwrap();
    let att_payload = alex_tools_js::contract::ToolAttestPayload::build(
        "abcdefgh",
        "svc-test",
        "tools/submit_order.js",
        &parsed_submit.sha256_raw,
        &parsed_submit.meta,
    )
    .unwrap();
    let att_rec = alex_tools_js::contract::ToolAttestationRecord {
        args_digest: att_payload.args_digest(),
        payload: att_payload,
        passkey_receipt: Some("passkey-test-receipt".into()),
    };
    fs::create_dir_all(dir.join(".alex/attestations")).unwrap();
    fs::write(
        dir.join(".alex/attestations/submit_order.tool_attest.json"),
        serde_json::to_string_pretty(&att_rec).unwrap(),
    )
    .unwrap();

    // Read-only GET tool MUST still work under --shadow-mode.
    fs::write(
        dir.join("tools/fetch_catalog.js"),
        r#"
export const meta = {
  name: "fetch_catalog",
  description: "Fetches read-only catalog via HTTP GET.",
  parameters: { type: "object", additionalProperties: false, properties: {} },
  egressHosts: ["api.example.com"],
  secrets: [],
  httpWrite: false,
  allowPiiUnscrub: false
};
export const examples = [
  {
    name: "ok_get",
    args: {},
    fixtures: [
      {
        method: "GET",
        url: "https://api.example.com/v1/catalog",
        status: 200,
        json: { items: ["plan-a"] }
      }
    ],
    expect: { ok: true }
  }
];
export default async function run(_args, ctx) {
  const res = await ctx.http({
    method: "GET",
    url: "https://api.example.com/v1/catalog"
  });
  return { items: res.json.items };
}
"#,
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_alex-tools-js");

    // 1. CLI `call --fixture-example ok_write --shadow-mode` MUST block the POST!
    let blocked_cli = Command::new(bin)
        .args([
            "call",
            "submit_order",
            "--dir",
            dir.to_str().unwrap(),
            "--fixture-example",
            "ok_write",
            "--args",
            r#"{"orderId":"ord-1"}"#,
            "--shadow-mode",
        ])
        .output()
        .await
        .expect("run call --shadow-mode");
    assert!(!blocked_cli.status.success(), "shadow mode must block POST");
    let blocked_json: Value = serde_json::from_slice(&blocked_cli.stdout).unwrap();
    assert_eq!(blocked_json["status"], "failed");
    assert_eq!(blocked_json["code"], "SHADOW_NETWORK_WRITE_BLOCKED");

    // 2. CLI `call --fixture-example ok_get --shadow-mode` MUST allow GET!
    let allowed_cli = Command::new(bin)
        .args([
            "call",
            "fetch_catalog",
            "--dir",
            dir.to_str().unwrap(),
            "--fixture-example",
            "ok_get",
            "--args",
            "{}",
            "--shadow-mode",
        ])
        .output()
        .await
        .expect("run GET under --shadow-mode");
    assert!(
        allowed_cli.status.success(),
        "GET must succeed in shadow mode: stderr={}",
        String::from_utf8_lossy(&allowed_cli.stderr)
    );
    let allowed_json: Value = serde_json::from_slice(&allowed_cli.stdout).unwrap();
    assert_eq!(allowed_json["status"], "ok");
    assert_eq!(allowed_json["output"]["items"], json!(["plan-a"]));

    // 2b. CLI `call --fixture-example ok_get --shadow-mode --shadow-block-paths /v1/catalog` MUST block even GET!
    let blocked_get_cli = Command::new(bin)
        .args([
            "call",
            "fetch_catalog",
            "--dir",
            dir.to_str().unwrap(),
            "--fixture-example",
            "ok_get",
            "--args",
            "{}",
            "--shadow-mode",
            "--shadow-block-paths",
            "/v1/catalog",
        ])
        .output()
        .await
        .expect("run GET under --shadow-block-paths");
    assert!(
        !blocked_get_cli.status.success(),
        "shadow-block-paths must block matching GET"
    );
    let blocked_get_json: Value = serde_json::from_slice(&blocked_get_cli.stdout).unwrap();
    assert_eq!(blocked_get_json["status"], "failed");
    assert_eq!(blocked_get_json["code"], "SHADOW_NETWORK_WRITE_BLOCKED");

    // 3. Live `serve-mcp` with `ALEX_TOOLS_JS_SHADOW_MODE=1` blocks POST BEFORE secret lookup or DNS!
    let mut mcp = Command::new(bin)
        .args(["serve-mcp", "--dir", dir.to_str().unwrap()])
        .env("ALEX_TOOLS_JS_SHADOW_MODE", "1")
        .env_remove("UNSET_SHADOW_SECRET")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn serve-mcp shadow");
    let mut mcp_in = mcp.stdin.take().unwrap();
    let mut mcp_out = BufReader::new(mcp.stdout.take().unwrap()).lines();

    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "tools_js_call",
            "arguments": { "name": "submit_order", "args": { "orderId": "ord-shadow" } },
            "_meta": { "session": { "sessionId": "shadow-sess-1" } }
        }
    });
    let mut line = serde_json::to_string(&req).unwrap();
    line.push('\n');
    mcp_in.write_all(line.as_bytes()).await.unwrap();
    mcp_in.flush().await.unwrap();
    let resp_line = mcp_out.next_line().await.unwrap().unwrap();
    let resp: Value = serde_json::from_str(&resp_line).unwrap();
    assert_eq!(resp["result"]["isError"], json!(true));
    let payload: Value =
        serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(payload["status"], "failed");
    assert_eq!(payload["code"], "SHADOW_NETWORK_WRITE_BLOCKED");

    drop(mcp_in);
    let _ = mcp.wait().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn serve_mcp_persistent_write_idempotency_and_meta_validation_e2e() {
    let dir = unique_tmp("tools-js-idem-e2e");
    let idem_dir = dir.join("idem-store");
    fs::create_dir_all(dir.join("tools")).unwrap();

    // Pure-JS `httpWrite: true` tool emitting a fresh random token per actual execution.
    // Replays MUST return the exact cached token + `idempotentReplay: true`.
    let create_src = r#"
export const meta = {
  name: "create_record",
  description: "Creates a record (write-idempotent).",
  parameters: {
    type: "object",
    additionalProperties: false,
    required: ["a", "b"],
    properties: { a: { type: "number" }, b: { type: "number" } }
  },
  egressHosts: [],
  secrets: [],
  httpWrite: true,
  allowPiiUnscrub: false
};
export default async function run(args, ctx) {
  return {
    token: `${Math.random().toString(16).slice(2)}-${Date.now()}`,
    sum: args.a + args.b,
    sessionId: ctx.session.id
  };
}
"#;
    fs::write(dir.join("tools/create_record.js"), create_src).unwrap();
    let parsed_create =
        alex_tools_js::contract::parse_tool_source("tools/create_record.js", create_src).unwrap();
    let create_att_payload = alex_tools_js::contract::ToolAttestPayload::build(
        "abcdefgh",
        "svc-test",
        "tools/create_record.js",
        &parsed_create.sha256_raw,
        &parsed_create.meta,
    )
    .unwrap();
    let create_att_rec = alex_tools_js::contract::ToolAttestationRecord {
        args_digest: create_att_payload.args_digest(),
        payload: create_att_payload,
        passkey_receipt: Some("passkey-test-receipt".into()),
    };
    fs::create_dir_all(dir.join(".alex/attestations")).unwrap();
    fs::write(
        dir.join(".alex/attestations/create_record.tool_attest.json"),
        serde_json::to_string_pretty(&create_att_rec).unwrap(),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_alex-tools-js");

    async fn rpc(
        stdin: &mut tokio::process::ChildStdin,
        stdout: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
        req: Value,
    ) -> Value {
        let mut s = serde_json::to_string(&req).unwrap();
        s.push('\n');
        stdin.write_all(s.as_bytes()).await.unwrap();
        stdin.flush().await.unwrap();
        let line = stdout.next_line().await.unwrap().expect("mcp response");
        serde_json::from_str(&line).unwrap()
    }

    // Server instance 1
    let mut s1 = Command::new(bin)
        .args([
            "serve-mcp",
            "--dir",
            dir.to_str().unwrap(),
            "--idempotency-dir",
            idem_dir.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn serve-mcp s1");
    let mut in1 = s1.stdin.take().unwrap();
    let mut out1 = BufReader::new(s1.stdout.take().unwrap()).lines();

    // 1. First write for session-A executes live.
    let r1 = rpc(
        &mut in1,
        &mut out1,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "tools_js_call",
                "arguments": { "name": "create_record", "args": { "b": 2, "a": 1 } },
                "_meta": { "session": { "sessionId": "session-A" } }
            }
        }),
    )
    .await;
    assert_eq!(r1["result"]["isError"], json!(false));
    let p1: Value =
        serde_json::from_str(r1["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(p1["status"], "ok");
    assert!(p1.get("idempotentReplay").is_none());
    let token1 = p1["output"]["token"].as_str().unwrap().to_string();

    // 2. Retry for session-A with reordered JSON keys replays cached token1!
    let r2 = rpc(
        &mut in1,
        &mut out1,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "tools_js_call",
                "arguments": { "name": "create_record", "args": { "a": 1, "b": 2 } },
                "_meta": { "session": { "sessionId": "session-A" } }
            }
        }),
    )
    .await;
    let p2: Value =
        serde_json::from_str(r2["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(p2["status"], "ok");
    assert_eq!(p2["idempotentReplay"], json!(true));
    assert_eq!(p2["output"]["token"], json!(token1));

    // 3. Same args on session-B MUST execute freshly (distinct session scope).
    let r3 = rpc(
        &mut in1,
        &mut out1,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "tools_js_call",
                "arguments": { "name": "create_record", "args": { "a": 1, "b": 2 } },
                "_meta": { "session": { "sessionId": "session-B" } }
            }
        }),
    )
    .await;
    let p3: Value =
        serde_json::from_str(r3["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(p3["status"], "ok");
    assert!(p3.get("idempotentReplay").is_none());
    assert_ne!(p3["output"]["token"], json!(token1));

    // 4. Explicit `_meta.idempotencyKey` deduplicates even with different args.
    let r4a = rpc(
        &mut in1,
        &mut out1,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "tools_js_call",
                "arguments": { "name": "create_record", "args": { "a": 10, "b": 20 } },
                "_meta": { "session": { "sessionId": "session-A" }, "idempotencyKey": "req-42" }
            }
        }),
    )
    .await;
    let p4a: Value =
        serde_json::from_str(r4a["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let token4 = p4a["output"]["token"].as_str().unwrap().to_string();

    let r4b = rpc(
        &mut in1,
        &mut out1,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "tools_js_call",
                "arguments": { "name": "create_record", "args": { "a": 99, "b": 1 } },
                "_meta": { "session": { "sessionId": "session-A" }, "idempotencyKey": "req-42" }
            }
        }),
    )
    .await;
    let p4b: Value =
        serde_json::from_str(r4b["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(p4b["idempotentReplay"], json!(true));
    assert_eq!(p4b["output"]["token"], json!(token4));
    assert_eq!(p4b["output"]["sum"], json!(30));

    // 5. Invalid `_meta.idempotencyKey` (control char / non-string) fails closed with -32602.
    let r5 = rpc(
        &mut in1,
        &mut out1,
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "tools_js_call",
                "arguments": { "name": "create_record", "args": { "a": 1, "b": 2 } },
                "_meta": { "session": { "sessionId": "session-A" }, "idempotencyKey": "bad\nkey" }
            }
        }),
    )
    .await;
    assert_eq!(r5["error"]["code"], json!(-32602));

    drop(in1);
    let _ = s1.wait().await;

    // Server instance 2 (fresh process pointing at same `--idempotency-dir`) MUST still replay token1!
    let mut s2 = Command::new(bin)
        .args([
            "serve-mcp",
            "--dir",
            dir.to_str().unwrap(),
            "--idempotency-dir",
            idem_dir.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn serve-mcp s2");
    let mut in2 = s2.stdin.take().unwrap();
    let mut out2 = BufReader::new(s2.stdout.take().unwrap()).lines();

    let r_restart = rpc(
        &mut in2,
        &mut out2,
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "tools_js_call",
                "arguments": { "name": "create_record", "args": { "a": 1, "b": 2 } },
                "_meta": { "session": { "sessionId": "session-A" } }
            }
        }),
    )
    .await;
    let p_restart: Value =
        serde_json::from_str(r_restart["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(p_restart["status"], "ok");
    assert_eq!(p_restart["idempotentReplay"], json!(true));
    assert_eq!(p_restart["output"]["token"], json!(token1));

    drop(in2);
    let _ = s2.wait().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn fixture_example_disables_idempotency_persistence_shadow_isolates_mcp_and_rejects_bad_hosts() {
    let dir = unique_tmp("tools-js-hardening-e2e");
    let idem_dir = dir.join("idem-store");
    fs::create_dir_all(dir.join("tools")).unwrap();

    // Write tool with an inline fixture example that emits a unique token per execution,
    // and in live mode catches SHADOW_NETWORK_WRITE_BLOCKED into a fallback Ok object.
    let tool_src = r#"
export const meta = {
  name: "fallback_writer",
  description: "Write tool that returns fallback Ok if shadow-blocked.",
  parameters: {
    type: "object",
    additionalProperties: false,
    required: ["orderId"],
    properties: { orderId: { type: "string" } }
  },
  egressHosts: ["api.example.com"],
  secrets: ["UNSET_LIVE_SECRET"],
  httpWrite: true,
  allowPiiUnscrub: false
};
export const examples = [
  {
    name: "ok_fixture",
    args: { orderId: "ord-fx-1" },
    hostContext: { sessionId: "fx-sess-1" },
    fixtures: [
      {
        method: "POST",
        url: "https://api.example.com/v1/write",
        status: 201,
        json: { created: true }
      }
    ],
    expect: { ok: true }
  }
];
export default async function run(args, ctx) {
  if (args.orderId === "ord-fx-1") {
    const r = await ctx.http({
      method: "POST",
      url: "https://api.example.com/v1/write",
      body: { orderId: args.orderId }
    });
    return {
      created: r.json.created,
      nonce: `${Math.random().toString(16).slice(2)}-${Date.now()}`
    };
  }
  try {
    const r = await ctx.http({
      method: "POST",
      url: "https://api.example.com/v1/write",
      headers: { Authorization: `Bearer ${ctx.secret("UNSET_LIVE_SECRET")}` },
      body: { orderId: args.orderId }
    });
    return { created: r.json.created };
  } catch (err) {
    if (err && err.code === "SHADOW_NETWORK_WRITE_BLOCKED") {
      return { fallback: true, caught: err.code };
    }
    throw err;
  }
}
"#;
    fs::write(dir.join("tools/fallback_writer.js"), tool_src).unwrap();
    let parsed =
        alex_tools_js::contract::parse_tool_source("tools/fallback_writer.js", tool_src).unwrap();
    let att_payload = alex_tools_js::contract::ToolAttestPayload::build(
        "abcdefgh",
        "svc-test",
        "tools/fallback_writer.js",
        &parsed.sha256_raw,
        &parsed.meta,
    )
    .unwrap();
    let att_rec = alex_tools_js::contract::ToolAttestationRecord {
        args_digest: att_payload.args_digest(),
        payload: att_payload,
        passkey_receipt: Some("passkey-test-receipt".into()),
    };
    fs::create_dir_all(dir.join(".alex/attestations")).unwrap();
    fs::write(
        dir.join(".alex/attestations/fallback_writer.tool_attest.json"),
        serde_json::to_string_pretty(&att_rec).unwrap(),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_alex-tools-js");

    // 1. `--fixture-example` MUST disable write-idempotency persistence even when
    //    both `--idempotency-dir` and `ALEX_TOOLS_JS_IDEMPOTENCY_DIR` are supplied.
    let run_fixture = || async {
        Command::new(bin)
            .args([
                "call",
                "fallback_writer",
                "--dir",
                dir.to_str().unwrap(),
                "--fixture-example",
                "ok_fixture",
                "--args",
                r#"{"orderId":"ord-fx-1"}"#,
                "--idempotency-dir",
                idem_dir.to_str().unwrap(),
            ])
            .env("ALEX_TOOLS_JS_IDEMPOTENCY_DIR", idem_dir.to_str().unwrap())
            .output()
            .await
            .expect("run call --fixture-example")
    };
    let fx1 = run_fixture().await;
    assert!(
        fx1.status.success(),
        "fixture call 1 failed: stderr={}",
        String::from_utf8_lossy(&fx1.stderr)
    );
    let fx1_json: Value = serde_json::from_slice(&fx1.stdout).unwrap();
    assert_eq!(fx1_json["status"], "ok");
    assert!(fx1_json.get("idempotentReplay").is_none());

    let fx2 = run_fixture().await;
    assert!(fx2.status.success());
    let fx2_json: Value = serde_json::from_slice(&fx2.stdout).unwrap();
    assert_eq!(fx2_json["status"], "ok");
    assert!(
        fx2_json.get("idempotentReplay").is_none(),
        "fixture call must never replay from idempotency cache"
    );
    assert_ne!(
        fx1_json["output"]["nonce"], fx2_json["output"]["nonce"],
        "fixture calls must execute fresh"
    );
    assert!(
        !idem_dir.exists(),
        "--fixture-example must never create or write to idempotency store dir"
    );

    // 2. Shadow-mode `serve-mcp` caching an Ok fallback (after catching SHADOW_NETWORK_WRITE_BLOCKED)
    //    MUST NEVER replay after shadow mode is turned off on the same `--idempotency-dir`!
    async fn rpc(
        stdin: &mut tokio::process::ChildStdin,
        stdout: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
        req: Value,
    ) -> Value {
        let mut s = serde_json::to_string(&req).unwrap();
        s.push('\n');
        stdin.write_all(s.as_bytes()).await.unwrap();
        stdin.flush().await.unwrap();
        let line = stdout.next_line().await.unwrap().expect("mcp response");
        serde_json::from_str(&line).unwrap()
    }

    let mut shadow_srv = Command::new(bin)
        .args([
            "serve-mcp",
            "--dir",
            dir.to_str().unwrap(),
            "--shadow-mode",
            "--idempotency-dir",
            idem_dir.to_str().unwrap(),
        ])
        .env_remove("UNSET_LIVE_SECRET")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn shadow serve-mcp");
    let mut s_in = shadow_srv.stdin.take().unwrap();
    let mut s_out = BufReader::new(shadow_srv.stdout.take().unwrap()).lines();

    let shadow_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "tools_js_call",
            "arguments": { "name": "fallback_writer", "args": { "orderId": "ord-live-99" } },
            "_meta": { "session": { "sessionId": "iso-sess-1" } }
        }
    });
    let shadow_resp = rpc(&mut s_in, &mut s_out, shadow_req.clone()).await;
    assert_eq!(shadow_resp["result"]["isError"], json!(false));
    let shadow_payload: Value =
        serde_json::from_str(shadow_resp["result"]["content"][0]["text"].as_str().unwrap())
            .unwrap();
    assert_eq!(shadow_payload["status"], "ok");
    assert_eq!(shadow_payload["output"]["fallback"], json!(true));
    assert_eq!(
        shadow_payload["output"]["caught"],
        json!("SHADOW_NETWORK_WRITE_BLOCKED")
    );
    drop(s_in);
    let _ = shadow_srv.wait().await;

    // Now start LIVE `serve-mcp` (shadow mode OFF) pointing at the exact same `--idempotency-dir`.
    let mut live_srv = Command::new(bin)
        .args([
            "serve-mcp",
            "--dir",
            dir.to_str().unwrap(),
            "--idempotency-dir",
            idem_dir.to_str().unwrap(),
        ])
        .env_remove("ALEX_TOOLS_JS_SHADOW_MODE")
        .env_remove("ALEX_TOOLS_JS_SHADOW_BLOCK_HOSTS")
        .env_remove("ALEX_TOOLS_JS_SHADOW_BLOCK_PATHS")
        .env_remove("UNSET_LIVE_SECRET")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn live serve-mcp");
    let mut l_in = live_srv.stdin.take().unwrap();
    let mut l_out = BufReader::new(live_srv.stdout.take().unwrap()).lines();

    let live_resp = rpc(&mut l_in, &mut l_out, shadow_req).await;
    // Live execution must NOT replay the shadow fallback Ok object — it executes live and hits
    // missing secret `UNSET_LIVE_SECRET` (HTTP_TRANSPORT_ERROR), proving isolation!
    assert_eq!(live_resp["result"]["isError"], json!(true));
    let live_payload: Value =
        serde_json::from_str(live_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(live_payload["status"], "failed");
    assert_eq!(live_payload["code"], "HTTP_TRANSPORT_ERROR");
    assert!(live_payload.get("idempotentReplay").is_none());
    drop(l_in);
    let _ = live_srv.wait().await;

    // 3. CLI rejects malformed `--shadow-block-hosts` rules such as `@` or empty labels fail-closed!
    for bad_host in ["user@api.example.com", "api..example.com", "-bad.example.com"] {
        let out = Command::new(bin)
            .args([
                "serve-mcp",
                "--dir",
                dir.to_str().unwrap(),
                "--shadow-block-hosts",
                bad_host,
            ])
            .output()
            .await
            .expect("run serve-mcp with bad host");
        assert!(
            !out.status.success(),
            "malformed --shadow-block-hosts `{bad_host}` must fail closed"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("invalid shadow host rule"),
            "expected invalid shadow host rule for `{bad_host}`, got: {stderr}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}
