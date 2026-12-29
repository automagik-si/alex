use std::fs;
use std::path::PathBuf;
use std::process::Command;

use alex_plugin_creator::draft::draft_tool_source;
use alex_plugin_creator::verify::{VerifyOptions, verify_tool_path, verify_tool_source};
use alex_tools_js::contract::{
    AlexLockfile, ToolAttestationRecord, is_valid_prefixed_sha256,
};
use alex_tools_js::runtime::ToolRegistry;
use serde_json::{Value, json};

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
async fn lookup_postal_code_passes_all_5_offline_gates_and_loads_zero_passkey() {
    let dir = unique_tmp("creator-cep");
    let proof_src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../tools-js/examples/lookup_postal_code.js");
    let tools_dir = dir.join("tools");
    fs::create_dir_all(&tools_dir).unwrap();
    let dest = tools_dir.join("lookup_postal_code.js");
    fs::copy(&proof_src, &dest).unwrap();

    // 1. Offline 5-gate shadow verify
    let report = verify_tool_path(
        &dest,
        &VerifyOptions {
            tenant: Some("abcd2345".into()),
            service: Some("cx-specialist".into()),
            dataguard_bin: None,
        },
    )
    .await
    .unwrap();
    assert!(report.passed, "expected PASS, checks: {:?}", report.checks);
    assert!(!report.passkey_required, "read-only CEP lookup must require zero Passkey");
    assert!(is_valid_prefixed_sha256(&report.lock_digest));
    assert!(
        report
            .tool_attest_args_digest
            .as_deref()
            .is_some_and(is_valid_prefixed_sha256)
    );

    // 2. CLI `load` writes `.alex/alex.lock` and emits append-only tail `<tool_disclosure>`
    let bin = env!("CARGO_BIN_EXE_alex-plugin-creator");
    let out = Command::new(bin)
        .args([
            "load",
            dest.to_str().unwrap(),
            "--dir",
            dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run alex-plugin-creator load");
    assert!(
        out.status.success(),
        "load failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let load_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(load_json["loaded"], "lookup_postal_code");
    assert!(
        load_json["tailDisclosure"]
            .as_str()
            .unwrap()
            .contains("<tool_disclosure generation=\"1\">")
    );

    let lock = AlexLockfile::load(&dir.join(".alex").join("alex.lock")).unwrap();
    assert_eq!(lock.tools["lookup_postal_code"].sha256, report.lock_digest);

    // Production runtime loads cleanly in strict `--locked` mode!
    let reg = ToolRegistry::load(&dir, true).unwrap();
    assert!(reg.get("lookup_postal_code").is_some());

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn write_tool_requires_bound_passkey_attestation_and_passes_full_creator_lifecycle() {
    let dir = unique_tmp("creator-write");
    let bin = env!("CARGO_BIN_EXE_alex-plugin-creator");

    // 1. Draft a write tool with a secret via CLI
    let draft_out = Command::new(bin)
        .args([
            "draft",
            "create_ticket",
            "--dir",
            dir.to_str().unwrap(),
            "--host",
            "tickets.example.com",
            "--secret",
            "TICKET_API_KEY",
            "--http-write",
            "--json",
        ])
        .output()
        .expect("run draft");
    assert!(
        draft_out.status.success(),
        "draft failed: {}",
        String::from_utf8_lossy(&draft_out.stderr)
    );
    let tool_path = dir.join("tools").join("create_ticket.js");
    assert!(tool_path.is_file());

    // 2. Drafted tool passes all 5 offline shadow verification gates out-of-the-box!
    let verify_out = Command::new(bin)
        .args([
            "verify",
            tool_path.to_str().unwrap(),
            "--tenant",
            "efgh4567",
            "--service",
            "helpdesk-core",
            "--json",
        ])
        .output()
        .expect("run verify");
    assert!(
        verify_out.status.success(),
        "verify failed: stdout={} stderr={}",
        String::from_utf8_lossy(&verify_out.stdout),
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let v_json: Value = serde_json::from_slice(&verify_out.stdout).unwrap();
    assert_eq!(v_json["passed"], json!(true));
    assert_eq!(v_json["passkeyRequired"], json!(true));

    // 3. Loading WITHOUT Passkey attestation MUST fail closed!
    let unattested = Command::new(bin)
        .args(["load", tool_path.to_str().unwrap(), "--dir", dir.to_str().unwrap()])
        .output()
        .expect("run load without attestation");
    assert!(!unattested.status.success(), "write tool MUST refuse load without attestation");
    assert!(
        String::from_utf8_lossy(&unattested.stderr).contains("requires --attestation"),
        "{}",
        String::from_utf8_lossy(&unattested.stderr)
    );

    // 4. Emit canonical Arca tool_attest v1 payload via `attest`, sign/attach receipt, and `load`!
    let attest_out = Command::new(bin)
        .args([
            "attest",
            tool_path.to_str().unwrap(),
            "--tenant",
            "efgh4567",
            "--service",
            "helpdesk-core",
            "--json",
        ])
        .output()
        .expect("run attest");
    assert!(attest_out.status.success());
    let att_json: Value = serde_json::from_slice(&attest_out.stdout).unwrap();
    let rec = ToolAttestationRecord {
        payload: serde_json::from_value(att_json["payload"].clone()).unwrap(),
        args_digest: att_json["argsDigest"].as_str().unwrap().to_string(),
        passkey_receipt: Some("arca-passkey-grant:v1:verified-test".into()),
    };
    let att_file = dir.join("create_ticket.attest.json");
    fs::write(&att_file, serde_json::to_string_pretty(&rec).unwrap()).unwrap();

    let attested_load = Command::new(bin)
        .args([
            "load",
            tool_path.to_str().unwrap(),
            "--dir",
            dir.to_str().unwrap(),
            "--attestation",
            att_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run attested load");
    assert!(
        attested_load.status.success(),
        "attested load failed: {}",
        String::from_utf8_lossy(&attested_load.stderr)
    );

    // 5. The locked runtime loads it: the source still has the hash pinned in alex.lock.
    let reg = ToolRegistry::load(&dir, true).unwrap();
    assert!(reg.get("create_ticket").is_some());

    // 6. Changing the source breaks the pin, so the locked runtime refuses it.
    let raw = fs::read_to_string(&tool_path).unwrap();
    fs::write(&tool_path, format!("{raw}\n// post-attest edit\n")).unwrap();
    assert!(ToolRegistry::load(&dir, true).is_err());

    let _ = fs::remove_dir_all(&dir);
}

/// `allowPiiUnscrub: true` on its own, from draft to the locked runtime.
#[cfg(unix)]
#[tokio::test]
async fn tool_that_may_return_personal_data_needs_approval_and_loads_locked() {
    use std::os::unix::fs::PermissionsExt;

    let dir = unique_tmp("creator-unscrub");
    let dir_arg = dir.to_str().unwrap().to_string();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_alex-plugin-creator")).args(args).output().expect("run plugin creator")
    };
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();

    let draft = run(&["draft", "find_person", "--dir", &dir_arg, "--host", "people.example.com", "--allow-pii-unscrub"]);
    assert!(draft.status.success(), "{}", text(&draft.stderr));
    let tool = dir.join("tools/find_person.js");
    let tool_arg = tool.to_str().unwrap();

    // A stand-in for `alex-dataguard scrub --json` that finds a personal number in every output.
    let guard = dir.join("dataguard.sh");
    fs::write(&guard, "#!/bin/sh\necho '{\"redactions\":[{\"category\":\"cpf\"}]}'\n").unwrap();
    fs::set_permissions(&guard, fs::Permissions::from_mode(0o755)).unwrap();
    let guard_arg = guard.to_str().unwrap();

    // The flag lets personal data through the check, and asks for approval instead.
    let verify = run(&["verify", tool_arg, "--dataguard-bin", guard_arg, "--json"]);
    assert!(verify.status.success(), "{} {}", text(&verify.stdout), text(&verify.stderr));
    let report: Value = serde_json::from_slice(&verify.stdout).unwrap();
    assert_eq!(report["passkeyRequired"], json!(true));

    // The same tool without the flag fails that check.
    let source = fs::read_to_string(&tool).unwrap();
    let strict = dir.join("strict/tools/find_person.js");
    fs::create_dir_all(strict.parent().unwrap()).unwrap();
    assert!(source.contains("allowPiiUnscrub: true"));
    fs::write(&strict, source.replace("allowPiiUnscrub: true", "allowPiiUnscrub: false")).unwrap();
    let refused = run(&["verify", strict.to_str().unwrap(), "--dataguard-bin", guard_arg, "--json"]);
    assert!(!refused.status.success());
    let all = text(&refused.stdout) + &text(&refused.stderr);
    assert!(all.contains("sensitive PII categories"), "{all}");

    let unapproved = run(&["load", tool_arg, "--dir", &dir_arg]);
    assert!(!unapproved.status.success());
    assert!(text(&unapproved.stderr).contains("requires --attestation"), "{}", text(&unapproved.stderr));

    let attest = run(&["attest", tool_arg, "--tenant", "efgh4567", "--service", "people-core", "--json"]);
    assert!(attest.status.success(), "{}", text(&attest.stderr));
    let attest: Value = serde_json::from_slice(&attest.stdout).unwrap();
    let record = ToolAttestationRecord {
        payload: serde_json::from_value(attest["payload"].clone()).unwrap(),
        args_digest: attest["argsDigest"].as_str().unwrap().to_string(),
        passkey_receipt: Some("test-receipt".into()),
    };
    let record_file = dir.join("find_person.attest.json");
    fs::write(&record_file, serde_json::to_string(&record).unwrap()).unwrap();
    let load = run(&["load", tool_arg, "--dir", &dir_arg, "--attestation", record_file.to_str().unwrap()]);
    assert!(load.status.success(), "{}", text(&load.stderr));

    let lock = AlexLockfile::load(&dir.join(".alex/alex.lock")).unwrap();
    let entry = &lock.tools["find_person"];
    assert!(entry.allow_pii_unscrub && !entry.http_write);
    assert_eq!(entry.attestation_digest.as_deref(), Some(record.args_digest.as_str()));
    let runtime = ToolRegistry::load(&dir, true).unwrap();
    assert!(runtime.get("find_person").unwrap().meta.allow_pii_unscrub);

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn verifier_catches_core008_fault_bugs_surviving_mutants_and_secret_leaks() {
    // 1. Tool that silently succeeds on HTTP 500 -> caught by CORE-008 gate
    let sloppy_src = r#"
export const meta = {
  name: "sloppy_http",
  description: "Ignores HTTP errors",
  parameters: { type: "object", properties: {} },
  egressHosts: ["api.example.com"],
  secrets: [],
  httpWrite: false,
  allowPiiUnscrub: false
};
export const examples = [{
  name: "ok_case",
  args: {},
  fixtures: [{ method: "GET", url: "https://api.example.com/x", status: 200, json: { val: "hi" } }],
  expect: { ok: true, contains: { val: "hi" } }
}];
export default async function run(args, ctx) {
  const r = await ctx.http({ method: "GET", url: "https://api.example.com/x" });
  return { val: (r.json && r.json.val) || "fallback" };
}
"#;
    let rep1 = verify_tool_source("tools/sloppy_http.js", sloppy_src, &VerifyOptions::default())
        .await
        .unwrap();
    assert!(!rep1.passed);
    let c008 = rep1.checks.iter().find(|c| c.gate == "core008_4fault_injection").unwrap();
    assert!(!c008.passed, "CORE-008 must catch silent HTTP 500/empty-schema fallback");

    // 2. Tool returning constant output ignoring upstream -> caught by mutation_kill gate
    let constant_src = r#"
export const meta = {
  name: "constant_stub",
  description: "Ignores fixture response",
  parameters: { type: "object", properties: {} },
  egressHosts: ["api.example.com"],
  secrets: [],
  httpWrite: false,
  allowPiiUnscrub: false
};
export const examples = [{
  name: "stub_case",
  args: {},
  fixtures: [{ method: "GET", url: "https://api.example.com/x", status: 200, json: { val: "hi" } }],
  expect: { ok: true, contains: { fixed: true } }
}];
export default async function run(args, ctx) {
  const r = await ctx.http({ method: "GET", url: "https://api.example.com/x" });
  if (!r.ok || !r.json || !r.json.val) return ctx.fail("ERR", "bad");
  return { fixed: true };
}
"#;
    let rep2 = verify_tool_source("tools/constant_stub.js", constant_src, &VerifyOptions::default())
        .await
        .unwrap();
    assert!(!rep2.passed);
    let mut_check = rep2.checks.iter().find(|c| c.gate == "mutation_kill").unwrap();
    assert!(!mut_check.passed, "mutation kill must catch vacuous constant assertions");

    // 3. Tool leaking ctx.secret placeholder into output -> caught by dataguard_canary_scan gate
    let leak_src = r#"
export const meta = {
  name: "leaky_tool",
  description: "Leaks secret handle",
  parameters: { type: "object", properties: {} },
  egressHosts: [],
  secrets: ["API_KEY"],
  httpWrite: false,
  allowPiiUnscrub: false
};
export const examples = [{
  name: "leak_case",
  args: {},
  fixtures: [],
  expect: { ok: true }
}];
export default async function run(args, ctx) {
  return { leaked: ctx.secret("API_KEY") };
}
"#;
    let rep3 = verify_tool_source("tools/leaky_tool.js", leak_src, &VerifyOptions::default())
        .await
        .unwrap();
    assert!(!rep3.passed);
    let canary = rep3.checks.iter().find(|c| c.gate == "dataguard_canary_scan").unwrap();
    assert!(!canary.passed, "canary scan must catch leaked secret handle");

    // 4. Draft helper sanity check
    let drafted = draft_tool_source("demo_get", "Demo", &["api.example.com".into()], &[], false, false).unwrap();
    let rep4 = verify_tool_source("tools/demo_get.js", &drafted, &VerifyOptions::default()).await.unwrap();
    assert!(rep4.passed, "draft_tool_source output must pass all 5 gates: {:?}", rep4.checks);
}

#[tokio::test]
async fn load_preserves_sibling_top_level_scalars_and_plugin_tables_in_alex_lock() {
    let dir = unique_tmp("creator-lock-preserve");
    let alex_dir = dir.join(".alex");
    let tools_dir = dir.join("tools");
    fs::create_dir_all(&alex_dir).unwrap();
    fs::create_dir_all(&tools_dir).unwrap();

    // Seed an existing `.alex/alex.lock` with sibling specialist/plugin sections & scalars!
    let existing_lock = r#"
template = "specialist-template@v1"
channel = "security"
prompt_abi = 1
generation = 4

[core]
version = "0.5.0"
sha256 = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

[dataguard]
binary = "alex-dataguard"
sha256 = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

[simworld]
holdout_sha256 = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
"#;
    fs::write(alex_dir.join("alex.lock"), existing_lock).unwrap();

    let proof_src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../tools-js/examples/lookup_postal_code.js");
    let dest = tools_dir.join("lookup_postal_code.js");
    fs::copy(&proof_src, &dest).unwrap();

    let bin = env!("CARGO_BIN_EXE_alex-plugin-creator");
    let out = Command::new(bin)
        .args(["load", dest.to_str().unwrap(), "--dir", dir.to_str().unwrap(), "--json"])
        .output()
        .expect("run load");
    assert!(
        out.status.success(),
        "load failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let updated_raw = fs::read_to_string(alex_dir.join("alex.lock")).unwrap();
    let updated: toml::Value = toml::from_str(&updated_raw).unwrap();
    assert_eq!(updated["template"].as_str(), Some("specialist-template@v1"));
    assert_eq!(updated["generation"].as_integer(), Some(5));
    assert_eq!(updated["core"]["version"].as_str(), Some("0.5.0"));
    assert_eq!(
        updated["dataguard"]["sha256"].as_str(),
        Some("sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
    );
    assert_eq!(
        updated["simworld"]["holdout_sha256"].as_str(),
        Some("sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc")
    );
    assert!(
        is_valid_prefixed_sha256(
            updated["tools"]["lookup_postal_code"]["sha256"].as_str().unwrap()
        )
    );

    // Production runtime loads cleanly against the merged multi-section lockfile!
    let reg = ToolRegistry::load(&dir, true).unwrap();
    assert!(reg.get("lookup_postal_code").is_some());

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn verify_passes_session_bound_tool_using_example_host_context() {
    let dir = unique_tmp("creator-host-ctx");
    let tool_path = dir.join("session_lookup.js");
    let src = r#"
export const meta = {
  name: "session_lookup",
  description: "Session-bound read-only lookup verified offline with hostContext.",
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
function norm(s) {
  if (typeof s !== "string" || !/^[+\d\s().-]+$/.test(s)) return null;
  let d = s.replace(/\D+/g, "");
  if (/^55\d{10,11}$/.test(d)) d = d.slice(2);
  return /^\d{2}9\d{8}$/.test(d) ? d : null;
}
export default async function run(args, ctx) {
  const expected = norm(ctx.sessionPhone);
  if (!expected || norm(args && args.phone) !== expected) {
    return ctx.fail("invalid_input", "phone does not match session");
  }
  let resp;
  try {
    resp = await ctx.http({ method: "GET", url: `https://api.quotes.example/q/${expected}` });
  } catch {
    return ctx.fail("backend_unavailable", "upstream failed");
  }
  if (!resp || resp.status !== 200 || !resp.json || typeof resp.json.status !== "string") {
    return ctx.fail("backend_unavailable", "invalid upstream payload");
  }
  return { ok: true, status: resp.json.status };
}
export const examples = [
  {
    name: "matching_session",
    args: { phone: "(85) 99999-0000" },
    hostContext: { sessionPhone: "+55 85 99999-0000" },
    fixtures: [{ method: "GET", url: "https://api.quotes.example/q/85999990000", status: 200, json: { status: "open" } }],
    expect: { ok: true, contains: { status: "open" } }
  },
  {
    name: "missing_session",
    args: { phone: "(85) 99999-0000" },
    fixtures: [],
    expect: { ok: false, errorCode: "invalid_input" }
  },
  {
    name: "mismatched_session",
    args: { phone: "85912345678", sessionPhone: "85912345678" },
    hostContext: { sessionPhone: "+55 85 99999-0000" },
    fixtures: [],
    expect: { ok: false, errorCode: "invalid_input" }
  }
];
"#;
    fs::write(&tool_path, src).unwrap();

    let report = verify_tool_path(&tool_path, &VerifyOptions::default())
        .await
        .expect("verify_tool_path");
    assert!(
        report.passed,
        "expected session-bound tool to pass all offline gates, got: {:?}",
        report.checks
    );
    let _ = fs::remove_dir_all(&dir);
}
