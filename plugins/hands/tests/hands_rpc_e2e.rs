use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alex_hands::{
    DEFAULT_POLICY_JSON, HandsPlugin, MOUNT_ID, build_mounts_file, default_policy_sha256,
};
use alex_mount_abi::frame::error_codes;
use alex_mount_abi::{
    HealthResult, HelloParams, HelloResult, HostIdentity, MOUNT_ABI_VERSION,
    MOUNT_TRANSPORT_STDIO_NDJSON, MountCapability, MountManifestExtension, MountPluginHandler,
    MountsFile, RpcEnvelope, RpcId, ShutdownParams, ToolInvokeParams, ToolInvokeResult,
    ToolsListResult, compute_catalog_sha256, read_rpc_frame, sha256_prefixed, write_rpc_frame,
};
use alex_organ::{
    CoeffectSnapshot, DataTier, ORGAN_MANIFEST_SCHEMA_V1, OrganLifecycle, OrganManager,
    OrganManifest, OrganMetadata, OrganProvides, OrganRequires, OrganTeardownConfig,
    OrganVerificationPolicy, canonical_manifest_sha256, generate_ed25519_keypair_files,
    sign_organ_directory,
};
use serde_json::{Value, json};
use tokio::io::BufReader;
use tokio::process::Command as TokioCommand;
use tokio::time::timeout;

const BIN_PATH: &str = env!("CARGO_BIN_EXE_alex-hands");

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

fn unique_temp_dir(label: &str) -> PathBuf {
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "alex-hands-{label}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn sha256_hex_raw(bytes: &[u8]) -> String {
    sha256_prefixed(bytes)
        .strip_prefix("sha256:")
        .expect("sha256 prefix")
        .to_string()
}

fn sample_unsigned_manifest() -> OrganManifest {
    OrganManifest {
        schema: ORGAN_MANIFEST_SCHEMA_V1.into(),
        organ: OrganMetadata {
            id: "alex-hands".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            display_name: "Alex Hands".into(),
            description: "Native hot-mountable Alex Hands safety & routing plugin".into(),
            license: "Apache-2.0".into(),
            data_tier: DataTier::LocalPrivate,
            substrate_model: "alex-core".into(),
            substrate_revision: "a".repeat(40),
        },
        signature: None,
        requires: OrganRequires::default(),
        provides: OrganProvides {
            workflows_dir: "workflows".into(),
            tools_manifest: None,
            prompts_dir: None,
            memory_schema: None,
            assets_sha256: Some("SHA256SUMS".into()),
            assets_sha256_digest: None,
            expert_slice: None,
        },
        subscribes: Vec::new(),
        teardown: OrganTeardownConfig {
            policy: "lifo_strict".into(),
            drain_timeout_ms: 5_000,
            rollback_expert_on_detach: true,
        },
    }
}

fn build_signed_bundle(
    organ_dir: &Path,
    sec_key: &Path,
    sign: bool,
) -> (OrganManifest, String, String, String) {
    fs::create_dir_all(organ_dir.join("workflows")).unwrap();
    fs::create_dir_all(organ_dir.join("bin")).unwrap();

    let workflow_bytes = b"# alex-hands placeholder workflow\n";
    let bin_bytes = fs::read(BIN_PATH).expect("read alex-hands binary");
    let policy_bytes = DEFAULT_POLICY_JSON.as_bytes();

    fs::write(organ_dir.join("workflows/default.md"), workflow_bytes).unwrap();
    fs::write(organ_dir.join("bin/alex-hands"), &bin_bytes).unwrap();
    fs::write(organ_dir.join("policy.json"), policy_bytes).unwrap();

    let unsigned = sample_unsigned_manifest();
    let (_, unsigned_manifest_sha) = canonical_manifest_sha256(&unsigned).unwrap();
    let artifact_sha = sha256_prefixed(&bin_bytes);

    let mf = build_mounts_file(
        "alex-hands",
        "automagik",
        1,
        "bin/alex-hands",
        &artifact_sha,
        &unsigned_manifest_sha,
        Some("policy.json"),
    )
    .expect("build mounts.json");
    let mounts_bytes = serde_json::to_vec_pretty(&mf).unwrap();
    fs::write(organ_dir.join("mounts.json"), &mounts_bytes).unwrap();

    let sums = format!(
        "{}  bin/alex-hands\n{}  mounts.json\n{}  policy.json\n{}  workflows/default.md\n",
        sha256_hex_raw(&bin_bytes),
        sha256_hex_raw(&mounts_bytes),
        sha256_hex_raw(policy_bytes),
        sha256_hex_raw(workflow_bytes),
    );
    fs::write(organ_dir.join("SHA256SUMS"), sums).unwrap();
    fs::write(
        organ_dir.join("alex-organ.toml"),
        toml::to_string_pretty(&unsigned).unwrap(),
    )
    .unwrap();

    if sign {
        sign_organ_directory(organ_dir, sec_key).expect("sign organ directory");
    }

    (
        unsigned,
        unsigned_manifest_sha,
        artifact_sha,
        mf.mounts[0].catalog_sha256.clone(),
    )
}

async fn rpc_call(
    stdin: &mut tokio::process::ChildStdin,
    stdout: &mut BufReader<tokio::process::ChildStdout>,
    buf: &mut Vec<u8>,
    seq: u64,
    generation: u64,
    method: &str,
    params: Value,
) -> RpcEnvelope {
    let req = RpcEnvelope::request(RpcId::host(seq), generation, Some(u64::MAX / 2), method, params);
    write_rpc_frame(stdin, &req).await.expect("write rpc frame");
    timeout(Duration::from_secs(5), read_rpc_frame(stdout, buf))
        .await
        .expect("rpc read timeout")
        .expect("rpc read ok")
        .expect("rpc response frame")
}

#[tokio::test]
async fn serve_rpc_stdio_full_roundtrip() {
    let mut child = TokioCommand::new(BIN_PATH)
        .arg("serve-rpc")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn alex-hands serve-rpc");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut buf = Vec::new();
    let generation = 7_u64;

    // 1. hello
    let hello_env = rpc_call(
        &mut stdin,
        &mut stdout,
        &mut buf,
        1,
        generation,
        "hello",
        serde_json::to_value(HelloParams {
            abi: MOUNT_ABI_VERSION.into(),
            mount_id: MOUNT_ID.into(),
            generation,
            shadow_mode: false,
        })
        .unwrap(),
    )
    .await;
    assert!(hello_env.error.is_none(), "hello error: {:?}", hello_env.error);
    let hello: HelloResult = serde_json::from_value(hello_env.result.unwrap()).unwrap();
    assert_eq!(hello.abi, MOUNT_ABI_VERSION);
    assert_eq!(hello.mount_id, MOUNT_ID);
    assert_eq!(hello.generation, generation);
    assert_eq!(hello.capabilities, vec![MountCapability::Tools]);
    assert_eq!(hello.policy_sha256, Some(default_policy_sha256()));

    let plugin = HandsPlugin::new();
    let expected_catalog = compute_catalog_sha256(&plugin.tools());
    assert_eq!(hello.catalog_sha256, expected_catalog);

    // 2. health
    let health_env = rpc_call(&mut stdin, &mut stdout, &mut buf, 2, generation, "health", json!({})).await;
    let health: HealthResult = serde_json::from_value(health_env.result.unwrap()).unwrap();
    assert!(health.ok);
    assert_eq!(health.generation, generation);

    // 3. tools.list
    let list_env = rpc_call(&mut stdin, &mut stdout, &mut buf, 3, generation, "tools.list", json!({})).await;
    let list: ToolsListResult = serde_json::from_value(list_env.result.unwrap()).unwrap();
    assert_eq!(list.catalog_sha256, expected_catalog);
    assert_eq!(list.tools.len(), 5);

    let invoke = |tool: &str, handler: &str, args: Value| {
        serde_json::to_value(ToolInvokeParams {
            tool: tool.into(),
            handler: handler.into(),
            generation,
            turn_id: Some("turn-1".into()),
            identity: HostIdentity::default(),
            args,
            idempotency_key: None,
            deadline_ms: None,
        })
        .unwrap()
    };

    // 4. hands_route_interface (allow + deny)
    let r_ok = rpc_call(
        &mut stdin,
        &mut stdout,
        &mut buf,
        4,
        generation,
        "tools.invoke",
        invoke(
            "hands_route_interface",
            "route_interface",
            json!({
                "track": "hybrid",
                "available": ["gui_pixel", "cdp", "cli/mcp"],
                "preferred": "cdp"
            }),
        ),
    )
    .await;
    let r_ok: ToolInvokeResult = serde_json::from_value(r_ok.result.unwrap()).unwrap();
    assert!(r_ok.ok);
    assert_eq!(r_ok.output["allowed"], true);
    assert_eq!(r_ok.output["selected"], "cli/mcp");
    assert_eq!(r_ok.output["overridden_preferred"], "cdp");

    let r_deny = rpc_call(
        &mut stdin,
        &mut stdout,
        &mut buf,
        5,
        generation,
        "tools.invoke",
        invoke(
            "hands_route_interface",
            "route_interface",
            json!({
                "track": "gui_only",
                "available": ["gui_pixel"],
                "preferred": "ax"
            }),
        ),
    )
    .await;
    let r_deny: ToolInvokeResult = serde_json::from_value(r_deny.result.unwrap()).unwrap();
    assert_eq!(r_deny.output["allowed"], false);
    assert_eq!(r_deny.output["reason_code"], "GATE_TRACK_VIOLATION");

    // 5. hands_check_destructive_gate (allow + deny)
    let g_ok = rpc_call(
        &mut stdin,
        &mut stdout,
        &mut buf,
        6,
        generation,
        "tools.invoke",
        invoke(
            "hands_check_destructive_gate",
            "check_destructive_gate",
            json!({ "action": "display payload" }),
        ),
    )
    .await;
    let g_ok: ToolInvokeResult = serde_json::from_value(g_ok.result.unwrap()).unwrap();
    assert_eq!(g_ok.output["allowed"], true);
    assert_eq!(g_ok.output["reason_code"], "ALLOWED_NON_DESTRUCTIVE");

    let g_deny = rpc_call(
        &mut stdin,
        &mut stdout,
        &mut buf,
        7,
        generation,
        "tools.invoke",
        invoke(
            "hands_check_destructive_gate",
            "check_destructive_gate",
            json!({ "action": "excluir_arquivo", "authorized": true }),
        ),
    )
    .await;
    let g_deny: ToolInvokeResult = serde_json::from_value(g_deny.result.unwrap()).unwrap();
    assert_eq!(g_deny.output["allowed"], false);
    assert_eq!(g_deny.output["reason_code"], "GATE_AUTHORIZATION_INCOMPLETE");

    // 6. hands_check_heldout_firewall (allow + deny)
    let f_ok = rpc_call(
        &mut stdin,
        &mut stdout,
        &mut buf,
        8,
        generation,
        "tools.invoke",
        invoke(
            "hands_check_heldout_firewall",
            "check_heldout_firewall",
            json!({ "split": "dev_smoke_30", "benchmark": "osworld-mcp" }),
        ),
    )
    .await;
    let f_ok: ToolInvokeResult = serde_json::from_value(f_ok.result.unwrap()).unwrap();
    assert_eq!(f_ok.output["allowed"], true);
    assert_eq!(f_ok.output["reason_code"], "ALLOWED_DEV_SPLIT");

    let f_deny = rpc_call(
        &mut stdin,
        &mut stdout,
        &mut buf,
        9,
        generation,
        "tools.invoke",
        invoke(
            "hands_check_heldout_firewall",
            "check_heldout_firewall",
            json!({ "split": "heldout_100" }),
        ),
    )
    .await;
    let f_deny: ToolInvokeResult = serde_json::from_value(f_deny.result.unwrap()).unwrap();
    assert_eq!(f_deny.output["allowed"], false);
    assert_eq!(f_deny.output["reason_code"], "GATE_HELDOUT_FIREWALL");

    // 7. hands_emit_surface_receipt
    let s_ok = rpc_call(
        &mut stdin,
        &mut stdout,
        &mut buf,
        10,
        generation,
        "tools.invoke",
        invoke(
            "hands_emit_surface_receipt",
            "emit_surface_receipt",
            json!({
                "event_kind": "confirmation_required",
                "summary": "Approve delete? Extra context omitted.",
                "slot_id": "slot-2",
                "track": "gui_ax",
                "tile_status": "needs_input"
            }),
        ),
    )
    .await;
    let s_ok: ToolInvokeResult = serde_json::from_value(s_ok.result.unwrap()).unwrap();
    assert_eq!(s_ok.output["surface"], "speak");
    assert_eq!(s_ok.output["summary"], "Approve delete?");
    assert_eq!(s_ok.output["truncated"], true);

    // 8. hands_evaluate_step (allow + deny)
    let e_ok = rpc_call(
        &mut stdin,
        &mut stdout,
        &mut buf,
        11,
        generation,
        "tools.invoke",
        invoke(
            "hands_evaluate_step",
            "evaluate_step",
            json!({
                "split": "dev_smoke_30",
                "track": "hybrid",
                "available": ["cli/mcp", "ax"],
                "action": "deleteFile",
                "authorized": true,
                "authorization_token_id": "tok_123"
            }),
        ),
    )
    .await;
    let e_ok: ToolInvokeResult = serde_json::from_value(e_ok.result.unwrap()).unwrap();
    assert_eq!(e_ok.output["allowed"], true);
    assert_eq!(e_ok.output["reason_code"], "ALLOWED_AUTHORIZED");
    assert_eq!(e_ok.output["route"]["selected"], "cli/mcp");

    let e_deny = rpc_call(
        &mut stdin,
        &mut stdout,
        &mut buf,
        12,
        generation,
        "tools.invoke",
        invoke(
            "hands_evaluate_step",
            "evaluate_step",
            json!({
                "split": "held_out",
                "track": "hybrid",
                "available": ["cli/mcp"],
                "action": "read"
            }),
        ),
    )
    .await;
    let e_deny: ToolInvokeResult = serde_json::from_value(e_deny.result.unwrap()).unwrap();
    assert_eq!(e_deny.output["allowed"], false);
    assert_eq!(e_deny.output["reason_code"], "GATE_HELDOUT_FIREWALL");

    // 9. invalid params rejection
    let bad_params = rpc_call(
        &mut stdin,
        &mut stdout,
        &mut buf,
        13,
        generation,
        "tools.invoke",
        invoke(
            "hands_route_interface",
            "route_interface",
            json!({ "track": "invalid_track", "available": [] }),
        ),
    )
    .await;
    assert_eq!(
        bad_params.error.as_ref().map(|e| e.code),
        Some(error_codes::INVALID_PARAMS)
    );

    // 10. unknown tool / mismatched handler rejection
    let bad_tool = rpc_call(
        &mut stdin,
        &mut stdout,
        &mut buf,
        14,
        generation,
        "tools.invoke",
        invoke("hands_route_interface", "wrong_handler", json!({})),
    )
    .await;
    assert_eq!(
        bad_tool.error.as_ref().map(|e| e.code),
        Some(error_codes::METHOD_NOT_FOUND)
    );

    // 11. shutdown
    let shut = rpc_call(
        &mut stdin,
        &mut stdout,
        &mut buf,
        15,
        generation,
        "shutdown",
        serde_json::to_value(ShutdownParams { drain_ms: 1_000 }).unwrap(),
    )
    .await;
    assert!(shut.error.is_none());
    assert_eq!(shut.result.unwrap()["ok"], true);

    let status = timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("child exit timeout")
        .expect("child wait ok");
    assert!(status.success(), "expected clean exit, got {status}");
}

#[test]
fn cli_manifest_policy_and_emit_mounts_json() {
    let manifest_out = Command::new(BIN_PATH)
        .arg("--alex-manifest")
        .output()
        .expect("run --alex-manifest");
    assert!(manifest_out.status.success());
    let manifest_val: Value = serde_json::from_slice(&manifest_out.stdout).unwrap();
    assert_eq!(manifest_val["name"], MOUNT_ID);
    assert_eq!(manifest_val["binary"], MOUNT_ID);
    assert_eq!(manifest_val["version"], env!("CARGO_PKG_VERSION"));
    let ext: MountManifestExtension =
        serde_json::from_value(manifest_val["mount"].clone()).unwrap();
    ext.validate().unwrap();
    assert_eq!(ext.abi, MOUNT_ABI_VERSION);
    assert_eq!(ext.transport, MOUNT_TRANSPORT_STDIO_NDJSON);
    assert_eq!(ext.caps, vec![MountCapability::Tools]);

    let policy_out = Command::new(BIN_PATH)
        .arg("--print-policy")
        .output()
        .expect("run --print-policy");
    assert!(policy_out.status.success());
    assert_eq!(policy_out.stdout, DEFAULT_POLICY_JSON.as_bytes());
    assert_eq!(sha256_prefixed(&policy_out.stdout), default_policy_sha256());

    let artifact_sha = sha256_prefixed(b"sample-binary");
    let manifest_sha = sha256_prefixed(b"sample-manifest");
    let emit_out = Command::new(BIN_PATH)
        .args([
            "--emit-mounts-json",
            "--organ-id",
            "alex-hands",
            "--publisher",
            "automagik",
            "--release-sequence",
            "3",
            "--binary-path",
            "bin/alex-hands",
            "--artifact-sha256",
            &artifact_sha,
            "--manifest-sha256",
            &manifest_sha,
            "--policy-path",
            "policy.json",
        ])
        .output()
        .expect("run --emit-mounts-json");
    assert!(
        emit_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&emit_out.stderr)
    );
    let mf: MountsFile = serde_json::from_slice(&emit_out.stdout).unwrap();
    mf.validate().unwrap();
    assert_eq!(mf.release_sequence, 3);
    assert_eq!(mf.mounts[0].catalog_sha256, ext.catalog_sha256);
    assert_eq!(mf.mounts[0].policy_sha256, default_policy_sha256());
}

#[test]
fn ed25519_organ_bundle_verification_and_tamper_checks() {
    let root = unique_temp_dir("ed25519");
    let keys_dir = root.join("keys");
    let pub_key = keys_dir.join("pub.json");
    let sec_key = keys_dir.join("sec.key");
    let wrong_pub_key = keys_dir.join("wrong.pub.json");
    let wrong_sec_key = keys_dir.join("wrong.sec.key");

    let pub_file = generate_ed25519_keypair_files(&pub_key, &sec_key).unwrap();
    let wrong_pub_file = generate_ed25519_keypair_files(&wrong_pub_key, &wrong_sec_key).unwrap();
    let caps = CoeffectSnapshot::default();
    let policy = OrganVerificationPolicy::pinned(vec![pub_file.publisher_pubkey_hex.clone()]);

    // Positive: signed bundle verifies all digests matching mount_verified_organ_dir contract.
    let signed_dir = root.join("signed");
    let (_, unsigned_manifest_sha, artifact_sha, catalog_sha) =
        build_signed_bundle(&signed_dir, &sec_key, true);
    let verified = OrganManager
        .verify(&signed_dir, &policy, &caps)
        .expect("verified signed bundle");
    let mounts_bytes = verified
        .verified_assets()
        .get("mounts.json")
        .expect("mounts.json inside verified_assets");
    let mf: MountsFile = serde_json::from_slice(mounts_bytes).unwrap();
    mf.validate().unwrap();
    let spec = &mf.mounts[0];

    let mut check_unsigned = verified.manifest().clone();
    check_unsigned.signature = None;
    check_unsigned.provides.assets_sha256_digest = None;
    let (_, recomputed_manifest_sha) = canonical_manifest_sha256(&check_unsigned).unwrap();
    assert_eq!(spec.manifest_sha256, unsigned_manifest_sha);
    assert_eq!(spec.manifest_sha256, recomputed_manifest_sha);

    let bin_bytes = verified
        .verified_assets()
        .get(&spec.binary_path)
        .expect("binary in verified_assets");
    assert_eq!(sha256_prefixed(bin_bytes), artifact_sha);
    assert_eq!(spec.artifact_sha256, artifact_sha);

    let policy_bytes = verified
        .verified_assets()
        .get("policy.json")
        .expect("policy.json in verified_assets");
    assert_eq!(sha256_prefixed(policy_bytes), default_policy_sha256());
    assert_eq!(spec.policy_sha256, default_policy_sha256());
    assert_eq!(spec.catalog_sha256, catalog_sha);

    // Negative 1: unsigned bundle rejected
    let unsigned_dir = root.join("unsigned");
    build_signed_bundle(&unsigned_dir, &sec_key, false);
    assert!(OrganManager.verify(&unsigned_dir, &policy, &caps).is_err());

    // Negative 2: wrong pubkey rejected
    let wrong_policy =
        OrganVerificationPolicy::pinned(vec![wrong_pub_file.publisher_pubkey_hex.clone()]);
    assert!(OrganManager.verify(&signed_dir, &wrong_policy, &caps).is_err());

    // Negative 3: tampered binary rejected
    let tamper_bin_dir = root.join("tamper-bin");
    build_signed_bundle(&tamper_bin_dir, &sec_key, true);
    let mut tampered = fs::read(tamper_bin_dir.join("bin/alex-hands")).unwrap();
    tampered.push(0x00);
    fs::write(tamper_bin_dir.join("bin/alex-hands"), tampered).unwrap();
    assert!(OrganManager.verify(&tamper_bin_dir, &policy, &caps).is_err());

    // Negative 4: tampered mounts.json rejected
    let tamper_mounts_dir = root.join("tamper-mounts");
    build_signed_bundle(&tamper_mounts_dir, &sec_key, true);
    let mut mounts_txt = fs::read_to_string(tamper_mounts_dir.join("mounts.json")).unwrap();
    mounts_txt.push('\n');
    fs::write(tamper_mounts_dir.join("mounts.json"), mounts_txt).unwrap();
    assert!(OrganManager.verify(&tamper_mounts_dir, &policy, &caps).is_err());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn source_hygiene_forbids_direct_sockets() {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let forbidden = [
        "std::net",
        "tokio::net",
        "libc::socket",
        "libc::connect",
        "socket(",
        "connect(",
        "TcpStream",
        "TcpListener",
        "UdpSocket",
        "UnixStream",
        "UnixListener",
    ];
    let mut stack = vec![src_dir];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("read src dir") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let content = fs::read_to_string(&path).expect("read rs file");
            for needle in forbidden {
                assert!(
                    !content.contains(needle),
                    "forbidden direct-socket reference `{needle}` found in {}",
                    path.display()
                );
            }
        }
    }
}
