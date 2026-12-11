//! Real-filesystem & CLI end-to-end tests for External Organ Attachment
//! (`alex.organ.manifest.v1`, Spatial Coeffects, Transactional LIFO Temporal Inverse).

use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;

use alex_organ::{
    CoeffectSnapshot, DataTier, ExpertSliceSpec, ORGAN_MANIFEST_SCHEMA_V1, OrganHost,
    OrganLifecycle, OrganManager, OrganManifest, OrganMetadata, OrganProvides, OrganRequires,
    OrganState, OrganSubscription, OrganTeardownConfig, OrganVerificationPolicy, RouteMode,
    generate_ed25519_keypair_files, sign_organ_manifest,
};
use anyhow::{Result, bail};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    let dig = h.finalize();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for b in dig {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn build_fixture_organ(dir: &Path, with_expert: bool) -> OrganManifest {
    let _ = fs::remove_dir_all(dir);
    fs::create_dir_all(dir.join(".alex/workflows")).unwrap();
    fs::create_dir_all(dir.join(".alex/prompts")).unwrap();
    fs::create_dir_all(dir.join(".alex/tools")).unwrap();
    fs::create_dir_all(dir.join(".alex/memory")).unwrap();
    fs::create_dir_all(dir.join(".alex/expert/release")).unwrap();

    let wf_bytes = b"export default function run() { return { ok: true }; }\n";
    let tools_bytes = br#"{"tools":[]}"#;
    let mem_bytes = br#"{"schema":"memory.telescope.v1"}"#;
    let anchor_bytes = br#"{"channel":"stable","highest_seq":1}"#;

    fs::write(dir.join(".alex/workflows/lookup.js"), wf_bytes).unwrap();
    fs::write(dir.join(".alex/tools/manifest.json"), tools_bytes).unwrap();
    fs::write(dir.join(".alex/memory/schema.json"), mem_bytes).unwrap();
    fs::write(dir.join(".alex/expert/anchor.json"), anchor_bytes).unwrap();

    let sums = format!(
        "{}  .alex/workflows/lookup.js\n{}  .alex/tools/manifest.json\n",
        sha256_hex(wf_bytes),
        sha256_hex(tools_bytes),
    );
    fs::write(dir.join("SHA256SUMS"), sums).unwrap();

    let manifest = OrganManifest {
        schema: ORGAN_MANIFEST_SCHEMA_V1.into(),
        organ: OrganMetadata {
            id: "demo-domain-organ".into(),
            version: "0.1.0".into(),
            display_name: "Demo Domain Organ".into(),
            description: "Customer-neutral fixture organ for RFC 0006 tests".into(),
            license: "Apache-2.0".into(),
            data_tier: DataTier::LocalPrivate,
            substrate_model: "RadixArk/Qwen4-35B-A3B-NVFP4".into(),
            substrate_revision: "b5e5f103d0413640b83981af5b9cb932fd0e6d53".into(),
        },
        signature: None,
        requires: OrganRequires {
            capabilities: vec!["router.fractal.v1".into(), "workflow.quickjs.v1".into()],
            optional_capabilities: vec![
                "voice.audio_gate.v1".into(),
                "expert.qwen4_moe.nvfp4.v1".into(),
            ],
        },
        provides: OrganProvides {
            workflows_dir: ".alex/workflows".into(),
            tools_manifest: Some(".alex/tools/manifest.json".into()),
            prompts_dir: Some(".alex/prompts".into()),
            memory_schema: Some(".alex/memory/schema.json".into()),
            assets_sha256: Some("SHA256SUMS".into()),
            expert_slice: Some(ExpertSliceSpec {
                enabled: with_expert,
                adapter: "qwen4_moe.nvfp4.v1".into(),
                release_dir: ".alex/expert/release".into(),
                anchor_file: ".alex/expert/anchor.json".into(),
                expected_release_digest: format!("sha256:{}", "a".repeat(64)),
            }),
        },
        subscribes: vec![OrganSubscription {
            id: "inbound-events".into(),
            topics: vec!["omni.message.*".into(), "sip.inbound".into()],
            priority: 800,
            route_mode: RouteMode::WakeFractalRouter,
            workflow_id: None,
            default_effort: "low".into(),
            declared_workflows: vec!["lookup".into()],
            debounce_ms: 500,
        }],
        teardown: OrganTeardownConfig {
            policy: "lifo_strict".into(),
            drain_timeout_ms: 5_000,
            rollback_expert_on_detach: true,
        },
    };
    fs::write(
        dir.join("alex-organ.toml"),
        toml::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    manifest
}

struct RecordingHost {
    events: Mutex<Vec<String>>,
    fail_on: Option<&'static str>,
}

impl RecordingHost {
    fn new(fail_on: Option<&'static str>) -> Self {
        Self {
            events: Mutex::new(Vec::new()),
            fail_on,
        }
    }
    fn record(&self, label: &'static str) -> Result<()> {
        if self.fail_on == Some(label) {
            bail!("injected failure at {label}");
        }
        self.events.lock().unwrap().push(label.to_string());
        Ok(())
    }
    fn log(&self) -> Vec<String> {
        self.events.lock().unwrap().clone()
    }
}

impl OrganHost for RecordingHost {
    fn mount_expert_slice(&self, _: &str, _: &Path, _: &ExpertSliceSpec) -> Result<()> {
        self.record("mount_expert_slice")
    }
    fn rollback_expert_slice(&self, _: &str, _: &str, _: &Path) -> Result<()> {
        self.record("rollback_expert_slice")
    }
    fn register_workflows(&self, _: &str, _: &Path) -> Result<()> {
        self.record("register_workflows")
    }
    fn unregister_workflows(&self, _: &str, _: &Path) -> Result<()> {
        self.record("unregister_workflows")
    }
    fn register_prompts_and_tools(&self, _: &str, _: Option<&Path>, _: Option<&Path>) -> Result<()> {
        self.record("register_prompts_and_tools")
    }
    fn unregister_prompts_and_tools(&self, _: &str) -> Result<()> {
        self.record("unregister_prompts_and_tools")
    }
    fn register_routes(&self, _: &str, _: &[OrganSubscription]) -> Result<()> {
        self.record("register_routes")
    }
    fn unregister_routes(&self, _: &str) -> Result<()> {
        self.record("unregister_routes")
    }
    fn bind_subscriptions(&self, _: &str, _: &[OrganSubscription]) -> Result<()> {
        self.record("bind_subscriptions")
    }
    fn unbind_subscriptions(&self, _: &str, _: &[String]) -> Result<()> {
        self.record("unbind_subscriptions")
    }
}

#[test]
fn signed_attach_reactive_coeffects_and_transactional_lifo_teardown() {
    let base = std::env::temp_dir().join(format!("alex-organ-e2e-lifo-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let organ_dir = base.join("organ");
    let pub_path = base.join("pub.json");
    let sec_path = base.join("sec.key");

    let manifest = build_fixture_organ(&organ_dir, true);
    let pub_file = generate_ed25519_keypair_files(&pub_path, &sec_path).unwrap();

    // 1. Unsigned organ MUST fail closed under default policy!
    let full_caps = CoeffectSnapshot::from_iter([
        "router.fractal.v1",
        "workflow.quickjs.v1",
        "voice.audio_gate.v1",
    ]);
    assert!(
        OrganManager
            .verify(&organ_dir, &OrganVerificationPolicy::default(), &full_caps)
            .is_err()
    );

    // 2. Sign organ manifest; unpinned key MUST still fail closed in default policy!
    let signed = sign_organ_manifest(&manifest, &sec_path).unwrap();
    fs::write(
        organ_dir.join("alex-organ.toml"),
        toml::to_string_pretty(&signed).unwrap(),
    )
    .unwrap();
    assert!(
        OrganManager
            .verify(&organ_dir, &OrganVerificationPolicy::default(), &full_caps)
            .is_err(),
        "self-signed unpinned key MUST fail closed"
    );

    // 3. Pinned publisher key verifies cleanly (including 2 SHA256SUMS assets).
    let pinned_pol = OrganVerificationPolicy::pinned(vec![pub_file.publisher_pubkey_hex.clone()]);
    let verified = OrganManager.verify(&organ_dir, &pinned_pol, &full_caps).unwrap();
    assert_eq!(verified.verified_asset_count, 2);
    assert!(verified.missing_capabilities.is_empty());

    // 4. Transactional mid-attach failure at `register_routes` MUST auto-unwind steps 2,1,0 in exact LIFO!
    let failing_host = RecordingHost::new(Some("register_routes"));
    assert!(OrganManager.attach(verified.clone(), &failing_host).is_err());
    assert_eq!(
        failing_host.log(),
        vec![
            "mount_expert_slice",
            "register_workflows",
            "register_prompts_and_tools",
            "unregister_prompts_and_tools",
            "unregister_workflows",
            "rollback_expert_slice",
        ]
    );

    // 5. Healthy attach -> Active -> lose required capability -> Dormant (LIFO unwind!) -> restore -> Active -> Detach!
    let host = RecordingHost::new(None);
    let mut attached = OrganManager.attach(verified, &host).unwrap();
    assert_eq!(attached.state, OrganState::Active);

    let reduced_caps = CoeffectSnapshot::from_iter(["router.fractal.v1"]);
    let (state_after_drop, susp_receipt) = OrganManager
        .on_coeffect_change(&mut attached, &reduced_caps, &host)
        .unwrap();
    assert_eq!(
        state_after_drop,
        OrganState::Dormant {
            missing_capabilities: vec!["workflow.quickjs.v1".into()]
        }
    );
    let susp_receipt = susp_receipt.expect("suspending Active organ must emit LIFO teardown receipt");
    assert!(susp_receipt.clean);
    assert_eq!(
        susp_receipt.steps_executed,
        vec![
            "unbind_subscriptions",
            "unregister_routes",
            "unregister_prompts_and_tools",
            "unregister_workflows",
            "rollback_expert_slice",
        ]
    );

    let (state_after_restore, _) = OrganManager
        .on_coeffect_change(&mut attached, &full_caps, &host)
        .unwrap();
    assert_eq!(state_after_restore, OrganState::Active);

    let detach_receipt = OrganManager.detach(&mut attached, &host);
    assert!(detach_receipt.clean);
    assert_eq!(attached.state, OrganState::Detached);
    assert_eq!(detach_receipt.steps_executed.len(), 5);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn tamper_traversal_symlink_and_hardlink_all_fail_closed() {
    let base = std::env::temp_dir().join(format!("alex-organ-e2e-sec-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let organ_dir = base.join("organ");
    let _ = build_fixture_organ(&organ_dir, false);
    let dev_pol = OrganVerificationPolicy::local_unsigned_dev();
    let caps = CoeffectSnapshot::from_iter(["router.fractal.v1", "workflow.quickjs.v1"]);

    // Baseline passes under local_unsigned_dev.
    assert!(OrganManager.verify(&organ_dir, &dev_pol, &caps).is_ok());

    // Tampered asset breaks SHA256SUMS fail-closed.
    let wf_path = organ_dir.join(".alex/workflows/lookup.js");
    let orig_wf = fs::read(&wf_path).unwrap();
    fs::write(&wf_path, b"// tampered\n").unwrap();
    assert!(OrganManager.verify(&organ_dir, &dev_pol, &caps).is_err());
    fs::write(&wf_path, &orig_wf).unwrap();
    assert!(OrganManager.verify(&organ_dir, &dev_pol, &caps).is_ok());

    // Hardlink (nlink > 1) inside organ fails closed on Unix.
    #[cfg(unix)]
    {
        let hardlink_alias = base.join("external_hardlink.js");
        fs::hard_link(&wf_path, &hardlink_alias).unwrap();
        assert!(
            OrganManager.verify(&organ_dir, &dev_pol, &caps).is_err(),
            "hard-linked asset (nlink > 1) MUST fail closed"
        );
        fs::remove_file(&hardlink_alias).unwrap();
    }

    // Symlink inside organ fails closed on Unix.
    #[cfg(unix)]
    {
        let outside = base.join("outside.json");
        fs::write(&outside, br#"{"outside":true}"#).unwrap();
        let mem_path = organ_dir.join(".alex/memory/schema.json");
        fs::remove_file(&mem_path).unwrap();
        std::os::unix::fs::symlink(&outside, &mem_path).unwrap();
        assert!(
            OrganManager.verify(&organ_dir, &dev_pol, &caps).is_err(),
            "symlink inside organ root MUST fail closed"
        );
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn cli_keygen_sign_verify_attach_status_and_detach_e2e() {
    let bin = env!("CARGO_BIN_EXE_alex-organ");
    let base = std::env::temp_dir().join(format!("alex-organ-cli-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let organ_dir = base.join("organ");
    let pub_path = base.join("pub.json");
    let sec_path = base.join("sec.key");
    let reg_path = base.join("registry.json");
    let _ = build_fixture_organ(&organ_dir, false);

    // 1. --alex-manifest
    let man = Command::new(bin).arg("--alex-manifest").output().unwrap();
    assert!(man.status.success());
    let man_json: Value = serde_json::from_slice(&man.stdout).unwrap();
    assert_eq!(man_json["name"], json!("organ"));
    assert_eq!(man_json["manifest_schema"], json!(ORGAN_MANIFEST_SCHEMA_V1));

    // 2. keygen + sign
    let kg = Command::new(bin)
        .args(["keygen", "--out-pub", pub_path.to_str().unwrap(), "--out-sec", sec_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(kg.status.success(), "{}", String::from_utf8_lossy(&kg.stderr));

    let sg = Command::new(bin)
        .args(["sign", "--dir", organ_dir.to_str().unwrap(), "--sign-key", sec_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(sg.status.success(), "{}", String::from_utf8_lossy(&sg.stderr));

    // 3. verify + attach (with pinned pubkey) -> Active
    let at = Command::new(bin)
        .args([
            "attach",
            organ_dir.to_str().unwrap(),
            "--registry",
            reg_path.to_str().unwrap(),
            "--pubkey",
            pub_path.to_str().unwrap(),
            "--capabilities",
            "router.fractal.v1,workflow.quickjs.v1",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(at.status.success(), "{}", String::from_utf8_lossy(&at.stderr));
    let at_json: Value = serde_json::from_slice(&at.stdout).unwrap();
    assert_eq!(at_json["ok"], json!(true));
    assert_eq!(at_json["state"]["state"], json!("active"));

    // Verify registry file permissions are strictly 0600 on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&reg_path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o600);
    }

    // 4. status + detach -> LIFO receipt
    let st = Command::new(bin)
        .args(["status", "demo-domain-organ", "--registry", reg_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(st.status.success());

    let dt = Command::new(bin)
        .args(["detach", "demo-domain-organ", "--registry", reg_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(dt.status.success(), "{}", String::from_utf8_lossy(&dt.stderr));
    let dt_json: Value = serde_json::from_slice(&dt.stdout).unwrap();
    assert_eq!(dt_json["clean"], json!(true));

    let _ = fs::remove_dir_all(&base);
}
