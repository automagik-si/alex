//! Real-filesystem & CLI end-to-end tests for External Organ Attachment
//! (`alex.organ.manifest.v1`, bound `SHA256SUMS` signature, anchored `openat` containment,
//! Spatial Coeffects, Transactional LIFO Temporal Inverse with failed-cleanup retention).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let base_root = std::env::temp_dir();
        loop {
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = base_root.join(format!("{prefix}-{}-{seq}", std::process::id()));
            match fs::create_dir(&dir) {
                Ok(()) => return Self(dir),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("creating exclusive temp dir {}: {err}", dir.display()),
            }
        }
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

use alex_organ::{
    CoeffectSnapshot, DataTier, ExpertSliceSpec, ORGAN_MANIFEST_SCHEMA_V1, OrganHost,
    OrganLifecycle, OrganManager, OrganManifest, OrganMetadata, OrganProvides, OrganRequires,
    OrganState, OrganSubscription, OrganTeardownConfig, OrganVerificationPolicy, RouteMode,
    VerifiedAssetSnapshot, generate_ed25519_keypair_files, sign_organ_directory,
};
use anyhow::{Result, bail};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn sha256_hex(bytes: &[u8]) -> String {
    let dig = Sha256::digest(bytes);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for b in dig {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn build_fixture_organ(dir: &Path, with_expert: bool, rollback_expert_on_detach: bool) -> OrganManifest {
    let _ = fs::remove_dir_all(dir);
    fs::create_dir_all(dir.join(".alex/workflows")).unwrap();
    fs::create_dir_all(dir.join(".alex/prompts")).unwrap();
    fs::create_dir_all(dir.join(".alex/tools")).unwrap();
    fs::create_dir_all(dir.join(".alex/memory")).unwrap();
    fs::create_dir_all(dir.join(".alex/expert/release")).unwrap();

    let wf_bytes = b"export default function run() { return { ok: true }; }\n";
    let tools_bytes = br#"{"tools":[]}"#;
    let mem_bytes = br#"{"schema":"memory.telescope.v1"}"#;
    let prompt_bytes = b"# Stage prompt card\n";
    let anchor_bytes = br#"{"channel":"stable","highest_seq":1}"#;

    fs::write(dir.join(".alex/workflows/lookup.js"), wf_bytes).unwrap();
    fs::write(dir.join(".alex/tools/manifest.json"), tools_bytes).unwrap();
    fs::write(dir.join(".alex/memory/schema.json"), mem_bytes).unwrap();
    fs::write(dir.join(".alex/prompts/card.md"), prompt_bytes).unwrap();
    fs::write(dir.join(".alex/expert/anchor.json"), anchor_bytes).unwrap();

    let mut sums = format!(
        "{}  .alex/workflows/lookup.js\n{}  .alex/tools/manifest.json\n{}  .alex/memory/schema.json\n{}  .alex/prompts/card.md\n",
        sha256_hex(wf_bytes),
        sha256_hex(tools_bytes),
        sha256_hex(mem_bytes),
        sha256_hex(prompt_bytes),
    );
    if with_expert {
        sums.push_str(&format!("{}  .alex/expert/anchor.json\n", sha256_hex(anchor_bytes)));
    }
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
            assets_sha256_digest: None,
            expert_slice: Some(ExpertSliceSpec {
                enabled: with_expert,
                adapter: "qwen4_moe.nvfp4.v1".into(),
                release_dir: ".alex/expert/release".into(),
                anchor_file: ".alex/expert/anchor.json".into(),
                expected_release_digest: "a".repeat(64),
            }),
        },
        subscribes: vec![
            OrganSubscription {
                id: "inbound-events".into(),
                topics: vec!["omni.message.*".into(), "sip.inbound".into()],
                priority: 800,
                route_mode: RouteMode::WakeFractalRouter,
                workflow_id: None,
                handler_id: None,
                default_effort: "low".into(),
                declared_workflows: vec!["lookup".into()],
                debounce_ms: 500,
            },
            OrganSubscription {
                id: "custom-handler".into(),
                topics: vec!["webhook.ping".into()],
                priority: 300,
                route_mode: RouteMode::InvokeOrgan,
                workflow_id: None,
                handler_id: Some("handle_webhook".into()),
                default_effort: "off".into(),
                declared_workflows: vec![],
                debounce_ms: 0,
            },
        ],
        teardown: OrganTeardownConfig {
            policy: "lifo_strict".into(),
            drain_timeout_ms: 5_000,
            rollback_expert_on_detach,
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
    fail_on: Mutex<Vec<&'static str>>,
}

impl RecordingHost {
    fn new(fail_on: Option<&'static str>) -> Self {
        Self {
            events: Mutex::new(Vec::new()),
            fail_on: Mutex::new(fail_on.into_iter().collect()),
        }
    }
    fn set_fail_on(&self, fail_on: Option<&'static str>) {
        *self.fail_on.lock().unwrap() = fail_on.into_iter().collect();
    }
    fn set_fail_many(&self, fail_on: &[&'static str]) {
        *self.fail_on.lock().unwrap() = fail_on.to_vec();
    }
    fn record(&self, label: &'static str) -> Result<()> {
        if self.fail_on.lock().unwrap().contains(&label) {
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
    fn mount_expert_slice(&self, _: &str, _: &ExpertSliceSpec, assets: &VerifiedAssetSnapshot) -> Result<()> {
        assert!(!assets.is_empty(), "host must receive immutable verified asset snapshot");
        self.record("mount_expert_slice")
    }
    fn rollback_expert_slice(&self, _: &str, _: &str, _: &Path) -> Result<()> {
        self.record("rollback_expert_slice")
    }
    fn register_workflows(&self, _: &str, _: &Path, assets: &VerifiedAssetSnapshot) -> Result<()> {
        assert!(assets.get(".alex/workflows/lookup.js").is_some());
        self.record("register_workflows")
    }
    fn unregister_workflows(&self, _: &str, _: &Path) -> Result<()> {
        self.record("unregister_workflows")
    }
    fn register_prompts_and_tools(
        &self,
        _: &str,
        _: Option<&Path>,
        _: Option<&Path>,
        assets: &VerifiedAssetSnapshot,
    ) -> Result<()> {
        assert!(assets.get(".alex/prompts/card.md").is_some());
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
fn signed_attach_reactive_coeffects_failed_cleanup_retention_and_rollback_expert_false() {
    let tmp = TempDirGuard::new("alex-organ-e2e-lifo");
    let base = tmp.path();
    let organ_dir = base.join("organ");
    let pub_path = base.join("pub.json");
    let sec_path = base.join("sec.key");

    // Test with rollback_expert_on_detach = FALSE to prove failed attach & suspension STILL
    // roll back the mounted expert slice, while explicit detach honors false!
    let _ = build_fixture_organ(&organ_dir, true, false);
    let pub_file = generate_ed25519_keypair_files(&pub_path, &sec_path).unwrap();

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

    // Sign organ directory (binds SHA256SUMS digest into signed canonical manifest).
    let signed = sign_organ_directory(&organ_dir, &sec_path).unwrap();
    assert!(signed.provides.assets_sha256_digest.is_some());
    assert!(
        OrganManager
            .verify(&organ_dir, &OrganVerificationPolicy::default(), &full_caps)
            .is_err(),
        "self-signed unpinned key MUST fail closed"
    );

    let pinned_pol = OrganVerificationPolicy::pinned(vec![pub_file.publisher_pubkey_hex.clone()]);
    let verified = OrganManager.verify(&organ_dir, &pinned_pol, &full_caps).unwrap();
    assert_eq!(verified.verified_asset_count(), 5);
    assert!(verified.missing_capabilities().is_empty());

    // 1. Transactional mid-attach failure at `register_routes` MUST unwind expert slice EVEN WHEN
    //    `rollback_expert_on_detach = false`, returning AttachError { pending_cleanup: None }!
    let failing_host = RecordingHost::new(Some("register_routes"));
    let clean_fail = OrganManager
        .attach(verified.clone(), &failing_host)
        .expect_err("mid-attach failure must return AttachError");
    assert!(clean_fail.pending_cleanup.is_none());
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

    // 2. Healthy attach -> Active -> lose coeffect with FAILED unregister_routes ->
    //    MUST enter TeardownPending, retain failed step, and REFUSE reactivation while dirty!
    let host = RecordingHost::new(None);
    let mut attached = OrganManager.attach(verified, &host).unwrap();
    assert_eq!(attached.state(), &OrganState::Active);

    host.set_fail_on(Some("unregister_routes"));
    let reduced_caps = CoeffectSnapshot::from_iter(["router.fractal.v1"]);
    let (state_dirty, dirty_receipt) = OrganManager
        .on_coeffect_change(&mut attached, &reduced_caps, &host)
        .unwrap();
    let dirty_receipt = dirty_receipt.unwrap();
    assert!(!dirty_receipt.clean);
    assert_eq!(dirty_receipt.remaining_steps, 1);
    assert_eq!(
        state_dirty,
        OrganState::TeardownPending {
            missing_capabilities: vec!["workflow.quickjs.v1".into()],
            pending_steps: 1,
        }
    );

    // Attempting to reactivate while `unregister_routes` still fails MUST fail closed!
    assert!(
        OrganManager
            .on_coeffect_change(&mut attached, &full_caps, &host)
            .is_err(),
        "reactivation must be gated on clean teardown"
    );

    // Clear failure -> retry succeeds cleanly and reactivates Active!
    host.set_fail_on(None);
    let (state_recovered, rec_receipt) = OrganManager
        .on_coeffect_change(&mut attached, &full_caps, &host)
        .unwrap();
    assert!(rec_receipt.unwrap().clean);
    assert_eq!(state_recovered, OrganState::Active);

    // 3. Failed reactivation whose rollback ALSO fails MUST retain dirty TeardownHandle in
    //    `TeardownPending` and block duplicate registration until cleanup succeeds!
    let (dormant_state, _) = OrganManager
        .on_coeffect_change(&mut attached, &reduced_caps, &host)
        .unwrap();
    assert!(matches!(dormant_state, OrganState::Dormant { .. }));
    host.set_fail_many(&["register_routes", "unregister_workflows"]);
    assert!(
        OrganManager
            .on_coeffect_change(&mut attached, &full_caps, &host)
            .is_err(),
        "reactivation failure with failed rollback must return Err"
    );
    assert_eq!(
        attached.state(),
        &OrganState::TeardownPending {
            missing_capabilities: Vec::new(),
            pending_steps: 1,
        },
        "failed reactivation rollback MUST retain pending step in TeardownPending"
    );
    assert_eq!(attached.pending_teardown_steps().len(), 1);
    // While `unregister_workflows` still fails, a subsequent coeffect event MUST refuse to
    // re-register resources!
    host.set_fail_on(Some("unregister_workflows"));
    assert!(
        OrganManager
            .on_coeffect_change(&mut attached, &full_caps, &host)
            .is_err()
    );
    // Once cleanup error clears, retry finishes rollback cleanly and reactivates Active!
    host.set_fail_on(None);
    let (reactivated, rec2) = OrganManager
        .on_coeffect_change(&mut attached, &full_caps, &host)
        .unwrap();
    assert!(rec2.unwrap().clean);
    assert_eq!(reactivated, OrganState::Active);

    // 4. Failed explicit detach enters `DetachingPending`, NOT `TeardownPending`: even with full
    //    capabilities present, a subsequent `on_coeffect_change` MUST finish cleanup -> `Detached`
    //    and NEVER reactivate `Active`! Also honors `rollback_expert_on_detach = false`.
    host.set_fail_on(Some("unregister_routes"));
    let partial_detach = OrganManager.detach(&mut attached, &host);
    assert!(!partial_detach.clean);
    assert_eq!(partial_detach.remaining_steps, 1);
    assert_eq!(
        partial_detach.steps_executed,
        vec![
            "unbind_subscriptions",
            "unregister_routes",
            "unregister_prompts_and_tools",
            "unregister_workflows",
        ],
        "explicit detach must still honor rollback_expert_on_detach = false"
    );
    assert_eq!(
        attached.state(),
        &OrganState::DetachingPending {
            pending_steps: 1,
            force_full_rollback: false,
        }
    );
    host.set_fail_on(None);
    let (final_state, final_receipt) = OrganManager
        .on_coeffect_change(&mut attached, &full_caps, &host)
        .unwrap();
    let final_receipt = final_receipt.unwrap();
    assert!(final_receipt.clean);
    assert_eq!(final_receipt.steps_executed, vec!["unregister_routes"]);
    assert_eq!(final_state, OrganState::Detached);
    assert_eq!(attached.state(), &OrganState::Detached);

    // 5. OrganLifecycle::attach preserves dirty TeardownHandle in AttachError::pending_cleanup if
    //    initial attach + rollback both fail, AND detaching that TeardownPending organ MUST still
    //    execute `rollback_expert_slice` even when `rollback_expert_on_detach = false`!
    let verified_again = OrganManager.verify(&organ_dir, &pinned_pol, &full_caps).unwrap();
    // Verify exact count-only VerifiedAssetSnapshot Debug rendering (never leaks extra fields/bytes!).
    let snap_dbg = format!("{:?}", verified_again.verified_assets());
    assert_eq!(
        snap_dbg,
        "VerifiedAssetSnapshot { file_count: 5, total_bytes: 155 }"
    );
    let broken_init_host = RecordingHost::new(None);
    broken_init_host.set_fail_many(&["register_routes", "rollback_expert_slice"]);
    let init_err = OrganManager
        .attach(verified_again, &broken_init_host)
        .expect_err("failed attach + rollback must return AttachError");
    let expected_err_msg = "injected failure at register_routes; additionally 1 LIFO rollback step(s) failed: [\"rollback_expert_slice: injected failure at rollback_expert_slice\"]";
    assert_eq!(init_err.to_string(), expected_err_msg);
    // Verify complete AttachError Debug rendering contains ONLY `error` + `pending_cleanup_steps`.
    assert_eq!(
        format!("{init_err:?}"),
        format!(
            "AttachError {{ error: {:?}, pending_cleanup_steps: Some(1) }}",
            init_err.error
        )
    );
    let mut dirty_attached = init_err
        .pending_cleanup
        .expect("dirty handle MUST be preserved in AttachError::pending_cleanup");
    assert_eq!(
        dirty_attached.state(),
        &OrganState::TeardownPending {
            missing_capabilities: Vec::new(),
            pending_steps: 1,
        }
    );
    // While `rollback_expert_slice` still fails, calling `detach` MUST NOT skip it!
    broken_init_host.set_fail_on(Some("rollback_expert_slice"));
    let still_dirty = OrganManager.detach(&mut dirty_attached, &broken_init_host);
    assert!(!still_dirty.clean);
    assert_eq!(still_dirty.remaining_steps, 1);
    assert_eq!(
        dirty_attached.state(),
        &OrganState::DetachingPending {
            pending_steps: 1,
            force_full_rollback: true,
        }
    );
    // Once host recovers, retry finishes `rollback_expert_slice` on the host -> Detached!
    broken_init_host.set_fail_on(None);
    let cleanup_receipt = OrganManager.detach(&mut dirty_attached, &broken_init_host);
    assert!(cleanup_receipt.clean);
    assert_eq!(cleanup_receipt.steps_executed, vec!["rollback_expert_slice"]);
    assert!(
        broken_init_host
            .log()
            .iter()
            .any(|e| e == "rollback_expert_slice"),
        "host MUST actually receive rollback_expert_slice when cleaning up failed activation"
    );
    assert_eq!(dirty_attached.state(), &OrganState::Detached);
}

#[test]
fn bound_sha256sums_blocks_co_tampering_and_unlisted_files_and_symlinks_and_hardlinks() {
    let tmp = TempDirGuard::new("alex-organ-e2e-sec");
    let base = tmp.path();
    let organ_dir = base.join("organ");
    let pub_path = base.join("pub.json");
    let sec_path = base.join("sec.key");

    let _ = build_fixture_organ(&organ_dir, false, true);
    let pub_file = generate_ed25519_keypair_files(&pub_path, &sec_path).unwrap();
    let _ = sign_organ_directory(&organ_dir, &sec_path).unwrap();

    let pinned_pol = OrganVerificationPolicy::pinned(vec![pub_file.publisher_pubkey_hex.clone()]);
    let dev_pol = OrganVerificationPolicy::local_unsigned_dev();
    let caps = CoeffectSnapshot::from_iter(["router.fractal.v1", "workflow.quickjs.v1"]);

    // Baseline signed organ passes.
    assert!(OrganManager.verify(&organ_dir, &pinned_pol, &caps).is_ok());

    // 1. CRITICAL: Co-tampering BOTH workflow file AND SHA256SUMS MUST fail closed because
    //    `assets_sha256_digest` is cryptographically bound into the Ed25519 signature!
    let wf_path = organ_dir.join(".alex/workflows/lookup.js");
    let orig_wf = fs::read(&wf_path).unwrap();
    let orig_sums = fs::read(organ_dir.join("SHA256SUMS")).unwrap();
    let tampered_wf = b"// attacker modified workflow\n";
    fs::write(&wf_path, tampered_wf).unwrap();
    let updated_sums = String::from_utf8(orig_sums.clone())
        .unwrap()
        .replace(&sha256_hex(&orig_wf), &sha256_hex(tampered_wf));
    fs::write(organ_dir.join("SHA256SUMS"), updated_sums).unwrap();
    assert!(
        OrganManager.verify(&organ_dir, &pinned_pol, &caps).is_err(),
        "modifying workflow + SHA256SUMS together MUST fail bound assets_sha256_digest check"
    );
    fs::write(&wf_path, &orig_wf).unwrap();
    fs::write(organ_dir.join("SHA256SUMS"), &orig_sums).unwrap();
    assert!(OrganManager.verify(&organ_dir, &pinned_pol, &caps).is_ok());

    // 2. Unlisted extra workflow file in workflows_dir MUST fail closed (incomplete coverage)!
    let extra_wf = organ_dir.join(".alex/workflows/sneaky.js");
    fs::write(&extra_wf, b"// unlisted\n").unwrap();
    assert!(
        OrganManager.verify(&organ_dir, &pinned_pol, &caps).is_err(),
        "unlisted file in workflows_dir MUST fail coverage check"
    );
    fs::remove_file(&extra_wf).unwrap();

    // 3. Hardlink (nlink > 1) inside organ fails closed on Unix.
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

    // 4. Symlink inside organ fails closed on Unix (anchored openat + O_NOFOLLOW).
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

    // 5. Keygen safety regressions:
    //    (a) identical --out-pub and --out-sec MUST fail closed without clobbering;
    //    (b) re-running keygen onto existing files MUST fail closed leaving existing secret intact;
    //    (c) failing on public output (e.g. parent is a file) MUST clean up newly created secret!
    let same_path = base.join("same.key");
    assert!(
        generate_ed25519_keypair_files(&same_path, &same_path).is_err(),
        "identical pub/sec paths MUST fail closed"
    );
    assert!(!same_path.exists());

    let orig_sec = fs::read(&sec_path).unwrap();
    assert!(
        generate_ed25519_keypair_files(&base.join("new_pub.json"), &sec_path).is_err(),
        "existing secret key MUST NOT be overwritten"
    );
    assert_eq!(fs::read(&sec_path).unwrap(), orig_sec);

    let blocker_file = base.join("not-a-dir");
    fs::write(&blocker_file, b"x").unwrap();
    let partial_sec = base.join("partial.sec");
    assert!(
        generate_ed25519_keypair_files(&blocker_file.join("pub.json"), &partial_sec).is_err(),
        "unwritable public parent MUST fail closed"
    );
    assert!(
        !partial_sec.exists(),
        "failed public write MUST roll back newly created secret key"
    );

    // 6. Signing MUST fail closed if SHA256SUMS lists `alex-organ.toml` (case-insensitive or `/.`!).
    for (bad_entry, expected_err) in [
        (
            "alex-organ.toml",
            "SHA256SUMS must not include `alex-organ.toml` (signing mutates the manifest file and would self-invalidate)",
        ),
        (
            "ALEX-ORGAN.TOML",
            "SHA256SUMS must not include `alex-organ.toml` (signing mutates the manifest file and would self-invalidate)",
        ),
        (
            "alex-organ.toml/.",
            "SHA256SUMS entry `alex-organ.toml/.` must not contain `.`, `..`, or empty path segments",
        ),
    ] {
        let self_ref_dir = base.join(format!("self-ref-{}", bad_entry.replace(['/', '.'], "_")));
        let _ = build_fixture_organ(&self_ref_dir, false, true);
        let manifest_bytes = fs::read(self_ref_dir.join("alex-organ.toml")).unwrap();
        // On case-sensitive filesystems, create a readable uppercase file so the assertion proves
        // the case-insensitive self-reference guard itself fires (not ENOENT!).
        if bad_entry == "ALEX-ORGAN.TOML" && !self_ref_dir.join(bad_entry).exists() {
            fs::write(self_ref_dir.join(bad_entry), &manifest_bytes).unwrap();
        }
        let mut sums = fs::read_to_string(self_ref_dir.join("SHA256SUMS")).unwrap();
        sums.push_str(&format!("{}  {bad_entry}\n", sha256_hex(&manifest_bytes)));
        fs::write(self_ref_dir.join("SHA256SUMS"), sums).unwrap();
        let err = sign_organ_directory(&self_ref_dir, &sec_path)
            .expect_err(&format!("SHA256SUMS listing `{bad_entry}` MUST fail closed"));
        assert_eq!(err.to_string(), expected_err);
    }
}

#[test]
fn cli_keygen_sign_verify_attach_status_and_detach_e2e() {
    let bin = env!("CARGO_BIN_EXE_alex-organ");
    let tmp = TempDirGuard::new("alex-organ-cli-e2e");
    let base = tmp.path();
    let organ_dir = base.join("organ");
    let pub_path = base.join("pub.json");
    let sec_path = base.join("sec.key");
    let reg_path = base.join("registry.json");
    let _ = build_fixture_organ(&organ_dir, false, true);

    // 1. --alex-manifest
    let man = Command::new(bin).arg("--alex-manifest").output().unwrap();
    assert!(man.status.success());
    let man_json: Value = serde_json::from_slice(&man.stdout).unwrap();
    assert_eq!(man_json["name"], json!("organ"));
    assert_eq!(man_json["manifest_schema"], json!(ORGAN_MANIFEST_SCHEMA_V1));

    // 2. keygen + sign (binds assets_sha256_digest atomically)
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

    // 3. verify + attach -> honest `registered` offline state (never fake live `active`!)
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
    assert_eq!(at_json["state"]["state"], json!("registered"));

    // Verify registry file permissions are strictly 0600 on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&reg_path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o600);
    }

    // 4. status + detach
    let st = Command::new(bin)
        .args([
            "status",
            "demo-domain-organ",
            "--registry",
            reg_path.to_str().unwrap(),
            "--capabilities",
            "router.fractal.v1,workflow.quickjs.v1",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(st.status.success());
    let st_json: Value = serde_json::from_slice(&st.stdout).unwrap();
    assert_eq!(st_json["organs"][0]["coeffects_satisfied"], json!(true));

    let dt = Command::new(bin)
        .args(["detach", "demo-domain-organ", "--registry", reg_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(dt.status.success(), "{}", String::from_utf8_lossy(&dt.stderr));
    let dt_json: Value = serde_json::from_slice(&dt.stdout).unwrap();
    assert_eq!(dt_json["clean"], json!(true));
}

#[test]
fn signed_sha256sums_covers_mounts_json_and_detects_tampering() {
    let tmp = TempDirGuard::new("mounts-json-signed");
    let base = tmp.path();
    let organ_dir = base.join("organ");
    let pub_path = base.join("pub.json");
    let sec_path = base.join("sec.key");
    fs::create_dir_all(organ_dir.join("workflows")).unwrap();
    fs::create_dir_all(organ_dir.join("bin")).unwrap();

    let wf_bytes = b"export default {};";
    let mounts_bytes = br#"{"schema":"alex.mount.v1","organ_id":"demo-mount-organ","publisher":"demo-pub","release_sequence":1,"mounts":[]}"#;
    let bin_bytes = b"static-rust-plugin-placeholder";
    fs::write(organ_dir.join("workflows/main.js"), wf_bytes).unwrap();
    fs::write(organ_dir.join("mounts.json"), mounts_bytes).unwrap();
    fs::write(organ_dir.join("bin/demo-plugin"), bin_bytes).unwrap();

    let sums = format!(
        "{}  workflows/main.js\n{}  mounts.json\n{}  bin/demo-plugin\n",
        sha256_hex(wf_bytes),
        sha256_hex(mounts_bytes),
        sha256_hex(bin_bytes)
    );
    fs::write(organ_dir.join("SHA256SUMS"), &sums).unwrap();

    let manifest_toml = r#"schema = "alex.organ.manifest.v1"

[organ]
id = "demo-mount-organ"
version = "0.1.0"
display_name = "Demo Mount Organ"
description = "Generic test organ covering mounts.json in SHA256SUMS"
license = "Apache-2.0"
data_tier = "LocalPrivate"
substrate_model = "alex"
substrate_revision = "b5e5f103d0413640b83981af5b9cb932fd0e6d53"

[requires]
capabilities = ["router.fractal.v1"]

[provides]
workflows_dir = "workflows"
assets_sha256 = "SHA256SUMS"

[teardown]
policy = "lifo_strict"
drain_timeout_ms = 5000
rollback_expert_on_detach = true
"#;
    fs::write(organ_dir.join("alex-organ.toml"), manifest_toml).unwrap();

    let pub_file = generate_ed25519_keypair_files(&pub_path, &sec_path).unwrap();
    let signed = sign_organ_directory(&organ_dir, &sec_path).unwrap();
    assert!(signed.provides.assets_sha256_digest.is_some());

    let policy = OrganVerificationPolicy::pinned(vec![pub_file.publisher_pubkey_hex]);
    let caps = CoeffectSnapshot::from_iter(["router.fractal.v1"]);
    let verified = OrganManager.verify(&organ_dir, &policy, &caps).unwrap();
    assert_eq!(
        verified.verified_assets().get("mounts.json"),
        Some(mounts_bytes.as_slice())
    );
    assert_eq!(
        verified.verified_assets().get("bin/demo-plugin"),
        Some(bin_bytes.as_slice())
    );

    // Tampering with mounts.json MUST fail closed!
    fs::write(organ_dir.join("mounts.json"), b"{\"tampered\":true}").unwrap();
    assert!(OrganManager.verify(&organ_dir, &policy, &caps).is_err());
}
