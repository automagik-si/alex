mod common;

use alex_expert::admit::{admit_base, compute_table_from_dir};
use alex_expert::anchor::{ChannelAnchor, load_public_key_file, read_current_output_root};
use alex_expert::clone::ClonePolicy;
use alex_expert::splice::{
    PackReport, SpliceError, SpliceFailpoint, SpliceOptions, splice_release,
};
use alex_expert::statement::decode_hex_32;
use alex_vault::crypto::{hex_lower, random_bytes_32};
use common::{
    TEST_ADAPTER, TEST_CHANNEL, TestEnv, make_tree_writable, snapshot_dir_files,
    write_mini_slot_file,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;

/// Shared immutable read-only base + signed R1/R2 OCI releases so all 9 crash failpoint tests
/// execute in parallel with real dual-PQC signatures and isolated per-test stores & anchors.
struct CrashFixture {
    _owner: TestEnv,
    base_dir: PathBuf,
    pub_path: PathBuf,
    base_snapshot: BTreeMap<String, Vec<u8>>,
    dir_r1: PathBuf,
    rep_r1: PackReport,
    dir_r2: PathBuf,
    rep_r2: PackReport,
}

static CRASH_FIXTURE: OnceLock<CrashFixture> = OnceLock::new();

fn crash_fixture() -> &'static CrashFixture {
    CRASH_FIXTURE.get_or_init(|| {
        let env = TestEnv::new("p4_fixture");
        let base_snapshot = snapshot_dir_files(&env.base_dir);

        let slot_r1 = env.root.join("slot_r1.safetensors");
        let slot_r2 = env.root.join("slot_r2.safetensors");
        write_mini_slot_file(&slot_r1, 5, 0, 1111, false);
        write_mini_slot_file(&slot_r2, 5, 0, 2222, false);

        let (dir_r1, rep_r1) = env.pack_slot_release(
            "r1",
            1,
            None,
            vec![(5, 0, slot_r1)],
            1_700_000_000,
            1_700_604_800,
        );
        let r1_raw = decode_hex_32(&rep_r1.release_digest).unwrap();
        let (dir_r2, rep_r2) = env.pack_slot_release(
            "r2",
            2,
            Some(r1_raw),
            vec![(5, 0, slot_r2)],
            1_700_000_000,
            1_700_604_800,
        );
        assert_ne!(rep_r1.output_root, rep_r2.output_root);

        let base_dir = env.base_dir.clone();
        let pub_path = env.pub_path.clone();
        CrashFixture {
            _owner: env,
            base_dir,
            pub_path,
            base_snapshot,
            dir_r1,
            rep_r1,
            dir_r2,
            rep_r2,
        }
    })
}

/// P4: Inject a crash failpoint at `fp` when upgrading from active R1 (seq=1) to R2 (seq=2):
/// 1. Base checkpoint remains 100% untouched.
/// 2. Active `current` symlink resolves cleanly to either complete R1 or complete R2 (NEVER a mix!).
/// 3. Channel anchor is valid, mode 0600, and points cleanly to either R1 or R2.
/// 4. Re-running `splice` without failpoint converges cleanly to R2 with matching from-scratch Merkle root.
fn assert_crash_recovery_at(fp: SpliceFailpoint) {
    let fx = crash_fixture();
    let nonce = hex_lower(&random_bytes_32()[..6]);
    let work = std::env::temp_dir().join(format!("alex-expert-p4-{fp:?}-{nonce}"));
    let _ = fs::remove_dir_all(&work);
    let store_dir = work.join("store");
    let anchor_path = work.join("external_anchor").join("channel.anchor.json");

    let pub_file = load_public_key_file(&fx.pub_path).unwrap();
    ChannelAnchor::init(
        &anchor_path,
        pub_file.publisher_pks,
        TEST_CHANNEL,
        Some(&store_dir),
    )
    .unwrap();
    admit_base(&fx.base_dir, TEST_ADAPTER, &store_dir, false).unwrap();

    // Install R1 cleanly first.
    splice_release(&SpliceOptions {
        release_dir: fx.dir_r1.clone(),
        base_dir: fx.base_dir.clone(),
        store_dir: store_dir.clone(),
        anchor_path: anchor_path.clone(),
        clone_policy: ClonePolicy::AllowCopy,
        now_secs: Some(1_700_000_010),
        failpoint: None,
    })
    .unwrap();

    // Attempt upgrade to R2 with injected crash failpoint `fp`.
    let err = splice_release(&SpliceOptions {
        release_dir: fx.dir_r2.clone(),
        base_dir: fx.base_dir.clone(),
        store_dir: store_dir.clone(),
        anchor_path: anchor_path.clone(),
        clone_policy: ClonePolicy::AllowCopy,
        now_secs: Some(1_700_000_020),
        failpoint: Some(fp),
    })
    .expect_err("failpoint must abort splice");
    assert!(
        matches!(err, SpliceError::InjectedFailpoint(triggered) if triggered == fp),
        "unexpected error for {fp:?}: {err:?}"
    );

    // Post-crash invariant 1: Base is 100% untouched!
    assert_eq!(
        fx.base_snapshot,
        snapshot_dir_files(&fx.base_dir),
        "base mutated during crash at {fp:?}"
    );

    // Post-crash invariant 2: `current` points to a COMPLETE, uncorrupted release (R1 or R2, never a mix!).
    let cur_out = read_current_output_root(&store_dir)
        .unwrap()
        .expect("current symlink must remain intact after crash");
    assert!(
        cur_out == fx.rep_r1.output_root || cur_out == fx.rep_r2.output_root,
        "current symlink pointed to unknown root {cur_out} after {fp:?}"
    );
    let (from_scratch_after_crash, _) =
        compute_table_from_dir(&store_dir.join("current"), TEST_ADAPTER).unwrap();
    assert_eq!(
        hex_lower(&from_scratch_after_crash.base_root),
        cur_out,
        "mixed or corrupted release observed after crash at {fp:?}"
    );

    // Post-crash invariant 3: anchor is valid and cleanly on R1 or R2!
    let anchor_mid = ChannelAnchor::load(&anchor_path, Some(&store_dir)).unwrap();
    assert!(
        anchor_mid.current_release_digest.as_deref() == Some(fx.rep_r1.release_digest.as_str())
            || anchor_mid.current_release_digest.as_deref()
                == Some(fx.rep_r2.release_digest.as_str()),
        "unexpected anchor state after crash at {fp:?}"
    );

    // Recovery: re-run splice without failpoint -> MUST converge cleanly to R2!
    let recovered = splice_release(&SpliceOptions {
        release_dir: fx.dir_r2.clone(),
        base_dir: fx.base_dir.clone(),
        store_dir: store_dir.clone(),
        anchor_path: anchor_path.clone(),
        clone_policy: ClonePolicy::AllowCopy,
        now_secs: Some(1_700_000_030),
        failpoint: None,
    })
    .unwrap_or_else(|e| panic!("recovery re-run after {fp:?} failed: {e:?}"));

    assert_eq!(recovered.release_digest, fx.rep_r2.release_digest);
    assert_eq!(recovered.output_root, fx.rep_r2.output_root);

    let anchor_final = ChannelAnchor::load(&anchor_path, Some(&store_dir)).unwrap();
    assert_eq!(anchor_final.highest_seq, 2);
    assert_eq!(
        anchor_final.current_release_digest.as_deref(),
        Some(fx.rep_r2.release_digest.as_str())
    );
    assert_eq!(
        read_current_output_root(&store_dir).unwrap().as_deref(),
        Some(fx.rep_r2.output_root.as_str())
    );

    let (from_scratch_final, _) =
        compute_table_from_dir(&store_dir.join("current"), TEST_ADAPTER).unwrap();
    assert_eq!(
        hex_lower(&from_scratch_final.base_root),
        fx.rep_r2.output_root,
        "recovered release Merkle root mismatch after {fp:?}"
    );

    make_tree_writable(&work);
    let _ = fs::remove_dir_all(&work);
}

#[test]
fn p4_crash_after_verify() {
    assert_crash_recovery_at(SpliceFailpoint::AfterVerify);
}

#[test]
fn p4_crash_after_pre_check() {
    assert_crash_recovery_at(SpliceFailpoint::AfterPreCheck);
}

#[test]
fn p4_crash_after_clone() {
    assert_crash_recovery_at(SpliceFailpoint::AfterClone);
}

#[test]
fn p4_crash_after_pwrite() {
    assert_crash_recovery_at(SpliceFailpoint::AfterPwrite);
}

#[test]
fn p4_crash_after_post_check() {
    assert_crash_recovery_at(SpliceFailpoint::AfterPostCheck);
}

#[test]
fn p4_crash_after_fsync() {
    assert_crash_recovery_at(SpliceFailpoint::AfterFsync);
}

#[test]
fn p4_crash_after_rename_release() {
    assert_crash_recovery_at(SpliceFailpoint::AfterRenameRelease);
}

#[test]
fn p4_crash_after_anchor_update() {
    assert_crash_recovery_at(SpliceFailpoint::AfterAnchorUpdate);
}

#[test]
fn p4_crash_after_symlink_swap() {
    assert_crash_recovery_at(SpliceFailpoint::AfterSymlinkSwap);
}
