mod common;

use alex_expert::adapter::{QWEN4_MOE_NVFP4_MINI_V1, QWEN4_MOE_NVFP4_V1};
use alex_expert::admit::{admit_base, base_table_path, compute_table_from_dir};
use alex_expert::anchor::{ChannelAnchor, read_current_output_root};
use alex_expert::clone::{CloneError, CloneOutcome, ClonePolicy, available_bytes, clone_file};
use alex_expert::offsets::{load_index, resolve_slot_from_dir, resolve_slot_from_headers};
use alex_expert::splice::{
    SpliceError, SpliceOptions, SpliceStatus, splice_release, verify_release,
};
use alex_expert::st_header::{abs_offset, parse_header_bytes, read_and_validate_header};
use alex_vault::crypto::hex_lower;
use common::{
    TEST_ADAPTER, TEST_CHANNEL, TestEnv, make_tree_writable, snapshot_dir_files,
    write_mini_slot_file,
};
use proptest::prelude::*;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

fn assert_p1_and_p2(
    env: &TestEnv,
    base_snapshot: &BTreeMap<String, Vec<u8>>,
    committed_release_dir: &Path,
    expected_output_root_hex: &str,
    spliced_slots: &[(u32, u32, std::path::PathBuf)],
) {
    // 1. Base files on disk MUST remain 100% byte-identical (never mutated!)
    let base_after = snapshot_dir_files(&env.base_dir);
    assert_eq!(
        base_snapshot, &base_after,
        "P1: base directory was mutated!"
    );

    let index = load_index(&env.base_dir).unwrap();
    let mut header_cache = BTreeMap::new();
    let mut replaced_ranges_by_shard: BTreeMap<String, Vec<(u64, u64, Vec<u8>)>> = BTreeMap::new();

    for (layer, expert, slot_path) in spliced_slots {
        let slot_map = resolve_slot_from_dir(
            &env.base_dir,
            &QWEN4_MOE_NVFP4_MINI_V1,
            *layer,
            *expert,
            &index,
            &mut header_cache,
        )
        .unwrap();
        let (slot_hdr, _) = read_and_validate_header(slot_path).unwrap();
        let resolved = QWEN4_MOE_NVFP4_MINI_V1
            .validate_slot_header(*layer, *expert, &slot_hdr)
            .unwrap();
        let slot_raw = fs::read(slot_path).unwrap();

        for loc in &slot_map.entries {
            let res = resolved
                .iter()
                .find(|r| r.expected.full_name == loc.name)
                .unwrap();
            let src_abs =
                abs_offset(slot_hdr.header_len, res.info.data_offsets[0]).unwrap() as usize;
            let expected_bytes = slot_raw[src_abs..src_abs + loc.byte_len as usize].to_vec();
            replaced_ranges_by_shard
                .entry(loc.shard_file.clone())
                .or_default()
                .push((
                    loc.abs_offset,
                    loc.abs_offset + loc.byte_len,
                    expected_bytes,
                ));
        }
    }

    // 2. Check every shard in the committed release directory
    for (fname, base_bytes) in base_snapshot {
        let out_bytes = fs::read(committed_release_dir.join(fname)).unwrap();
        assert_eq!(
            out_bytes.len(),
            base_bytes.len(),
            "P1: shard {fname} length changed"
        );
        if !fname.ends_with(".safetensors") {
            assert_eq!(out_bytes, *base_bytes, "P1: non-shard file {fname} changed");
            continue;
        }

        // P1: Header bytes [0 .. 8 + header_len) MUST be byte-identical to base!
        let header_len = u64::from_le_bytes(base_bytes[..8].try_into().unwrap()) as usize;
        assert_eq!(
            &out_bytes[..8 + header_len],
            &base_bytes[..8 + header_len],
            "P1: safetensors header bytes changed in {fname}"
        );

        let ranges = replaced_ranges_by_shard
            .get(fname)
            .cloned()
            .unwrap_or_default();

        // Build mask of replaced bytes & check P2 (exact replacement bytes)
        let mut is_replaced = vec![false; out_bytes.len()];
        for (start, end, expected_bytes) in &ranges {
            let s = *start as usize;
            let e = *end as usize;
            assert!(s >= 8 + header_len, "replaced range overlaps header!");
            assert_eq!(
                &out_bytes[s..e],
                expected_bytes.as_slice(),
                "P2: replaced bytes mismatch in {fname} [{s}..{e})"
            );
            for flag in &mut is_replaced[s..e] {
                assert!(!*flag, "overlapping replaced range");
                *flag = true;
            }
        }

        // P1: Every byte outside replaced ranges MUST be identical to base!
        for idx in 0..out_bytes.len() {
            if !is_replaced[idx] {
                assert_eq!(
                    out_bytes[idx], base_bytes[idx],
                    "P1: untouched byte at offset {idx} in {fname} modified!"
                );
            }
        }
    }

    // 3. P2: From-scratch recompute of output_root across entire committed release dir
    let (recomputed, _shards) =
        compute_table_from_dir(committed_release_dir, TEST_ADAPTER).unwrap();
    assert_eq!(
        hex_lower(&recomputed.base_root),
        expected_output_root_hex,
        "P2: output_root does not match from-scratch full recompute"
    );
}

#[test]
fn p1_p2_split_slot_and_single_slot_splice_invariants() {
    let env = TestEnv::new("p1p2");
    let base_snapshot = snapshot_dir_files(&env.base_dir);

    let slot_0_0 = env.root.join("slot_0_0.safetensors");
    let slot_5_0 = env.root.join("slot_5_0.safetensors");
    write_mini_slot_file(&slot_0_0, 0, 0, 1001, false);
    // Use short tensor names for split slot (5, 0) to prove both full & short slot naming work!
    write_mini_slot_file(&slot_5_0, 5, 0, 2002, true);

    let slots = vec![(0, 0, slot_0_0), (5, 0, slot_5_0)];
    let (rel_dir, pack_rep) =
        env.pack_slot_release("rel1", 1, None, slots.clone(), 1_700_000_000, 1_700_604_800);
    assert_eq!(pack_rep.slot_count, 2);
    assert_eq!(pack_rep.op_count, 24);
    assert_eq!(
        pack_rep.total_patch_bytes,
        2 * QWEN4_MOE_NVFP4_MINI_V1.total_slot_bytes()
    );

    let vrep = verify_release(
        &rel_dir,
        &env.anchor_path,
        Some(&env.store_dir),
        Some(1_700_000_100),
    );
    assert!(vrep.ok, "verify failed: {:?}", vrep.reasons);

    let srep = splice_release(&SpliceOptions {
        release_dir: rel_dir.clone(),
        base_dir: env.base_dir.clone(),
        store_dir: env.store_dir.clone(),
        anchor_path: env.anchor_path.clone(),
        clone_policy: ClonePolicy::AllowCopy,
        now_secs: Some(1_700_000_100),
        failpoint: None,
    })
    .unwrap();
    assert_eq!(srep.status, SpliceStatus::Spliced);
    assert_eq!(srep.touched_shards.len(), 2); // shard 1 and shard 2 (slot 5:0 spans both!)
    assert_eq!(srep.untouched_shards.len(), 1); // shard 3 untouched!
    assert_eq!(
        read_current_output_root(&env.store_dir).unwrap().as_deref(),
        Some(pack_rep.output_root.as_str())
    );

    let committed = env.store_dir.join("releases").join(&pack_rep.output_root);
    assert_p1_and_p2(
        &env,
        &base_snapshot,
        &committed,
        &pack_rep.output_root,
        &slots,
    );
}

#[test]
fn p6_idempotent_resplice_exits_ok_before_seq_check() {
    let env = TestEnv::new("p6");
    let slot_5_0 = env.root.join("slot_5_0.safetensors");
    write_mini_slot_file(&slot_5_0, 5, 0, 5050, false);

    let (rel_dir, pack_rep) = env.pack_slot_release(
        "rel_seq7",
        7,
        None,
        vec![(5, 0, slot_5_0)],
        1_700_000_000,
        1_700_604_800,
    );

    let first = splice_release(&SpliceOptions {
        release_dir: rel_dir.clone(),
        base_dir: env.base_dir.clone(),
        store_dir: env.store_dir.clone(),
        anchor_path: env.anchor_path.clone(),
        clone_policy: ClonePolicy::AllowCopy,
        now_secs: Some(1_700_000_010),
        failpoint: None,
    })
    .unwrap();
    assert_eq!(first.status, SpliceStatus::Spliced);

    // Re-splicing the exact same release when anchor.current == release_digest MUST exit Ok
    // as AlreadyActive (idempotence check runs BEFORE seq > highest_seq replay check!).
    let second = splice_release(&SpliceOptions {
        release_dir: rel_dir,
        base_dir: env.base_dir.clone(),
        store_dir: env.store_dir.clone(),
        anchor_path: env.anchor_path.clone(),
        clone_policy: ClonePolicy::AllowCopy,
        now_secs: Some(1_700_000_020),
        failpoint: None,
    })
    .unwrap();
    assert_eq!(second.status, SpliceStatus::AlreadyActive);
    assert_eq!(second.release_digest, pack_rep.release_digest);
    assert_eq!(second.total_bytes_written, 0);

    let anchor = ChannelAnchor::load(&env.anchor_path, Some(&env.store_dir)).unwrap();
    assert_eq!(anchor.highest_seq, 7);
    assert_eq!(anchor.audit_log.len(), 2); // init + 1 splice (no duplicate audit entry!)
}

#[test]
fn p7_golden_12_row_nvfp4_offsets_and_clone_policy_and_statvfs() {
    // Part A: Exact 12-row golden test from Shaka Job 52C §2.2
    const HEADER_LEN: u64 = 2_352_152;
    const SHARD: &str = "model-00006-of-00011.safetensors";
    const PREFIX: &str = "model.language_model.layers.5.mlp.experts.0.";

    type GoldenRow<'a> = (&'a str, &'a str, &'a [u64], u64, u64, u64);
    let golden: [GoldenRow<'_>; 12] = [
        ("down_proj.input_scale", "F32", &[], 4, 31_004, 2_383_164),
        ("down_proj.weight_scale_2", "F32", &[], 4, 31_008, 2_383_168),
        ("gate_proj.input_scale", "F32", &[], 4, 31_012, 2_383_172),
        ("gate_proj.weight_scale_2", "F32", &[], 4, 31_016, 2_383_176),
        ("up_proj.input_scale", "F32", &[], 4, 31_020, 2_383_180),
        ("up_proj.weight_scale_2", "F32", &[], 4, 31_024, 2_383_184),
        (
            "down_proj.weight_scale",
            "F8_E4M3",
            &[2048, 32],
            65_536,
            2_720_819_852,
            2_723_172_012,
        ),
        (
            "gate_proj.weight_scale",
            "F8_E4M3",
            &[512, 128],
            65_536,
            2_720_885_388,
            2_723_237_548,
        ),
        (
            "up_proj.weight_scale",
            "F8_E4M3",
            &[512, 128],
            65_536,
            2_720_950_924,
            2_723_303_084,
        ),
        (
            "down_proj.weight",
            "U8",
            &[2048, 256],
            524_288,
            4_763_576_972,
            4_765_929_132,
        ),
        (
            "gate_proj.weight",
            "U8",
            &[512, 1024],
            524_288,
            4_764_101_260,
            4_766_453_420,
        ),
        (
            "up_proj.weight",
            "U8",
            &[512, 1024],
            524_288,
            4_764_625_548,
            4_766_977_708,
        ),
    ];

    let mut hdr_map = serde_json::Map::new();
    let mut weight_map = BTreeMap::new();
    for (suffix, dtype, shape, bytes, off0, _abs) in golden {
        let full = format!("{PREFIX}{suffix}");
        weight_map.insert(full.clone(), SHARD.to_string());
        hdr_map.insert(
            full,
            serde_json::json!({
                "dtype": dtype,
                "shape": shape,
                "data_offsets": [off0, off0 + bytes]
            }),
        );
    }
    let parsed = parse_header_bytes(
        HEADER_LEN,
        &serde_json::to_vec(&serde_json::Value::Object(hdr_map)).unwrap(),
    )
    .unwrap();
    let mut headers = BTreeMap::new();
    headers.insert(SHARD.to_string(), parsed);

    let map = resolve_slot_from_headers(&QWEN4_MOE_NVFP4_V1, 5, 0, &weight_map, &headers).unwrap();
    assert_eq!(map.total_bytes(), 1_769_496);
    for (loc, (suffix, _, _, bytes, _, expected_abs)) in map.entries.iter().zip(golden.iter()) {
        assert_eq!(loc.name, format!("{PREFIX}{suffix}"));
        assert_eq!(loc.byte_len, *bytes);
        assert_eq!(loc.abs_offset, *expected_abs);
    }

    // Part B: Clone / NoReflink / AllowCopy & statvfs behavior on host filesystem
    let env = TestEnv::new("p7clone");
    assert!(available_bytes(&env.root).unwrap() > 0);

    let probe_src = env.root.join("probe.src");
    let probe_dst = env.root.join("probe.dst");
    fs::write(&probe_src, vec![0xABu8; 4 * 1024 * 1024]).unwrap();

    let slot_5_0 = env.root.join("slot_5_0.safetensors");
    write_mini_slot_file(&slot_5_0, 5, 0, 7777, false);
    let (rel_dir, _) = env.pack_slot_release(
        "rel_p7",
        1,
        None,
        vec![(5, 0, slot_5_0)],
        1_700_000_000,
        1_700_604_800,
    );

    match clone_file(&probe_src, &probe_dst) {
        Ok(()) => {
            // Reflink-capable FS (APFS / XFS / btrfs): ReflinkOnly splice MUST succeed using Reflinked!
            let free_before = available_bytes(&env.root).unwrap();
            let rep = splice_release(&SpliceOptions {
                release_dir: rel_dir,
                base_dir: env.base_dir.clone(),
                store_dir: env.store_dir.clone(),
                anchor_path: env.anchor_path.clone(),
                clone_policy: ClonePolicy::ReflinkOnly,
                now_secs: Some(1_700_000_050),
                failpoint: None,
            })
            .unwrap();
            let free_after = available_bytes(&env.root).unwrap();
            for outcome in rep.touched_shards.values() {
                assert_eq!(*outcome, CloneOutcome::Reflinked);
            }
            for outcome in rep.untouched_shards.values() {
                assert_eq!(*outcome, CloneOutcome::Reflinked);
            }
            // Free-space delta should stay tiny relative to a multi-MB clone
            let delta = free_before.saturating_sub(free_after);
            assert!(
                delta < 4 * 1024 * 1024,
                "unexpected free-space delta {delta}"
            );
        }
        Err(CloneError::NoReflink { .. }) => {
            // Non-reflink FS (ext4 / tmpfs): ReflinkOnly MUST fail closed (zero silent copy!),
            // and AllowCopy MUST succeed, reporting Copied for touched shards & HardLinked for untouched!
            let err = splice_release(&SpliceOptions {
                release_dir: rel_dir.clone(),
                base_dir: env.base_dir.clone(),
                store_dir: env.store_dir.clone(),
                anchor_path: env.anchor_path.clone(),
                clone_policy: ClonePolicy::ReflinkOnly,
                now_secs: Some(1_700_000_050),
                failpoint: None,
            })
            .expect_err("ReflinkOnly must fail closed on non-reflink FS");
            assert!(
                matches!(err, SpliceError::Clone(CloneError::NoReflink { .. })),
                "expected NoReflink, got {err:?}"
            );

            let rep = splice_release(&SpliceOptions {
                release_dir: rel_dir,
                base_dir: env.base_dir.clone(),
                store_dir: env.store_dir.clone(),
                anchor_path: env.anchor_path.clone(),
                clone_policy: ClonePolicy::AllowCopy,
                now_secs: Some(1_700_000_050),
                failpoint: None,
            })
            .unwrap();
            assert_eq!(rep.status, SpliceStatus::Spliced);
            for outcome in rep.touched_shards.values() {
                assert!(matches!(outcome, CloneOutcome::Copied { bytes } if *bytes > 0));
            }
            for outcome in rep.untouched_shards.values() {
                assert!(matches!(
                    outcome,
                    CloneOutcome::HardLinked | CloneOutcome::Copied { .. }
                ));
            }
        }
        Err(other) => panic!("unexpected clone_file error: {other}"),
    }
}

#[test]
fn admit_readonly_table_and_recheck_catches_drift() {
    let env = TestEnv::new("admit_recheck");
    let tbl_path = base_table_path(&env.store_dir, &env.base_root);
    assert!(tbl_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&tbl_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o444, "table.bin must be read-only");
    }

    // --recheck on intact base passes
    let rep = admit_base(&env.base_dir, TEST_ADAPTER, &env.store_dir, true).unwrap();
    assert!(rep.rechecked);
    assert_eq!(rep.base_root, env.base_root_hex);

    // Mutate 1 byte in a base shard -> --recheck fails (new base_root is not admitted!)
    let shard3 = env.base_dir.join("model-00003-of-00003.safetensors");
    make_tree_writable(&shard3);
    let mut raw = fs::read(&shard3).unwrap();
    let last = raw.len() - 1;
    raw[last] ^= 0x01;
    fs::write(&shard3, &raw).unwrap();
    assert!(admit_base(&env.base_dir, TEST_ADAPTER, &env.store_dir, true).is_err());
}

#[test]
fn cli_end_to_end_full_lifecycle_and_secret_key_hygiene() {
    let bin = env!("CARGO_BIN_EXE_alex-expert");
    let env = TestEnv::new("cli_e2e");

    let cli_root = env.root.join("cli_run");
    let cli_store = cli_root.join("store");
    let cli_anchor = cli_root.join("ext").join("anchor.json");
    let cli_pub = cli_root.join("pub.json");
    let cli_sec = cli_root.join("sec.key");
    let slot_5_0 = cli_root.join("slot_5_0.safetensors");
    let slot_5_1 = cli_root.join("slot_5_1.safetensors");
    fs::create_dir_all(&cli_root).unwrap();
    write_mini_slot_file(&slot_5_0, 5, 0, 9100, false);
    write_mini_slot_file(&slot_5_1, 5, 1, 9200, false);

    // 1. keygen: writes 0600 sec.key, NEVER prints secret key material
    let out = Command::new(bin)
        .args([
            "keygen",
            "--out-pub",
            cli_pub.to_str().unwrap(),
            "--out-sec",
            cli_sec.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "keygen stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout_str = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout_str.contains("ml_dsa_87_sk"));
    assert!(!stdout_str.contains("slh_dsa_shake_256f_sk"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&cli_sec).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "sec.key must have mode 0600");
    }

    // 2. admit
    let out = Command::new(bin)
        .args([
            "admit",
            "--base-dir",
            env.base_dir.to_str().unwrap(),
            "--adapter",
            TEST_ADAPTER,
            "--store",
            cli_store.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "admit stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 3. anchor init
    let out = Command::new(bin)
        .args([
            "anchor",
            "init",
            "--anchor",
            cli_anchor.to_str().unwrap(),
            "--pub",
            cli_pub.to_str().unwrap(),
            "--channel",
            TEST_CHANNEL,
            "--store",
            cli_store.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "anchor init stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 4. pack seq 1 & seq 2
    let rel1 = cli_root.join("rel1");
    let out = Command::new(bin)
        .args([
            "pack",
            "--base-dir",
            env.base_dir.to_str().unwrap(),
            "--store",
            cli_store.to_str().unwrap(),
            "--adapter",
            TEST_ADAPTER,
            "--slot",
            &format!("5:0={}", slot_5_0.display()),
            "--channel",
            TEST_CHANNEL,
            "--seq",
            "1",
            "--expires-days",
            "7",
            "--sign-key-file",
            cli_sec.to_str().unwrap(),
            "--out",
            rel1.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "pack1 stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let p1: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let d1 = p1["release_digest"].as_str().unwrap().to_string();

    let rel2 = cli_root.join("rel2");
    let out = Command::new(bin)
        .args([
            "pack",
            "--base-dir",
            env.base_dir.to_str().unwrap(),
            "--store",
            cli_store.to_str().unwrap(),
            "--adapter",
            TEST_ADAPTER,
            "--slot",
            &format!("5:1={}", slot_5_1.display()),
            "--channel",
            TEST_CHANNEL,
            "--seq",
            "2",
            "--prev",
            &d1,
            "--expires-days",
            "7",
            "--sign-key-file",
            cli_sec.to_str().unwrap(),
            "--out",
            rel2.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "pack2 stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 5. verify rel1 -> exit 0
    let out = Command::new(bin)
        .args([
            "verify",
            rel1.to_str().unwrap(),
            "--anchor",
            cli_anchor.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let v1: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v1["ok"], serde_json::Value::Bool(true));

    // 6. splice rel1, re-splice rel1 (idempotent), splice rel2, rollback to rel1, status
    for rel in [&rel1, &rel1, &rel2] {
        let out = Command::new(bin)
            .args([
                "splice",
                rel.to_str().unwrap(),
                "--base-dir",
                env.base_dir.to_str().unwrap(),
                "--store",
                cli_store.to_str().unwrap(),
                "--anchor",
                cli_anchor.to_str().unwrap(),
                "--allow-copy",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "splice stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let out = Command::new(bin)
        .args([
            "rollback",
            "--store",
            cli_store.to_str().unwrap(),
            "--anchor",
            cli_anchor.to_str().unwrap(),
            "--to",
            &d1,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "rollback stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = Command::new(bin)
        .args([
            "status",
            "--store",
            cli_store.to_str().unwrap(),
            "--anchor",
            cli_anchor.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let st: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(st["highest_seq"], serde_json::Value::from(2));
    assert_eq!(st["current_release_digest"], serde_json::Value::String(d1));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4))]

    #[test]
    fn proptest_p1_p2_random_slot_bytes_and_short_vs_full_names(
        seed in any::<u64>(),
        use_short in any::<bool>(),
        pick_split in any::<bool>(),
    ) {
        let env = TestEnv::new("proptest_p1p2");
        let base_snapshot = snapshot_dir_files(&env.base_dir);

        let (layer, expert) = if pick_split { (5, 0) } else { (5, 1) };
        let slot_file = env.root.join("rand_slot.safetensors");
        write_mini_slot_file(&slot_file, layer, expert, seed, use_short);

        let slots = vec![(layer, expert, slot_file)];
        let (rel_dir, pack_rep) = env.pack_slot_release(
            "prop_rel",
            1,
            None,
            slots.clone(),
            1_700_000_000,
            1_700_604_800,
        );

        let srep = splice_release(&SpliceOptions {
            release_dir: rel_dir,
            base_dir: env.base_dir.clone(),
            store_dir: env.store_dir.clone(),
            anchor_path: env.anchor_path.clone(),
            clone_policy: ClonePolicy::AllowCopy,
            now_secs: Some(1_700_000_010),
            failpoint: None,
        }).unwrap();
        prop_assert_eq!(srep.status, SpliceStatus::Spliced);

        let committed = env.store_dir.join("releases").join(&pack_rep.output_root);
        assert_p1_and_p2(&env, &base_snapshot, &committed, &pack_rep.output_root, &slots);
    }
}
