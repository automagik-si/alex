mod common;

use alex_expert::adapter::{AdapterError, QWEN4_MOE_NVFP4_MINI_V1, QWEN4_MOE_NVFP4_V1};
use alex_expert::admit::AdmitError;
use alex_expert::anchor::{
    AnchorError, ChannelAnchor, load_public_key_file, load_signing_key_file,
    read_current_output_root, write_keypair_files,
};
use alex_expert::clone::ClonePolicy;
use alex_expert::oci::{
    EXPERT_SLOT_MEDIA_TYPE, OciIndex, OciManifest, format_sha256_digest, sha256_bytes, sha256_file,
    write_oci_release,
};
use alex_expert::splice::{
    PackOptions, SpliceError, SpliceOptions, pack_release, rollback_release, splice_release,
    verify_release,
};
use alex_expert::st_header::{TensorWriteSpec, write_safetensors_file};
use alex_expert::statement::{
    DigestAlg, ExpertStatement, MAX_PAYLOAD_LAYERS, PLAN_FORMAT_VERSION, PayloadLayerBinding,
    PlanLayerBinding, ReplaceTensorOp, STATEMENT_DOMAIN, STATEMENT_FORMAT_VERSION, SplicePlan,
    StatementError, TAG_ADAPTER_ID, TAG_BASE_ROOT, TAG_CHANNEL, TAG_DIGEST_ALG, TAG_EXPIRES,
    TAG_FORMAT_VERSION, TAG_NOT_BEFORE, TAG_OUTPUT_ROOT, TAG_PAYLOAD_LAYERS, TAG_PLAN_LAYER,
    TAG_PREV_RELEASE_DIGEST, TAG_PUBLISHER_PKS_HASH, TAG_SEQ, TAG_TOTAL_PATCH_BYTES, decode_hex_32,
};
use alex_vault::canon::{CanonEncoder, sha3_256};
use alex_vault::crypto::{SigDomain, hex_lower, sign_dual_pqc};
use common::{
    TEST_ADAPTER, TEST_CHANNEL, TestEnv, copy_dir_recursive, make_deterministic_bytes,
    make_tree_writable, tamper_oci_layer_flip_bit, write_mini_slot_file,
};
use std::fs;
use std::path::Path;

#[test]
fn p3_rejects_1bit_flip_in_statement_plan_and_payload_raw_and_rewritten_manifest() {
    let env = TestEnv::new("p3_flips");
    let slot_file = env.root.join("slot_5_0.safetensors");
    write_mini_slot_file(&slot_file, 5, 0, 1234, false);
    let (good_rel, _) = env.pack_slot_release(
        "good",
        1,
        None,
        vec![(5, 0, slot_file)],
        1_700_000_000,
        1_700_604_800,
    );

    // Sanity check: unmodified release passes verify
    assert!(
        verify_release(
            &good_rel,
            &env.anchor_path,
            Some(&env.store_dir),
            Some(1_700_000_010)
        )
        .ok
    );

    for (label, layer_idx, byte_off) in [
        ("statement", 0usize, 40usize),
        ("plan", 1usize, 10usize),
        ("payload", 2usize, 120usize),
    ] {
        for recompute_manifest in [false, true] {
            let tampered = env
                .root
                .join(format!("tampered_{label}_{recompute_manifest}"));
            copy_dir_recursive(&good_rel, &tampered);
            tamper_oci_layer_flip_bit(&tampered, layer_idx, byte_off, recompute_manifest);

            let vrep = verify_release(
                &tampered,
                &env.anchor_path,
                Some(&env.store_dir),
                Some(1_700_000_010),
            );
            assert!(
                !vrep.ok,
                "P3: 1-bit flip in {label} (recompute_manifest={recompute_manifest}) MUST be rejected"
            );

            let sres = splice_release(&SpliceOptions {
                release_dir: tampered,
                base_dir: env.base_dir.clone(),
                store_dir: env.store_dir.clone(),
                anchor_path: env.anchor_path.clone(),
                clone_policy: ClonePolicy::AllowCopy,
                now_secs: Some(1_700_000_010),
                failpoint: None,
            });
            assert!(
                sres.is_err(),
                "P3: splice MUST reject 1-bit flip in {label} (recompute_manifest={recompute_manifest})"
            );
        }
    }
}

#[test]
fn p3_rejects_wrong_anchor_key_and_cross_domain_signature() {
    let env = TestEnv::new("p3_keys");
    let slot_file = env.root.join("slot_5_0.safetensors");
    write_mini_slot_file(&slot_file, 5, 0, 2222, false);
    let (rel_dir, _) = env.pack_slot_release(
        "rel_key",
        1,
        None,
        vec![(5, 0, slot_file.clone())],
        1_700_000_000,
        1_700_604_800,
    );

    // 1. Different anchor keypair MUST reject
    let other_pub = env.root.join("other_pub.json");
    let other_sec = env.root.join("other_sec.key");
    write_keypair_files(&other_pub, &other_sec).unwrap();
    let other_anchor = env.anchor_dir.join("other.anchor.json");
    let other_pk = load_public_key_file(&other_pub).unwrap();
    ChannelAnchor::init(
        &other_anchor,
        other_pk.publisher_pks,
        TEST_CHANNEL,
        Some(&env.store_dir),
    )
    .unwrap();

    let vrep = verify_release(
        &rel_dir,
        &other_anchor,
        Some(&env.store_dir),
        Some(1_700_000_010),
    );
    assert!(!vrep.ok, "P3: wrong anchor key MUST be rejected");

    // 2. Signature produced under SigDomain::Manifest instead of SigDomain::ExpertRelease MUST reject
    let (_, sks) = load_signing_key_file(&env.sec_path).unwrap();
    let cross_rel = env.root.join("cross_domain_rel");
    copy_dir_recursive(&rel_dir, &cross_rel);
    let blobs = cross_rel.join("blobs").join("sha256");
    let index_path = cross_rel.join("index.json");
    let mut index: OciIndex = serde_json::from_slice(&fs::read(&index_path).unwrap()).unwrap();
    let m_hex = index.manifests[0]
        .digest
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();
    let mut manifest: OciManifest =
        serde_json::from_slice(&fs::read(blobs.join(&m_hex)).unwrap()).unwrap();
    let stmt_hex = manifest.layers[0].digest.strip_prefix("sha256:").unwrap();
    let raw_stmt = fs::read(blobs.join(stmt_hex)).unwrap();

    let wrong_domain_sig = sign_dual_pqc(&sks, SigDomain::Manifest, &raw_stmt).unwrap();
    let cfg_hex = manifest
        .config
        .digest
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();
    let mut cfg_val: serde_json::Value =
        serde_json::from_slice(&fs::read(blobs.join(&cfg_hex)).unwrap()).unwrap();
    cfg_val["signature"] = serde_json::to_value(&wrong_domain_sig).unwrap();
    let new_cfg = serde_json::to_vec_pretty(&cfg_val).unwrap();
    let new_cfg_sha = sha256_bytes(&new_cfg);
    fs::write(blobs.join(hex_lower(&new_cfg_sha)), &new_cfg).unwrap();
    manifest.config.digest = format_sha256_digest(&new_cfg_sha);
    manifest.config.size = new_cfg.len() as u64;

    let new_m = serde_json::to_vec_pretty(&manifest).unwrap();
    let new_m_sha = sha256_bytes(&new_m);
    fs::write(blobs.join(hex_lower(&new_m_sha)), &new_m).unwrap();
    index.manifests[0].digest = format_sha256_digest(&new_m_sha);
    index.manifests[0].size = new_m.len() as u64;
    fs::write(&index_path, serde_json::to_vec_pretty(&index).unwrap()).unwrap();

    let vrep = verify_release(
        &cross_rel,
        &env.anchor_path,
        Some(&env.store_dir),
        Some(1_700_000_010),
    );
    assert!(
        !vrep.ok,
        "P3: SigDomain::Manifest signature MUST be rejected for ExpertRelease"
    );
}

#[test]
fn p3_rejects_seq_replay_and_expired_and_not_yet_valid() {
    let env = TestEnv::new("p3_seq_exp");
    let slot_a = env.root.join("slot_a.safetensors");
    let slot_b = env.root.join("slot_b.safetensors");
    write_mini_slot_file(&slot_a, 5, 0, 3100, false);
    write_mini_slot_file(&slot_b, 5, 0, 3200, false);

    let (rel_seq5, _) = env.pack_slot_release(
        "seq5",
        5,
        None,
        vec![(5, 0, slot_a)],
        1_700_000_000,
        1_700_001_000,
    );

    // Not yet valid (now < not_before) -> rejected
    let v_early = verify_release(
        &rel_seq5,
        &env.anchor_path,
        Some(&env.store_dir),
        Some(1_699_999_999),
    );
    assert!(!v_early.ok);

    // Expired (now >= expires) -> rejected
    let v_exp = verify_release(
        &rel_seq5,
        &env.anchor_path,
        Some(&env.store_dir),
        Some(1_700_001_000),
    );
    assert!(!v_exp.ok);

    // Splice seq=5 at valid time -> succeeds
    splice_release(&SpliceOptions {
        release_dir: rel_seq5,
        base_dir: env.base_dir.clone(),
        store_dir: env.store_dir.clone(),
        anchor_path: env.anchor_path.clone(),
        clone_policy: ClonePolicy::AllowCopy,
        now_secs: Some(1_700_000_500),
        failpoint: None,
    })
    .unwrap();

    // Different release with seq == highest (5) -> rejected
    let (rel_dup5, _) = env.pack_slot_release(
        "dup5",
        5,
        None,
        vec![(5, 0, slot_b.clone())],
        1_700_000_000,
        1_700_001_000,
    );
    let err = splice_release(&SpliceOptions {
        release_dir: rel_dup5,
        base_dir: env.base_dir.clone(),
        store_dir: env.store_dir.clone(),
        anchor_path: env.anchor_path.clone(),
        clone_policy: ClonePolicy::AllowCopy,
        now_secs: Some(1_700_000_500),
        failpoint: None,
    })
    .expect_err("seq == highest_seq for different release MUST be rejected");
    assert!(matches!(err, SpliceError::SequenceReplay { .. }));

    // Lower seq (4 < 5) -> rejected
    let (rel_seq4, _) = env.pack_slot_release(
        "seq4",
        4,
        None,
        vec![(5, 0, slot_b)],
        1_700_000_000,
        1_700_001_000,
    );
    let err = splice_release(&SpliceOptions {
        release_dir: rel_seq4,
        base_dir: env.base_dir.clone(),
        store_dir: env.store_dir.clone(),
        anchor_path: env.anchor_path.clone(),
        clone_policy: ClonePolicy::AllowCopy,
        now_secs: Some(1_700_000_500),
        failpoint: None,
    })
    .expect_err("seq < highest_seq MUST be rejected");
    assert!(matches!(err, SpliceError::SequenceReplay { .. }));
}

struct CustomReleaseSpec<'a> {
    out_dir: &'a Path,
    adapter_id: &'a str,
    slot_layer: u32,
    slot_expert: u32,
    payload_path: &'a Path,
    ops: Vec<ReplaceTensorOp>,
    total_patch_bytes: u64,
    seq: u64,
}

/// Helper to forge a syntactically signed OCI release with custom slot payload & plan (for testing
/// verifier rejection of bad slot bounds, 11/12 tensors, dtype mismatch, shape mismatch, etc.).
fn write_signed_custom_release(env: &TestEnv, spec: CustomReleaseSpec<'_>) {
    let (pks, sks) = load_signing_key_file(&env.sec_path).unwrap();
    let (blob_sha, blob_size) = sha256_file(spec.payload_path).unwrap();

    let plan = SplicePlan {
        format_version: PLAN_FORMAT_VERSION,
        adapter_id: spec.adapter_id.to_string(),
        digest_alg: "sha3-256".into(),
        ops: spec.ops,
    };
    let raw_plan = serde_json::to_vec_pretty(&plan).unwrap();
    let stmt = ExpertStatement {
        format_version: STATEMENT_FORMAT_VERSION,
        channel: TEST_CHANNEL.into(),
        seq: spec.seq,
        prev_release_digest: None,
        publisher_pks_hash: decode_hex_32(&pks.canonical_hash_hex()).unwrap(),
        not_before: 1_700_000_000,
        expires: 1_700_604_800,
        adapter_id: spec.adapter_id.to_string(),
        base_root: env.base_root,
        output_root: [0x99; 32],
        plan_layer: PlanLayerBinding {
            sha256: sha256_bytes(&raw_plan),
            size: raw_plan.len() as u64,
            content_digest: sha3_256(&raw_plan),
        },
        payload_layers: vec![PayloadLayerBinding {
            slot_layer: spec.slot_layer,
            slot_expert: spec.slot_expert,
            media_type: EXPERT_SLOT_MEDIA_TYPE.into(),
            sha256: blob_sha,
            size: blob_size,
        }],
        total_patch_bytes: spec.total_patch_bytes,
        digest_alg: DigestAlg::Sha3_256,
    };
    let (raw_stmt, sig) = stmt.sign(&sks).unwrap();
    write_oci_release(
        spec.out_dir,
        &raw_stmt,
        &sig,
        &raw_plan,
        &[(
            spec.slot_layer,
            spec.slot_expert,
            spec.payload_path.to_path_buf(),
        )],
    )
    .unwrap();
}

#[test]
fn p3_rejects_slot_out_of_bounds_mini_and_prod_adapters() {
    let env = TestEnv::new("p3_oob");

    // 1. Production adapter bounds check (layer >= 40, expert >= 256)
    assert!(matches!(
        QWEN4_MOE_NVFP4_V1.validate_slot_coords(40, 0),
        Err(AdapterError::LayerOutOfBounds { .. })
    ));
    assert!(matches!(
        QWEN4_MOE_NVFP4_V1.validate_slot_coords(0, 256),
        Err(AdapterError::ExpertOutOfBounds { .. })
    ));

    // 2. Signed release targeting out-of-bounds slot (layer=8, expert=0 for mini adapter) -> rejected
    let dummy_slot = env.root.join("dummy_slot.safetensors");
    write_mini_slot_file(&dummy_slot, 5, 0, 11, true);
    let oob_dir = env.root.join("rel_oob");
    write_signed_custom_release(
        &env,
        CustomReleaseSpec {
            out_dir: &oob_dir,
            adapter_id: TEST_ADAPTER,
            slot_layer: 8,
            slot_expert: 0,
            payload_path: &dummy_slot,
            ops: vec![],
            total_patch_bytes: 4,
            seq: 1,
        },
    );
    let vrep = verify_release(
        &oob_dir,
        &env.anchor_path,
        Some(&env.store_dir),
        Some(1_700_000_010),
    );
    assert!(!vrep.ok, "P3: out-of-bounds slot MUST be rejected");
}

#[test]
fn p3_rejects_11_of_12_tensors() {
    let env = TestEnv::new("p3_11_of_12");
    let expected = QWEN4_MOE_NVFP4_MINI_V1.slot_tensors(5, 0).unwrap();
    let eleven_path = env.root.join("eleven.safetensors");
    let eleven_data: Vec<(String, &'static str, &'static [u64], Vec<u8>)> = expected[..11]
        .iter()
        .enumerate()
        .map(|(i, t)| {
            (
                t.full_name.clone(),
                t.dtype,
                t.shape,
                make_deterministic_bytes(i as u64, t.byte_len as usize),
            )
        })
        .collect();
    let specs11: Vec<TensorWriteSpec<'_>> = eleven_data
        .iter()
        .map(|(n, d, s, b)| TensorWriteSpec {
            name: n,
            dtype: d,
            shape: s,
            data: b,
        })
        .collect();
    write_safetensors_file(&eleven_path, &specs11).unwrap();

    assert!(
        pack_release(&PackOptions {
            base_dir: env.base_dir.clone(),
            store_dir: env.store_dir.clone(),
            base_root: Some(env.base_root),
            adapter_id: TEST_ADAPTER.into(),
            slots: vec![(5, 0, eleven_path.clone())],
            channel: TEST_CHANNEL.into(),
            seq: 1,
            prev_release_digest: None,
            not_before: 1_700_000_000,
            expires: 1_700_604_800,
            sign_key_file: env.sec_path.clone(),
            out_dir: env.root.join("pack_11_fail"),
        })
        .is_err()
    );

    let (eleven_sha, _) = sha256_file(&eleven_path).unwrap();
    let ops11: Vec<ReplaceTensorOp> = eleven_data
        .iter()
        .map(|(n, d, s, b)| ReplaceTensorOp {
            op: "replace_tensor".into(),
            layer: 5,
            expert: 0,
            tensor_name: n.clone(),
            dtype: (*d).into(),
            shape: s.to_vec(),
            byte_len: b.len() as u64,
            pre_digest: hex_lower(&[0x11; 32]),
            post_digest: hex_lower(&sha3_256(b)),
            payload_blob_sha256: hex_lower(&eleven_sha),
        })
        .collect();
    let rel11 = env.root.join("rel_11_of_12");
    write_signed_custom_release(
        &env,
        CustomReleaseSpec {
            out_dir: &rel11,
            adapter_id: TEST_ADAPTER,
            slot_layer: 5,
            slot_expert: 0,
            payload_path: &eleven_path,
            ops: ops11,
            total_patch_bytes: 100,
            seq: 1,
        },
    );
    assert!(
        !verify_release(
            &rel11,
            &env.anchor_path,
            Some(&env.store_dir),
            Some(1_700_000_010)
        )
        .ok,
        "P3: 11 of 12 tensors MUST be rejected"
    );
}

#[test]
fn p3_rejects_dtype_mismatch() {
    let env = TestEnv::new("p3_dtype");
    let expected = QWEN4_MOE_NVFP4_MINI_V1.slot_tensors(5, 0).unwrap();
    let bad_dtype_path = env.root.join("bad_dtype.safetensors");
    let bad_dtype_data: Vec<(String, &'static str, &'static [u64], Vec<u8>)> = expected
        .iter()
        .enumerate()
        .map(|(i, t)| {
            let dt = if i == 0 { "I32" } else { t.dtype };
            (
                t.full_name.clone(),
                dt,
                t.shape,
                make_deterministic_bytes(i as u64 + 9, t.byte_len as usize),
            )
        })
        .collect();
    let specs_dt: Vec<TensorWriteSpec<'_>> = bad_dtype_data
        .iter()
        .map(|(n, d, s, b)| TensorWriteSpec {
            name: n,
            dtype: d,
            shape: s,
            data: b,
        })
        .collect();
    write_safetensors_file(&bad_dtype_path, &specs_dt).unwrap();
    let (dt_sha, _) = sha256_file(&bad_dtype_path).unwrap();
    let ops_dt: Vec<ReplaceTensorOp> = bad_dtype_data
        .iter()
        .map(|(n, d, s, b)| ReplaceTensorOp {
            op: "replace_tensor".into(),
            layer: 5,
            expert: 0,
            tensor_name: n.clone(),
            dtype: (*d).into(),
            shape: s.to_vec(),
            byte_len: b.len() as u64,
            pre_digest: hex_lower(&[0x11; 32]),
            post_digest: hex_lower(&sha3_256(b)),
            payload_blob_sha256: hex_lower(&dt_sha),
        })
        .collect();
    let rel_dt = env.root.join("rel_bad_dtype");
    write_signed_custom_release(
        &env,
        CustomReleaseSpec {
            out_dir: &rel_dt,
            adapter_id: TEST_ADAPTER,
            slot_layer: 5,
            slot_expert: 0,
            payload_path: &bad_dtype_path,
            ops: ops_dt,
            total_patch_bytes: QWEN4_MOE_NVFP4_MINI_V1.total_slot_bytes(),
            seq: 1,
        },
    );
    assert!(
        !verify_release(
            &rel_dt,
            &env.anchor_path,
            Some(&env.store_dir),
            Some(1_700_000_010)
        )
        .ok,
        "P3: dtype mismatch MUST be rejected"
    );
}

#[test]
fn p3_rejects_shape_mismatch() {
    let env = TestEnv::new("p3_shape");
    let expected = QWEN4_MOE_NVFP4_MINI_V1.slot_tensors(5, 0).unwrap();
    let bad_shape_path = env.root.join("bad_shape.safetensors");
    let bad_shape_data: Vec<(String, &'static str, Vec<u64>, Vec<u8>)> = expected
        .iter()
        .enumerate()
        .map(|(i, t)| {
            let sh = if i == 6 {
                vec![32, 2]
            } else {
                t.shape.to_vec()
            };
            (
                t.full_name.clone(),
                t.dtype,
                sh,
                make_deterministic_bytes(i as u64 + 19, t.byte_len as usize),
            )
        })
        .collect();
    let specs_sh: Vec<TensorWriteSpec<'_>> = bad_shape_data
        .iter()
        .map(|(n, d, s, b)| TensorWriteSpec {
            name: n,
            dtype: d,
            shape: s.as_slice(),
            data: b,
        })
        .collect();
    write_safetensors_file(&bad_shape_path, &specs_sh).unwrap();
    let (sh_sha, _) = sha256_file(&bad_shape_path).unwrap();
    let ops_sh: Vec<ReplaceTensorOp> = bad_shape_data
        .iter()
        .map(|(n, d, s, b)| ReplaceTensorOp {
            op: "replace_tensor".into(),
            layer: 5,
            expert: 0,
            tensor_name: n.clone(),
            dtype: (*d).into(),
            shape: s.clone(),
            byte_len: b.len() as u64,
            pre_digest: hex_lower(&[0x11; 32]),
            post_digest: hex_lower(&sha3_256(b)),
            payload_blob_sha256: hex_lower(&sh_sha),
        })
        .collect();
    let rel_sh = env.root.join("rel_bad_shape");
    write_signed_custom_release(
        &env,
        CustomReleaseSpec {
            out_dir: &rel_sh,
            adapter_id: TEST_ADAPTER,
            slot_layer: 5,
            slot_expert: 0,
            payload_path: &bad_shape_path,
            ops: ops_sh,
            total_patch_bytes: QWEN4_MOE_NVFP4_MINI_V1.total_slot_bytes(),
            seq: 1,
        },
    );
    assert!(
        !verify_release(
            &rel_sh,
            &env.anchor_path,
            Some(&env.store_dir),
            Some(1_700_000_010)
        )
        .ok,
        "P3: shape mismatch (even with identical byte count) MUST be rejected"
    );
}

#[test]
fn p3_rejects_pre_mismatch_wrong_base_and_unknown_tag_and_oci_bijection_and_missing_table() {
    let env = TestEnv::new("p3_pre_tag_oci");
    let slot_file = env.root.join("slot_5_0.safetensors");
    write_mini_slot_file(&slot_file, 5, 0, 4444, false);
    let (rel_dir, _) = env.pack_slot_release(
        "rel_pre",
        1,
        None,
        vec![(5, 0, slot_file)],
        1_700_000_000,
        1_700_604_800,
    );

    // 1. Pre-digest mismatch (wrong base checkpoint on disk with mutated tensor!) -> rejected
    let wrong_base = env.root.join("wrong_base_hf");
    common::create_synthetic_mini_base(&wrong_base, 9999);
    let err = splice_release(&SpliceOptions {
        release_dir: rel_dir.clone(),
        base_dir: wrong_base,
        store_dir: env.store_dir.clone(),
        anchor_path: env.anchor_path.clone(),
        clone_policy: ClonePolicy::AllowCopy,
        now_secs: Some(1_700_000_010),
        failpoint: None,
    })
    .expect_err("P3: wrong base (pre mismatch) MUST be rejected");
    assert!(matches!(err, SpliceError::PreDigestMismatch { .. }));

    // 2. Unknown tag / out-of-order tag / cap overflow in canonical binary statement -> rejected
    let mut enc = CanonEncoder::new(STATEMENT_DOMAIN);
    enc.field_u32(TAG_FORMAT_VERSION, 1);
    enc.field_str(TAG_CHANNEL, TEST_CHANNEL);
    enc.field_u64(TAG_SEQ, 1);
    enc.field_bytes(TAG_PREV_RELEASE_DIGEST, &[0]);
    enc.field_bytes(TAG_PUBLISHER_PKS_HASH, &[0x11; 32]);
    enc.field_u64(TAG_NOT_BEFORE, 100);
    enc.field_u64(TAG_EXPIRES, 200);
    enc.field_str(TAG_ADAPTER_ID, TEST_ADAPTER);
    enc.field_bytes(TAG_BASE_ROOT, &[0x22; 32]);
    enc.field_bytes(TAG_OUTPUT_ROOT, &[0x33; 32]);
    let mut pb = [0u8; 72];
    pb[39] = 16;
    enc.field_bytes(TAG_PLAN_LAYER, &pb);
    enc.field_bytes(
        TAG_PAYLOAD_LAYERS,
        &((MAX_PAYLOAD_LAYERS as u32) + 1).to_be_bytes(),
    );
    enc.field_u64(TAG_TOTAL_PATCH_BYTES, 4);
    enc.field_bytes(TAG_DIGEST_ALG, &[0]);
    assert!(matches!(
        ExpertStatement::decode_strict(&enc.into_bytes()),
        Err(StatementError::CapOverflow { .. })
    ));

    let mut enc_unknown = CanonEncoder::new(STATEMENT_DOMAIN);
    enc_unknown.field_u32(TAG_FORMAT_VERSION, 1);
    enc_unknown.field_u32(6, 123); // tag 6 is NOT in v1 allowed set!
    assert!(matches!(
        ExpertStatement::decode_strict(&enc_unknown.into_bytes()),
        Err(StatementError::UnknownTag(6))
    ));

    // 3. OCI bijection violation (duplicate/extra layer appended to manifest.json) -> rejected
    let extra_layer_rel = env.root.join("extra_layer_rel");
    copy_dir_recursive(&rel_dir, &extra_layer_rel);
    let blobs = extra_layer_rel.join("blobs").join("sha256");
    let index_path = extra_layer_rel.join("index.json");
    let mut index: OciIndex = serde_json::from_slice(&fs::read(&index_path).unwrap()).unwrap();
    let m_hex = index.manifests[0]
        .digest
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();
    let mut manifest: OciManifest =
        serde_json::from_slice(&fs::read(blobs.join(&m_hex)).unwrap()).unwrap();
    let dup = manifest.layers[2].clone();
    manifest.layers.push(dup);
    let new_m = serde_json::to_vec_pretty(&manifest).unwrap();
    let new_m_sha = sha256_bytes(&new_m);
    fs::write(blobs.join(hex_lower(&new_m_sha)), &new_m).unwrap();
    index.manifests[0].digest = format_sha256_digest(&new_m_sha);
    index.manifests[0].size = new_m.len() as u64;
    fs::write(&index_path, serde_json::to_vec_pretty(&index).unwrap()).unwrap();
    assert!(
        !verify_release(
            &extra_layer_rel,
            &env.anchor_path,
            Some(&env.store_dir),
            Some(1_700_000_010)
        )
        .ok,
        "P3: extra OCI layer MUST fail bijection check"
    );

    // 4. Missing admitted base table -> refused (NEVER silently rehashed!)
    let empty_store = env.root.join("empty_store");
    let err = splice_release(&SpliceOptions {
        release_dir: rel_dir,
        base_dir: env.base_dir.clone(),
        store_dir: empty_store,
        anchor_path: env.anchor_path.clone(),
        clone_policy: ClonePolicy::AllowCopy,
        now_secs: Some(1_700_000_010),
        failpoint: None,
    })
    .expect_err("missing admitted table MUST fail closed");
    assert!(matches!(
        err,
        SpliceError::Admit(AdmitError::BaseNotAdmitted { .. })
    ));
}

#[test]
fn p3_anchor_fail_closed_missing_and_strictly_outside_store() {
    let env = TestEnv::new("p3_anchor_bounds");
    let pub_file = load_public_key_file(&env.pub_path).unwrap();

    // Missing anchor fails closed
    let missing = env.anchor_dir.join("does_not_exist.json");
    assert!(matches!(
        ChannelAnchor::load(&missing, Some(&env.store_dir)),
        Err(AnchorError::Missing(_))
    ));

    // Anchor directly inside --store -> rejected
    let inside = env.store_dir.join("anchor.json");
    assert!(matches!(
        ChannelAnchor::init(
            &inside,
            pub_file.publisher_pks.clone(),
            TEST_CHANNEL,
            Some(&env.store_dir)
        ),
        Err(AnchorError::Containment(_))
    ));

    // Anchor via `..` traversal into --store -> rejected
    let traversal = env
        .anchor_dir
        .join("..")
        .join("store")
        .join("nested")
        .join("anchor.json");
    assert!(matches!(
        ChannelAnchor::init(
            &traversal,
            pub_file.publisher_pks.clone(),
            TEST_CHANNEL,
            Some(&env.store_dir)
        ),
        Err(AnchorError::Containment(_))
    ));

    // Anchor symlink pointing into --store -> rejected
    #[cfg(unix)]
    {
        let link = env.anchor_dir.join("sneaky_link.json");
        std::os::unix::fs::symlink(env.store_dir.join("sneaky.json"), &link).unwrap();
        assert!(matches!(
            ChannelAnchor::init(
                &link,
                pub_file.publisher_pks,
                TEST_CHANNEL,
                Some(&env.store_dir)
            ),
            Err(AnchorError::Containment(_))
        ));
    }

    // Re-running anchor init on existing anchor -> rejected (no rollback reset!)
    let pub2 = load_public_key_file(&env.pub_path).unwrap();
    assert!(matches!(
        ChannelAnchor::init(
            &env.anchor_path,
            pub2.publisher_pks,
            TEST_CHANNEL,
            Some(&env.store_dir)
        ),
        Err(AnchorError::AlreadyExists(_))
    ));
}

#[test]
fn p5_rollback_to_accepted_releases_and_reject_old_seq_from_release_dir() {
    let env = TestEnv::new("p5_rollback");
    let slot_r1 = env.root.join("slot_r1.safetensors");
    let slot_r2 = env.root.join("slot_r2.safetensors");
    let slot_r1_alt = env.root.join("slot_r1_alt.safetensors");
    write_mini_slot_file(&slot_r1, 5, 0, 101, false);
    write_mini_slot_file(&slot_r2, 5, 0, 202, false);
    write_mini_slot_file(&slot_r1_alt, 5, 0, 303, false);

    let (dir_r1, rep_r1) = env.pack_slot_release(
        "r1",
        1,
        None,
        vec![(5, 0, slot_r1)],
        1_700_000_000,
        1_700_604_800,
    );
    let r1_bytes = decode_hex_32(&rep_r1.release_digest).unwrap();
    let (dir_r2, rep_r2) = env.pack_slot_release(
        "r2",
        2,
        Some(r1_bytes),
        vec![(5, 0, slot_r2)],
        1_700_000_000,
        1_700_604_800,
    );
    let (dir_r1_alt, _) = env.pack_slot_release(
        "r1_alt",
        1,
        None,
        vec![(5, 0, slot_r1_alt)],
        1_700_000_000,
        1_700_604_800,
    );

    // Splice R1 (seq 1), then R2 (seq 2)
    splice_release(&SpliceOptions {
        release_dir: dir_r1.clone(),
        base_dir: env.base_dir.clone(),
        store_dir: env.store_dir.clone(),
        anchor_path: env.anchor_path.clone(),
        clone_policy: ClonePolicy::AllowCopy,
        now_secs: Some(1_700_000_010),
        failpoint: None,
    })
    .unwrap();
    splice_release(&SpliceOptions {
        release_dir: dir_r2.clone(),
        base_dir: env.base_dir.clone(),
        store_dir: env.store_dir.clone(),
        anchor_path: env.anchor_path.clone(),
        clone_policy: ClonePolicy::AllowCopy,
        now_secs: Some(1_700_000_020),
        failpoint: None,
    })
    .unwrap();

    // While at R2, attempting to splice old R1 dir (seq 1 <= 2) MUST be rejected!
    let err = splice_release(&SpliceOptions {
        release_dir: dir_r1,
        base_dir: env.base_dir.clone(),
        store_dir: env.store_dir.clone(),
        anchor_path: env.anchor_path.clone(),
        clone_policy: ClonePolicy::AllowCopy,
        now_secs: Some(1_700_000_030),
        failpoint: None,
    })
    .expect_err("re-accepting old seq from release dir MUST be rejected");
    assert!(matches!(
        err,
        SpliceError::SequenceReplay {
            release_seq: 1,
            highest_seq: 2
        }
    ));

    // Local rollback to accepted R1 works, keeps highest_seq == 2, appends audit line
    let rb = rollback_release(&env.store_dir, &env.anchor_path, &rep_r1.release_digest).unwrap();
    assert_eq!(rb.highest_seq, 2);
    assert_eq!(rb.to_release_digest, rep_r1.release_digest);
    assert_eq!(rb.audit_entry.action, "rollback");
    assert_eq!(
        read_current_output_root(&env.store_dir).unwrap().as_deref(),
        Some(rep_r1.output_root.as_str())
    );

    // After rolling back to R1, re-accepting an old seq (seq 1 alt OR seq 2 dir) via `splice` is REJECTED!
    for old_dir in [dir_r1_alt, dir_r2] {
        let err = splice_release(&SpliceOptions {
            release_dir: old_dir,
            base_dir: env.base_dir.clone(),
            store_dir: env.store_dir.clone(),
            anchor_path: env.anchor_path.clone(),
            clone_policy: ClonePolicy::AllowCopy,
            now_secs: Some(1_700_000_040),
            failpoint: None,
        })
        .expect_err("re-accepting old seq <= highest_seq after rollback MUST be rejected");
        assert!(matches!(err, SpliceError::SequenceReplay { .. }));
    }

    // Rollback to unknown release digest MUST be rejected
    assert!(matches!(
        rollback_release(&env.store_dir, &env.anchor_path, &hex_lower(&[0xFF; 32])),
        Err(SpliceError::UnknownRollbackTarget(_))
    ));

    // Rollback forward to accepted R2 works cleanly
    let rb2 = rollback_release(&env.store_dir, &env.anchor_path, &rep_r2.release_digest).unwrap();
    assert_eq!(rb2.highest_seq, 2);
    assert_eq!(
        read_current_output_root(&env.store_dir).unwrap().as_deref(),
        Some(rep_r2.output_root.as_str())
    );
    make_tree_writable(&env.root);
}
