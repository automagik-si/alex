//! Tier 0 whole-slot `ReplaceTensor` pack, verify, 7-step crash-safe splice, rollback, and status.

use crate::adapter::{AdapterError, NVFP4_SLOT_TENSOR_COUNT, ResolvedSlotTensor, lookup_adapter};
use crate::admit::{
    AdmitError, hash_file_range_sha3_256, list_admitted_bases, load_admitted_table,
    resolve_admitted_table,
};
use crate::anchor::{
    AcceptedReleaseRecord, AnchorAuditEntry, AnchorError, ChannelAnchor,
    enforce_anchor_outside_store, fsync_dir, load_signing_key_file, now_unix_secs,
    read_current_output_root, swap_current_symlink,
};
use crate::clone::{
    CloneError, CloneOutcome, ClonePolicy, available_bytes, stage_touched_shard,
    stage_untouched_shard,
};
use crate::oci::{
    EXPERT_SLOT_MEDIA_TYPE, OciError, VerifiedOciRelease, load_and_verify_oci_release,
    read_oci_statement_and_sig, sha256_bytes, sha256_file, write_oci_release,
};
use crate::offsets::{OffsetError, SlotMap, load_index, resolve_slot_from_dir};
use crate::st_header::{StHeaderError, abs_offset, read_and_validate_header};
use crate::statement::{
    DigestAlg, ExpertStatement, MAX_PLAN_OPS, PLAN_FORMAT_VERSION, PayloadLayerBinding,
    PlanLayerBinding, ReplaceTensorOp, STATEMENT_FORMAT_VERSION, SplicePlan, StatementError,
    decode_hex_32, validate_channel_name, verify_statement_signature,
};
use alex_vault::canon::sha3_256;
use alex_vault::crypto::{hex_lower, random_bytes_32};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::time::Instant;
use thiserror::Error;

const IO_CHUNK_BYTES: usize = 1024 * 1024;

/// Injectable crash failpoints for P4 crash-safety testing (one after each step of splice).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpliceFailpoint {
    AfterVerify,
    AfterPreCheck,
    AfterClone,
    AfterPwrite,
    AfterPostCheck,
    AfterFsync,
    AfterRenameRelease,
    AfterAnchorUpdate,
    AfterSymlinkSwap,
}

#[derive(Debug, Error)]
pub enum SpliceError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Adapter(#[from] AdapterError),
    #[error(transparent)]
    Offset(#[from] OffsetError),
    #[error(transparent)]
    Header(#[from] StHeaderError),
    #[error(transparent)]
    Admit(#[from] AdmitError),
    #[error(transparent)]
    Statement(#[from] StatementError),
    #[error(transparent)]
    Oci(#[from] OciError),
    #[error(transparent)]
    Clone(#[from] CloneError),
    #[error(transparent)]
    Anchor(#[from] AnchorError),
    #[error("verification failed: {0}")]
    VerificationFailed(String),
    #[error("unsupported digest algorithm `{0}` in Tier 0 spike")]
    UnsupportedDigestAlg(String),
    #[error("channel mismatch: anchor pins `{anchor}`, release targets `{release}`")]
    ChannelMismatch { anchor: String, release: String },
    #[error(
        "replay or rollback sequence rejected: release seq {release_seq} <= anchor highest_seq {highest_seq}"
    )]
    SequenceReplay { release_seq: u64, highest_seq: u64 },
    #[error("release is not yet valid: now ({now}) < not_before ({not_before})")]
    NotYetValid { now: u64, not_before: u64 },
    #[error("release is expired: now ({now}) >= expires ({expires})")]
    Expired { now: u64, expires: u64 },
    #[error("adapter mismatch: base table uses `{base_adapter}`, statement uses `{stmt_adapter}`")]
    AdapterMismatch {
        base_adapter: String,
        stmt_adapter: String,
    },
    #[error(
        "pre-check SHA3-256 mismatch on base tensor `{tensor}`: expected {expected}, found {actual}"
    )]
    PreDigestMismatch {
        tensor: String,
        expected: String,
        actual: String,
    },
    #[error(
        "post-check SHA3-256 mismatch on spliced tensor `{tensor}`: expected {expected}, found {actual}"
    )]
    PostDigestMismatch {
        tensor: String,
        expected: String,
        actual: String,
    },
    #[error("output_root mismatch: statement commits {expected}, recomputed {actual}")]
    OutputRootMismatch { expected: String, actual: String },
    #[error("invalid pack arguments: {0}")]
    InvalidArgs(String),
    #[error("release `{0}` is not in channel anchor's accepted release history")]
    UnknownRollbackTarget(String),
    #[error("injected crash failpoint triggered: {0:?}")]
    InjectedFailpoint(SpliceFailpoint),
}

/// Options for [`pack_release`].
#[derive(Debug, Clone)]
pub struct PackOptions {
    pub base_dir: PathBuf,
    pub store_dir: PathBuf,
    pub base_root: Option<[u8; 32]>,
    pub adapter_id: String,
    pub slots: Vec<(u32, u32, PathBuf)>,
    pub channel: String,
    pub seq: u64,
    pub prev_release_digest: Option<[u8; 32]>,
    pub not_before: u64,
    pub expires: u64,
    pub sign_key_file: PathBuf,
    pub out_dir: PathBuf,
}

/// Structured summary returned by [`pack_release`].
#[derive(Debug, Clone, Serialize)]
pub struct PackReport {
    pub release_digest: String,
    pub seq: u64,
    pub channel: String,
    pub adapter_id: String,
    pub base_root: String,
    pub output_root: String,
    pub slot_count: usize,
    pub op_count: usize,
    pub total_patch_bytes: u64,
    pub manifest_digest: String,
    pub out_dir: String,
}

/// Structured JSON report returned by [`verify_release`].
#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    pub ok: bool,
    pub release_digest: Option<String>,
    pub seq: Option<u64>,
    pub channel: Option<String>,
    pub adapter_id: Option<String>,
    pub base_root: Option<String>,
    pub output_root: Option<String>,
    pub reasons: Vec<String>,
}

/// Options for [`splice_release`].
#[derive(Debug, Clone)]
pub struct SpliceOptions {
    pub release_dir: PathBuf,
    pub base_dir: PathBuf,
    pub store_dir: PathBuf,
    pub anchor_path: PathBuf,
    pub clone_policy: ClonePolicy,
    pub now_secs: Option<u64>,
    pub failpoint: Option<SpliceFailpoint>,
}

/// Outcome status for [`splice_release`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SpliceStatus {
    AlreadyActive,
    Spliced,
}

/// Structured report returned by [`splice_release`].
#[derive(Debug, Clone, Serialize)]
pub struct SpliceReport {
    pub status: SpliceStatus,
    pub release_digest: String,
    pub seq: u64,
    pub channel: String,
    pub adapter_id: String,
    pub base_root: String,
    pub output_root: String,
    pub release_dir: String,
    pub touched_shards: BTreeMap<String, CloneOutcome>,
    pub untouched_shards: BTreeMap<String, CloneOutcome>,
    pub total_bytes_written: u64,
    pub clone_ms: u64,
    pub pwrite_ms: u64,
    pub hash_ms: u64,
    pub total_ms: u64,
    pub statvfs_free_delta_bytes: Option<i64>,
}

/// Structured report returned by [`rollback_release`].
#[derive(Debug, Clone, Serialize)]
pub struct RollbackReport {
    pub channel: String,
    pub highest_seq: u64,
    pub from_release_digest: Option<String>,
    pub to_release_digest: String,
    pub to_seq: u64,
    pub output_root: String,
    pub audit_entry: AnchorAuditEntry,
}

/// Structured report returned by [`status`].
#[derive(Debug, Clone, Serialize)]
pub struct StatusReport {
    pub channel: String,
    pub publisher_pks_hash: String,
    pub highest_seq: u64,
    pub current_release_digest: Option<String>,
    pub current_output_root: Option<String>,
    pub current_symlink_output_root: Option<String>,
    pub admitted_bases: Vec<String>,
    pub accepted_releases: Vec<AcceptedReleaseRecord>,
    pub audit_log_len: usize,
}

/// Internal validated release bundle passed from Step 1 (`verify`) to Steps 2–7 of `splice`.
struct VerifiedReleaseBundle {
    oci: VerifiedOciRelease,
    plan: SplicePlan,
    release_digest_hex: String,
    /// Map `(layer, expert, full_tensor_name)` -> `(payload_blob_path, payload_abs_offset, byte_len)`.
    payload_sources: BTreeMap<(u32, u32, String), (PathBuf, u64, u64)>,
}

/// Package one or more whole-slot `.safetensors` payloads into a signed OCI directory release.
///
/// Requires an already-admitted base table under `store_dir` (refuses if missing; never silently
/// rehashes the full base checkpoint).
pub fn pack_release(opts: &PackOptions) -> Result<PackReport, SpliceError> {
    validate_channel_name(&opts.channel)?;
    if opts.seq == 0 {
        return Err(SpliceError::InvalidArgs("seq must be >= 1".into()));
    }
    if opts.expires <= opts.not_before {
        return Err(SpliceError::InvalidArgs(
            "expires must be strictly greater than not_before".into(),
        ));
    }
    if opts.slots.is_empty() {
        return Err(SpliceError::InvalidArgs(
            "at least one --slot L:E=<path> is required".into(),
        ));
    }

    let adapter = lookup_adapter(&opts.adapter_id)?;
    let base_table = resolve_admitted_table(&opts.store_dir, opts.base_root)?;
    if base_table.adapter_id != adapter.id {
        return Err(SpliceError::AdapterMismatch {
            base_adapter: base_table.adapter_id,
            stmt_adapter: adapter.id.to_string(),
        });
    }

    let (pub_keys, sec_keys) = load_signing_key_file(&opts.sign_key_file)?;
    let pks_hash = decode_hex_32(&pub_keys.canonical_hash_hex())?;

    // Sort and deduplicate requested slots by (layer, expert).
    let mut sorted_slots = opts.slots.clone();
    sorted_slots.sort_by_key(|(l, e, _)| (*l, *e));
    for w in sorted_slots.windows(2) {
        if (w[0].0, w[0].1) == (w[1].0, w[1].1) {
            return Err(SpliceError::InvalidArgs(format!(
                "duplicate slot ({}, {})",
                w[0].0, w[0].1
            )));
        }
    }

    let index = load_index(&opts.base_dir)?;
    let mut base_header_cache = BTreeMap::new();
    let mut ops = Vec::with_capacity(sorted_slots.len() * NVFP4_SLOT_TENSOR_COUNT);
    let mut payload_layers = Vec::with_capacity(sorted_slots.len());
    let mut replaced_digests: BTreeMap<String, [u8; 32]> = BTreeMap::new();
    let mut total_patch_bytes: u64 = 0;

    for (layer, expert, slot_path) in &sorted_slots {
        adapter.validate_slot_coords(*layer, *expert)?;
        let slot_map = resolve_slot_from_dir(
            &opts.base_dir,
            adapter,
            *layer,
            *expert,
            &index,
            &mut base_header_cache,
        )?;

        let (slot_hdr, _slot_len) = read_and_validate_header(slot_path)?;
        let resolved_slot = adapter.validate_slot_header(*layer, *expert, &slot_hdr)?;
        let (blob_sha256, blob_size) = sha256_file(slot_path)?;
        let blob_sha256_hex = hex_lower(&blob_sha256);

        payload_layers.push(PayloadLayerBinding {
            slot_layer: *layer,
            slot_expert: *expert,
            media_type: EXPERT_SLOT_MEDIA_TYPE.into(),
            sha256: blob_sha256,
            size: blob_size,
        });

        let resolved_by_name: BTreeMap<&str, &ResolvedSlotTensor> = resolved_slot
            .iter()
            .map(|r| (r.expected.full_name.as_str(), r))
            .collect();

        for loc in &slot_map.entries {
            let base_rec = base_table
                .get(&loc.name)
                .ok_or_else(|| AdmitError::TensorNotInTable(loc.name.clone()))?;
            if base_rec.dtype != loc.dtype
                || base_rec.shape != loc.shape
                || base_rec.byte_len != loc.byte_len
            {
                return Err(SpliceError::VerificationFailed(format!(
                    "admitted base table metadata disagrees with base shard for `{}`",
                    loc.name
                )));
            }

            let base_pre = hash_file_range_sha3_256(
                &opts.base_dir.join(&loc.shard_file),
                loc.abs_offset,
                loc.byte_len,
            )?;
            if base_pre != base_rec.digest {
                return Err(SpliceError::PreDigestMismatch {
                    tensor: loc.name.clone(),
                    expected: hex_lower(&base_rec.digest),
                    actual: hex_lower(&base_pre),
                });
            }

            let slot_tensor = resolved_by_name
                .get(loc.name.as_str())
                .expect("validated slot header contains all 12 expected tensors");
            let slot_abs = abs_offset(slot_hdr.header_len, slot_tensor.info.data_offsets[0])?;
            let post = hash_file_range_sha3_256(slot_path, slot_abs, loc.byte_len)?;

            replaced_digests.insert(loc.name.clone(), post);
            total_patch_bytes = total_patch_bytes
                .checked_add(loc.byte_len)
                .ok_or_else(|| SpliceError::InvalidArgs("total_patch_bytes overflow".into()))?;

            ops.push(ReplaceTensorOp {
                op: "replace_tensor".into(),
                layer: *layer,
                expert: *expert,
                tensor_name: loc.name.clone(),
                dtype: loc.dtype.clone(),
                shape: loc.shape.clone(),
                byte_len: loc.byte_len,
                pre_digest: hex_lower(&base_pre),
                post_digest: hex_lower(&post),
                payload_blob_sha256: blob_sha256_hex.clone(),
            });
        }
    }

    let output_root = base_table.compute_output_root(&replaced_digests)?;
    let plan = SplicePlan {
        format_version: PLAN_FORMAT_VERSION,
        adapter_id: adapter.id.to_string(),
        digest_alg: DigestAlg::Sha3_256.as_str().to_string(),
        ops,
    };
    let raw_plan = serde_json::to_vec_pretty(&plan)
        .map_err(|e| SpliceError::InvalidArgs(format!("serialize plan: {e}")))?;
    let plan_sha256 = sha256_bytes(&raw_plan);
    let plan_sha3 = sha3_256(&raw_plan);

    let statement = ExpertStatement {
        format_version: STATEMENT_FORMAT_VERSION,
        channel: opts.channel.clone(),
        seq: opts.seq,
        prev_release_digest: opts.prev_release_digest,
        publisher_pks_hash: pks_hash,
        not_before: opts.not_before,
        expires: opts.expires,
        adapter_id: adapter.id.to_string(),
        base_root: base_table.base_root,
        output_root,
        plan_layer: PlanLayerBinding {
            sha256: plan_sha256,
            size: raw_plan.len() as u64,
            content_digest: plan_sha3,
        },
        payload_layers,
        total_patch_bytes,
        digest_alg: DigestAlg::Sha3_256,
    };

    let (raw_statement, signature) = statement.sign(&sec_keys)?;
    // Self-check strict decode round-trip before writing anything to disk.
    let _ = verify_statement_signature(&raw_statement, &pub_keys, &signature)?;
    let release_digest_hex = hex_lower(&sha3_256(&raw_statement));

    let oci_summary = write_oci_release(
        &opts.out_dir,
        &raw_statement,
        &signature,
        &raw_plan,
        &sorted_slots,
    )?;

    Ok(PackReport {
        release_digest: release_digest_hex,
        seq: opts.seq,
        channel: opts.channel.clone(),
        adapter_id: adapter.id.to_string(),
        base_root: hex_lower(&base_table.base_root),
        output_root: hex_lower(&output_root),
        slot_count: sorted_slots.len(),
        op_count: plan.ops.len(),
        total_patch_bytes,
        manifest_digest: oci_summary.manifest_digest,
        out_dir: opts.out_dir.display().to_string(),
    })
}

/// Read-only verification of an OCI release directory against a pinned `ChannelAnchor`.
///
/// Performs ZERO writes to disk and returns a structured JSON-serializable [`VerifyReport`].
pub fn verify_release(
    release_dir: &Path,
    anchor_path: &Path,
    store_dir_opt: Option<&Path>,
    now_secs_opt: Option<u64>,
) -> VerifyReport {
    let now = now_secs_opt.unwrap_or_else(now_unix_secs);
    let anchor = match ChannelAnchor::load(anchor_path, store_dir_opt) {
        Ok(a) => a,
        Err(e) => {
            return VerifyReport {
                ok: false,
                release_digest: None,
                seq: None,
                channel: None,
                adapter_id: None,
                base_root: None,
                output_root: None,
                reasons: vec![e.to_string()],
            };
        }
    };

    match verify_release_with_anchor(release_dir, &anchor, now) {
        Ok(bundle) => VerifyReport {
            ok: true,
            release_digest: Some(bundle.release_digest_hex),
            seq: Some(bundle.oci.statement.seq),
            channel: Some(bundle.oci.statement.channel),
            adapter_id: Some(bundle.oci.statement.adapter_id),
            base_root: Some(hex_lower(&bundle.oci.statement.base_root)),
            output_root: Some(hex_lower(&bundle.oci.statement.output_root)),
            reasons: Vec::new(),
        },
        Err(err) => VerifyReport {
            ok: false,
            release_digest: None,
            seq: None,
            channel: None,
            adapter_id: None,
            base_root: None,
            output_root: None,
            reasons: vec![err.to_string()],
        },
    }
}

fn verify_release_with_anchor(
    release_dir: &Path,
    anchor: &ChannelAnchor,
    now: u64,
) -> Result<VerifiedReleaseBundle, SpliceError> {
    let oci = load_and_verify_oci_release(release_dir)?;
    let stmt = &oci.statement;

    // Digest algorithm check (Tier 0 supports SHA3-256; tag 23 reserves 1 = blake3).
    if stmt.digest_alg != DigestAlg::Sha3_256 {
        return Err(SpliceError::UnsupportedDigestAlg(
            stmt.digest_alg.as_str().to_string(),
        ));
    }

    // Channel pinning check.
    if stmt.channel != anchor.channel {
        return Err(SpliceError::ChannelMismatch {
            anchor: anchor.channel.clone(),
            release: stmt.channel.clone(),
        });
    }

    // Pinned publisher key hash + dual PQC signature verification under SigDomain::ExpertRelease.
    let verified_stmt =
        verify_statement_signature(&oci.raw_statement, &anchor.publisher_pks, &oci.signature)?;
    debug_assert_eq!(&verified_stmt, stmt);

    // Strictly monotonic sequence number check.
    if stmt.seq <= anchor.highest_seq {
        return Err(SpliceError::SequenceReplay {
            release_seq: stmt.seq,
            highest_seq: anchor.highest_seq,
        });
    }

    // Validity window check: not_before <= now < expires.
    if now < stmt.not_before {
        return Err(SpliceError::NotYetValid {
            now,
            not_before: stmt.not_before,
        });
    }
    if now >= stmt.expires {
        return Err(SpliceError::Expired {
            now,
            expires: stmt.expires,
        });
    }

    // Parse & validate SplicePlan.
    let plan: SplicePlan = serde_json::from_slice(&oci.raw_plan).map_err(|e| {
        SpliceError::VerificationFailed(format!("failed to parse splice plan JSON: {e}"))
    })?;
    if plan.format_version != PLAN_FORMAT_VERSION {
        return Err(SpliceError::VerificationFailed(format!(
            "unsupported plan format_version {}",
            plan.format_version
        )));
    }
    if plan.adapter_id != stmt.adapter_id {
        return Err(SpliceError::VerificationFailed(format!(
            "plan adapter_id `{}` != statement adapter_id `{}`",
            plan.adapter_id, stmt.adapter_id
        )));
    }
    if plan.digest_alg != stmt.digest_alg.as_str() {
        return Err(SpliceError::VerificationFailed(format!(
            "plan digest_alg `{}` != statement digest_alg `{}`",
            plan.digest_alg,
            stmt.digest_alg.as_str()
        )));
    }
    if plan.ops.len() > MAX_PLAN_OPS {
        return Err(SpliceError::VerificationFailed(format!(
            "plan op count {} exceeds cap {MAX_PLAN_OPS}",
            plan.ops.len()
        )));
    }

    let adapter = lookup_adapter(&stmt.adapter_id)?;
    let expected_total_ops = stmt
        .payload_layers
        .len()
        .checked_mul(NVFP4_SLOT_TENSOR_COUNT)
        .ok_or_else(|| SpliceError::VerificationFailed("op count overflow".into()))?;
    if plan.ops.len() != expected_total_ops {
        return Err(SpliceError::VerificationFailed(format!(
            "plan has {} ops, expected {} ({} slots x {NVFP4_SLOT_TENSOR_COUNT})",
            plan.ops.len(),
            expected_total_ops,
            stmt.payload_layers.len()
        )));
    }

    // Index plan ops by (layer, expert, tensor_name), rejecting duplicates.
    let mut ops_by_key: BTreeMap<(u32, u32, String), &ReplaceTensorOp> = BTreeMap::new();
    for op in &plan.ops {
        if op.op != "replace_tensor" {
            return Err(SpliceError::VerificationFailed(format!(
                "unsupported Tier 0 plan op `{}` (only `replace_tensor` supported)",
                op.op
            )));
        }
        adapter.validate_slot_coords(op.layer, op.expert)?;
        let _ = decode_hex_32(&op.pre_digest)?;
        let _ = decode_hex_32(&op.post_digest)?;
        let _ = decode_hex_32(&op.payload_blob_sha256)?;
        if ops_by_key
            .insert((op.layer, op.expert, op.tensor_name.clone()), op)
            .is_some()
        {
            return Err(SpliceError::VerificationFailed(format!(
                "duplicate plan op for ({}, {}, `{}`)",
                op.layer, op.expert, op.tensor_name
            )));
        }
    }

    // Validate every slot payload safetensors blob against the adapter + plan ops + post_digest.
    let mut payload_sources: BTreeMap<(u32, u32, String), (PathBuf, u64, u64)> = BTreeMap::new();
    let mut sum_patch_bytes: u64 = 0;

    for (binding, blob_path) in stmt
        .payload_layers
        .iter()
        .zip(oci.payload_blob_paths.iter())
    {
        adapter.validate_slot_coords(binding.slot_layer, binding.slot_expert)?;
        let (slot_hdr, _len) = read_and_validate_header(blob_path)?;
        let resolved_tensors =
            adapter.validate_slot_header(binding.slot_layer, binding.slot_expert, &slot_hdr)?;
        let binding_sha_hex = hex_lower(&binding.sha256);

        for res in resolved_tensors {
            let key = (
                binding.slot_layer,
                binding.slot_expert,
                res.expected.full_name.clone(),
            );
            let op = ops_by_key.remove(&key).ok_or_else(|| {
                SpliceError::VerificationFailed(format!(
                    "plan missing op for tensor `{}` in slot ({}, {})",
                    res.expected.full_name, binding.slot_layer, binding.slot_expert
                ))
            })?;

            if op.dtype != res.expected.dtype {
                return Err(SpliceError::Adapter(AdapterError::DtypeMismatch {
                    tensor: op.tensor_name.clone(),
                    expected: res.expected.dtype.to_string(),
                    found: op.dtype.clone(),
                }));
            }
            if op.shape.as_slice() != res.expected.shape {
                return Err(SpliceError::Adapter(AdapterError::ShapeMismatch {
                    tensor: op.tensor_name.clone(),
                    expected: res.expected.shape.to_vec(),
                    found: op.shape.clone(),
                }));
            }
            if op.byte_len != res.expected.byte_len {
                return Err(SpliceError::Adapter(AdapterError::ByteLenMismatch {
                    tensor: op.tensor_name.clone(),
                    expected: res.expected.byte_len,
                    found: op.byte_len,
                }));
            }
            if op.payload_blob_sha256 != binding_sha_hex {
                return Err(SpliceError::VerificationFailed(format!(
                    "op `{}` payload_blob_sha256 {} != layer digest {}",
                    op.tensor_name, op.payload_blob_sha256, binding_sha_hex
                )));
            }

            let payload_abs = abs_offset(slot_hdr.header_len, res.info.data_offsets[0])?;
            let actual_post =
                hash_file_range_sha3_256(blob_path, payload_abs, res.expected.byte_len)?;
            let expected_post = decode_hex_32(&op.post_digest)?;
            if actual_post != expected_post {
                return Err(SpliceError::PostDigestMismatch {
                    tensor: op.tensor_name.clone(),
                    expected: op.post_digest.clone(),
                    actual: hex_lower(&actual_post),
                });
            }

            sum_patch_bytes = sum_patch_bytes
                .checked_add(res.expected.byte_len)
                .ok_or_else(|| SpliceError::VerificationFailed("patch byte sum overflow".into()))?;
            payload_sources.insert(key, (blob_path.clone(), payload_abs, res.expected.byte_len));
        }
    }

    if !ops_by_key.is_empty() {
        return Err(SpliceError::VerificationFailed(format!(
            "plan contains {} unreferenced ops not covered by payload_layers",
            ops_by_key.len()
        )));
    }
    if sum_patch_bytes != stmt.total_patch_bytes {
        return Err(SpliceError::VerificationFailed(format!(
            "plan total patch bytes {sum_patch_bytes} != statement tag 17 {}",
            stmt.total_patch_bytes
        )));
    }

    let release_digest_hex = hex_lower(&sha3_256(&oci.raw_statement));
    Ok(VerifiedReleaseBundle {
        oci,
        plan,
        release_digest_hex,
        payload_sources,
    })
}

fn check_failpoint(
    configured: Option<SpliceFailpoint>,
    point: SpliceFailpoint,
) -> Result<(), SpliceError> {
    if configured == Some(point) {
        return Err(SpliceError::InjectedFailpoint(point));
    }
    Ok(())
}

/// Full 7-step crash-safe splice algorithm (with Step 0 idempotence before `seq` check).
pub fn splice_release(opts: &SpliceOptions) -> Result<SpliceReport, SpliceError> {
    let t_total = Instant::now();
    let now = opts.now_secs.unwrap_or_else(now_unix_secs);

    // Enforce anchor strictly outside --store and load fail-closed.
    enforce_anchor_outside_store(&opts.store_dir, &opts.anchor_path)?;
    let mut anchor = ChannelAnchor::load(&opts.anchor_path, Some(&opts.store_dir))?;

    // -----------------------------------------------------------------------
    // Step 0: Idempotence check FIRST (P6: runs BEFORE seq > highest_seq check!)
    // Also finishes interrupted Step 7 symlink swap if a crash happened right
    // after anchor update (P4 recovery!).
    // -----------------------------------------------------------------------
    if let Ok((raw_stmt, sig)) = read_oci_statement_and_sig(&opts.release_dir)
        && let Ok(stmt) = verify_statement_signature(&raw_stmt, &anchor.publisher_pks, &sig)
        && stmt.channel == anchor.channel
    {
        let release_digest_hex = hex_lower(&sha3_256(&raw_stmt));
        if anchor.current_release_digest.as_deref() == Some(release_digest_hex.as_str()) {
            let output_root_hex = hex_lower(&stmt.output_root);
            let release_target = opts.store_dir.join("releases").join(&output_root_hex);
            let cur_link = read_current_output_root(&opts.store_dir)?;
            if cur_link.as_deref() != Some(output_root_hex.as_str()) && release_target.is_dir() {
                swap_current_symlink(&opts.store_dir, &output_root_hex)?;
            }
            return Ok(SpliceReport {
                status: SpliceStatus::AlreadyActive,
                release_digest: release_digest_hex,
                seq: stmt.seq,
                channel: stmt.channel,
                adapter_id: stmt.adapter_id,
                base_root: hex_lower(&stmt.base_root),
                output_root: output_root_hex.clone(),
                release_dir: release_target.display().to_string(),
                touched_shards: BTreeMap::new(),
                untouched_shards: BTreeMap::new(),
                total_bytes_written: 0,
                clone_ms: 0,
                pwrite_ms: 0,
                hash_ms: 0,
                total_ms: t_total.elapsed().as_millis() as u64,
                statvfs_free_delta_bytes: None,
            });
        }
    }

    // -----------------------------------------------------------------------
    // Step 1: Full verification + admitted base table verification
    // -----------------------------------------------------------------------
    let verified = verify_release_with_anchor(&opts.release_dir, &anchor, now)?;
    let stmt = &verified.oci.statement;
    let adapter = lookup_adapter(&stmt.adapter_id)?;

    let base_table = load_admitted_table(&opts.store_dir, &stmt.base_root)?;
    if base_table.adapter_id != stmt.adapter_id {
        return Err(SpliceError::AdapterMismatch {
            base_adapter: base_table.adapter_id,
            stmt_adapter: stmt.adapter_id.clone(),
        });
    }
    check_failpoint(opts.failpoint, SpliceFailpoint::AfterVerify)?;

    // -----------------------------------------------------------------------
    // Step 2: Map slot offsets (per-tensor shard lookup); base stays read-only
    // -----------------------------------------------------------------------
    let index = load_index(&opts.base_dir)?;
    let mut base_header_cache = BTreeMap::new();
    let mut slot_maps: Vec<SlotMap> = Vec::with_capacity(stmt.payload_layers.len());
    let mut loc_by_tensor: BTreeMap<String, (String, u64, u64)> = BTreeMap::new();

    for binding in &stmt.payload_layers {
        let sm = resolve_slot_from_dir(
            &opts.base_dir,
            adapter,
            binding.slot_layer,
            binding.slot_expert,
            &index,
            &mut base_header_cache,
        )?;
        for loc in &sm.entries {
            loc_by_tensor.insert(
                loc.name.clone(),
                (loc.shard_file.clone(), loc.abs_offset, loc.byte_len),
            );
        }
        slot_maps.push(sm);
    }

    let all_shards: BTreeSet<String> = index.weight_map.values().cloned().collect();
    let touched_shard_set: BTreeSet<String> = slot_maps
        .iter()
        .flat_map(|sm| sm.touched_shards())
        .collect();
    let untouched_shard_set: BTreeSet<String> =
        all_shards.difference(&touched_shard_set).cloned().collect();

    // -----------------------------------------------------------------------
    // Step 3: Pre-check SHA3-256 of every base range == op.pre_digest
    // -----------------------------------------------------------------------
    let t_hash_pre = Instant::now();
    for op in &verified.plan.ops {
        let (shard_file, base_abs, byte_len) =
            loc_by_tensor.get(&op.tensor_name).ok_or_else(|| {
                SpliceError::VerificationFailed(format!(
                    "slot map missing tensor `{}`",
                    op.tensor_name
                ))
            })?;
        let expected_pre = decode_hex_32(&op.pre_digest)?;
        let actual_pre =
            hash_file_range_sha3_256(&opts.base_dir.join(shard_file), *base_abs, *byte_len)?;
        if actual_pre != expected_pre {
            return Err(SpliceError::PreDigestMismatch {
                tensor: op.tensor_name.clone(),
                expected: op.pre_digest.clone(),
                actual: hex_lower(&actual_pre),
            });
        }
    }
    let pre_hash_ms = t_hash_pre.elapsed().as_millis() as u64;
    check_failpoint(opts.failpoint, SpliceFailpoint::AfterPreCheck)?;

    // -----------------------------------------------------------------------
    // Step 4: Clone touched & untouched shards into staging/work-<nonce>/
    // -----------------------------------------------------------------------
    let staging_root = opts.store_dir.join("staging");
    let releases_root = opts.store_dir.join("releases");
    fs::create_dir_all(&staging_root)?;
    fs::create_dir_all(&releases_root)?;

    let free_before = available_bytes(&staging_root).ok();
    let nonce = hex_lower(&random_bytes_32()[..8]);
    let staging_dir = staging_root.join(format!("work-{nonce}"));
    fs::create_dir_all(&staging_dir)?;

    let result = (|| -> Result<SpliceReport, SpliceError> {
        let t_clone = Instant::now();
        let mut touched_outcomes = BTreeMap::new();
        for shard in &touched_shard_set {
            let outcome = stage_touched_shard(
                &opts.base_dir.join(shard),
                &staging_dir.join(shard),
                opts.clone_policy,
            )?;
            touched_outcomes.insert(shard.clone(), outcome);
        }

        let mut untouched_outcomes = BTreeMap::new();
        for shard in &untouched_shard_set {
            let outcome = stage_untouched_shard(
                &opts.base_dir.join(shard),
                &staging_dir.join(shard),
                opts.clone_policy,
            )?;
            untouched_outcomes.insert(shard.clone(), outcome);
        }

        fs::copy(
            opts.base_dir.join("model.safetensors.index.json"),
            staging_dir.join("model.safetensors.index.json"),
        )?;
        let clone_ms = t_clone.elapsed().as_millis() as u64;
        check_failpoint(opts.failpoint, SpliceFailpoint::AfterClone)?;

        // -------------------------------------------------------------------
        // Step 5: pwrite each tensor's bytes at exact absolute offset into clone ONLY
        // -------------------------------------------------------------------
        let t_pwrite = Instant::now();
        let mut ops_by_shard: BTreeMap<String, Vec<(u64, u64, PathBuf, u64)>> = BTreeMap::new();
        for op in &verified.plan.ops {
            let (shard_file, base_abs, byte_len) = &loc_by_tensor[&op.tensor_name];
            let (payload_path, payload_abs, payload_len) =
                &verified.payload_sources[&(op.layer, op.expert, op.tensor_name.clone())];
            debug_assert_eq!(byte_len, payload_len);
            ops_by_shard.entry(shard_file.clone()).or_default().push((
                *base_abs,
                *byte_len,
                payload_path.clone(),
                *payload_abs,
            ));
        }

        let mut total_bytes_written: u64 = 0;
        let mut chunk_buf = vec![0u8; IO_CHUNK_BYTES];
        for (shard, mut writes) in ops_by_shard {
            writes.sort_unstable_by_key(|(dst_off, _, _, _)| *dst_off);
            let clone_path = staging_dir.join(&shard);
            let mut dst_file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&clone_path)?;
            for (dst_off, byte_len, payload_path, src_off) in writes {
                let mut src_file = File::open(&payload_path)?;
                copy_range_pwrite(
                    &mut src_file,
                    src_off,
                    &mut dst_file,
                    dst_off,
                    byte_len,
                    &mut chunk_buf,
                )?;
                total_bytes_written += byte_len;
            }
        }
        let pwrite_ms = t_pwrite.elapsed().as_millis() as u64;
        check_failpoint(opts.failpoint, SpliceFailpoint::AfterPwrite)?;

        // -------------------------------------------------------------------
        // Step 6: Post-check SHA3-256 of every written range + recompute output_root
        // -------------------------------------------------------------------
        let t_hash_post = Instant::now();
        let mut replaced_digests: BTreeMap<String, [u8; 32]> = BTreeMap::new();
        for op in &verified.plan.ops {
            let (shard_file, base_abs, byte_len) = &loc_by_tensor[&op.tensor_name];
            let expected_post = decode_hex_32(&op.post_digest)?;
            let actual_post =
                hash_file_range_sha3_256(&staging_dir.join(shard_file), *base_abs, *byte_len)?;
            if actual_post != expected_post {
                return Err(SpliceError::PostDigestMismatch {
                    tensor: op.tensor_name.clone(),
                    expected: op.post_digest.clone(),
                    actual: hex_lower(&actual_post),
                });
            }
            replaced_digests.insert(op.tensor_name.clone(), actual_post);
        }

        let recomputed_output_root = base_table.compute_output_root(&replaced_digests)?;
        if recomputed_output_root != stmt.output_root {
            return Err(SpliceError::OutputRootMismatch {
                expected: hex_lower(&stmt.output_root),
                actual: hex_lower(&recomputed_output_root),
            });
        }
        let hash_ms = pre_hash_ms + t_hash_post.elapsed().as_millis() as u64;
        check_failpoint(opts.failpoint, SpliceFailpoint::AfterPostCheck)?;

        // -------------------------------------------------------------------
        // Step 7: Commit — fsync files & dir -> rename -> update anchor -> swap current
        // -------------------------------------------------------------------
        for shard in &touched_shard_set {
            let p = staging_dir.join(shard);
            let f = File::open(&p)?;
            f.sync_all()?;
            set_readonly(&p)?;
        }
        {
            let idx_p = staging_dir.join("model.safetensors.index.json");
            let f = File::open(&idx_p)?;
            f.sync_all()?;
            set_readonly(&idx_p)?;
        }
        fsync_dir(&staging_dir)?;
        check_failpoint(opts.failpoint, SpliceFailpoint::AfterFsync)?;

        let output_root_hex = hex_lower(&stmt.output_root);
        let final_release_dir = releases_root.join(&output_root_hex);
        commit_staging_dir(
            &staging_dir,
            &final_release_dir,
            &staging_root,
            &anchor,
            &output_root_hex,
        )?;
        fsync_dir(&releases_root)?;
        check_failpoint(opts.failpoint, SpliceFailpoint::AfterRenameRelease)?;

        let from_digest = anchor.current_release_digest.clone();
        anchor.highest_seq = stmt.seq;
        anchor.current_release_digest = Some(verified.release_digest_hex.clone());
        anchor.current_output_root = Some(output_root_hex.clone());
        if anchor
            .find_accepted_release(&verified.release_digest_hex)
            .is_none()
        {
            anchor.accepted_releases.push(AcceptedReleaseRecord {
                release_digest: verified.release_digest_hex.clone(),
                output_root: output_root_hex.clone(),
                base_root: hex_lower(&stmt.base_root),
                seq: stmt.seq,
                adapter_id: stmt.adapter_id.clone(),
                accepted_at: now,
            });
        }
        anchor.audit_log.push(AnchorAuditEntry {
            action: "splice".into(),
            timestamp: now,
            seq: stmt.seq,
            from_release_digest: from_digest,
            to_release_digest: Some(verified.release_digest_hex.clone()),
            output_root: Some(output_root_hex.clone()),
        });
        anchor.save(&opts.anchor_path, Some(&opts.store_dir))?;
        check_failpoint(opts.failpoint, SpliceFailpoint::AfterAnchorUpdate)?;

        swap_current_symlink(&opts.store_dir, &output_root_hex)?;
        check_failpoint(opts.failpoint, SpliceFailpoint::AfterSymlinkSwap)?;

        let free_after = available_bytes(&releases_root).ok();
        let statvfs_free_delta_bytes = match (free_before, free_after) {
            (Some(b), Some(a)) => Some(b as i64 - a as i64),
            _ => None,
        };

        Ok(SpliceReport {
            status: SpliceStatus::Spliced,
            release_digest: verified.release_digest_hex,
            seq: stmt.seq,
            channel: stmt.channel.clone(),
            adapter_id: stmt.adapter_id.clone(),
            base_root: hex_lower(&stmt.base_root),
            output_root: output_root_hex,
            release_dir: final_release_dir.display().to_string(),
            touched_shards: touched_outcomes,
            untouched_shards: untouched_outcomes,
            total_bytes_written,
            clone_ms,
            pwrite_ms,
            hash_ms,
            total_ms: t_total.elapsed().as_millis() as u64,
            statvfs_free_delta_bytes,
        })
    })();

    // Clean up staging dir on normal errors (NOT on injected crash failpoints, so P4 tests
    // observe authentic post-crash leftover artifacts before testing re-run convergence!).
    if let Err(ref e) = result
        && !matches!(e, SpliceError::InjectedFailpoint(_))
        && staging_dir.exists()
    {
        let _ = fs::remove_dir_all(&staging_dir);
    }

    result
}

/// Atomically publish `staging_dir` to `releases/<output_root>`, cleanly recovering from an
/// uncommitted leftover release directory caused by a prior crash between `rename` and anchor write.
fn commit_staging_dir(
    staging_dir: &Path,
    final_release_dir: &Path,
    staging_root: &Path,
    anchor: &ChannelAnchor,
    output_root_hex: &str,
) -> Result<(), SpliceError> {
    if !final_release_dir.exists() {
        fs::rename(staging_dir, final_release_dir)?;
        return Ok(());
    }

    if anchor.has_accepted_output_root(output_root_hex) {
        // An accepted immutable release with the exact same Merkle output_root already exists.
        // Our post-check just verified byte-identical output_root; keep the accepted dir untouched.
        let _ = fs::remove_dir_all(staging_dir);
        return Ok(());
    }

    // Leftover uncommitted directory from a previous crash right after rename: move aside safely,
    // publish the freshly verified staging directory, and clean up the orphan.
    let orphan_nonce = hex_lower(&random_bytes_32()[..8]);
    let orphan_dir = staging_root.join(format!("orphan-{orphan_nonce}"));
    fs::rename(final_release_dir, &orphan_dir)?;
    if let Err(e) = fs::rename(staging_dir, final_release_dir) {
        let _ = fs::rename(&orphan_dir, final_release_dir);
        return Err(SpliceError::Io(e));
    }
    let _ = fs::remove_dir_all(&orphan_dir);
    Ok(())
}

/// Flip the active release locally to any previously accepted release in the channel anchor.
///
/// Never lowers `highest_seq` (anti-rollback invariant P5) and appends a durable audit entry.
pub fn rollback_release(
    store_dir: &Path,
    anchor_path: &Path,
    to_release_digest: &str,
) -> Result<RollbackReport, SpliceError> {
    enforce_anchor_outside_store(store_dir, anchor_path)?;
    let mut anchor = ChannelAnchor::load(anchor_path, Some(store_dir))?;

    let target = anchor
        .find_accepted_release(to_release_digest)
        .cloned()
        .ok_or_else(|| SpliceError::UnknownRollbackTarget(to_release_digest.to_string()))?;

    let release_dir = store_dir.join("releases").join(&target.output_root);
    if !release_dir.is_dir() {
        return Err(SpliceError::Anchor(AnchorError::MissingReleaseDir(
            release_dir,
        )));
    }

    let now = now_unix_secs();
    let from_digest = anchor.current_release_digest.clone();
    anchor.current_release_digest = Some(target.release_digest.clone());
    anchor.current_output_root = Some(target.output_root.clone());
    // NOTE: `anchor.highest_seq` is NEVER decremented!

    let audit_entry = AnchorAuditEntry {
        action: "rollback".into(),
        timestamp: now,
        seq: target.seq,
        from_release_digest: from_digest.clone(),
        to_release_digest: Some(target.release_digest.clone()),
        output_root: Some(target.output_root.clone()),
    };
    anchor.audit_log.push(audit_entry.clone());
    anchor.save(anchor_path, Some(store_dir))?;
    swap_current_symlink(store_dir, &target.output_root)?;

    Ok(RollbackReport {
        channel: anchor.channel,
        highest_seq: anchor.highest_seq,
        from_release_digest: from_digest,
        to_release_digest: target.release_digest,
        to_seq: target.seq,
        output_root: target.output_root,
        audit_entry,
    })
}

/// Query current channel anchor, active `current` symlink, admitted bases, and accepted releases.
pub fn status(store_dir: &Path, anchor_path: &Path) -> Result<StatusReport, SpliceError> {
    enforce_anchor_outside_store(store_dir, anchor_path)?;
    let anchor = ChannelAnchor::load(anchor_path, Some(store_dir))?;
    let current_symlink_output_root = read_current_output_root(store_dir)?;
    let admitted_bases = list_admitted_bases(store_dir)?;

    Ok(StatusReport {
        channel: anchor.channel,
        publisher_pks_hash: anchor.publisher_pks_hash,
        highest_seq: anchor.highest_seq,
        current_release_digest: anchor.current_release_digest,
        current_output_root: anchor.current_output_root,
        current_symlink_output_root,
        admitted_bases,
        accepted_releases: anchor.accepted_releases,
        audit_log_len: anchor.audit_log.len(),
    })
}

#[cfg(unix)]
fn copy_range_pwrite(
    src: &mut File,
    mut src_off: u64,
    dst: &mut File,
    mut dst_off: u64,
    mut remaining: u64,
    buf: &mut [u8],
) -> Result<(), std::io::Error> {
    use std::os::unix::fs::FileExt;
    while remaining > 0 {
        let n = (remaining as usize).min(buf.len());
        src.read_exact_at(&mut buf[..n], src_off)?;
        dst.write_all_at(&buf[..n], dst_off)?;
        src_off += n as u64;
        dst_off += n as u64;
        remaining -= n as u64;
    }
    Ok(())
}

#[cfg(not(unix))]
fn copy_range_pwrite(
    src: &mut File,
    src_off: u64,
    dst: &mut File,
    dst_off: u64,
    mut remaining: u64,
    buf: &mut [u8],
) -> Result<(), std::io::Error> {
    use std::io::{Read, Seek, SeekFrom, Write};
    src.seek(SeekFrom::Start(src_off))?;
    dst.seek(SeekFrom::Start(dst_off))?;
    while remaining > 0 {
        let n = (remaining as usize).min(buf.len());
        src.read_exact(&mut buf[..n])?;
        dst.write_all(&buf[..n])?;
        remaining -= n as u64;
    }
    Ok(())
}

fn set_readonly(path: &Path) -> Result<(), std::io::Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o444))
    }
    #[cfg(not(unix))]
    {
        let mut perms = fs::metadata(path)?.permissions();
        perms.set_readonly(true);
        fs::set_permissions(path, perms)
    }
}
