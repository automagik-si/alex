//! Post-Quantum Tamper-Evident Audit Log (`receipts.jsonl`, atomic `0600`) with Crash-Safe
//! Key-Rotation Schedule (B5 / S3).
//!
//! - Canonical binary framing (`canon(x)`), `SHA3-512` hash chain, domain-isolated `ML-DSA-87`
//!   (`SigDomain::Receipt`) signatures per event, and dual-signed (`ML-DSA-87` + `SLH-DSA-SHAKE-256f`,
//!   `SigDomain::Checkpoint`) checkpoints.
//! - **Crash-Safe Signing-Key Rotation Schedule (B5 + S3):** When `rekey` rotates signing keys:
//!   1. `stage_signing_rotation` constructs the `vault.signing.rotate` receipt **signed by the OLD key**
//!      carrying `next_signing_pks` and persists it atomically (`0600` + `fsync`) to
//!      `<receipts>.rotate.pending` **BEFORE** mutating `vault.pq.json`.
//!   2. `rekey` commits the rotated manifest (`vault.pq.json`).
//!   3. `finalize_staged_rotation` appends the staged receipt to `receipts.jsonl` (`fsync`) and
//!      removes `<receipts>.rotate.pending`.
//!   4. On crash between staging and finalize, `recover_pending_rotation` (invoked on `open` / before
//!      `rekey`) and `verify_chain` cleanly recover committed rotations or discard uncommitted ones!

use crate::canon::CanonEncoder;
use crate::crypto::{
    CryptoError, DualPqcSignature, PqcSigningPublicKeys, PqcSigningSecretKeys, SigDomain,
    sha3_512_hex, sign_dual_pqc, sign_ml_dsa_87, verify_dual_pqc, verify_ml_dsa_87,
};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const GENESIS_HASH: &str = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
pub const EVENT_SIGNING_ROTATE: &str = "vault.signing.rotate";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReceipt {
    pub seq: u64,
    pub ts: u64,
    pub event_type: String,
    pub subject: String,
    pub action: String,
    pub previous_hash: String,
    pub event_hash: String,
    pub ml_dsa_87_sig_b64: String,
    /// Present only on `vault.signing.rotate`: authenticates handoff to the next signing keypair (B5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_signing_pks: Option<PqcSigningPublicKeys>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditVerifyReport {
    pub entries: usize,
    pub key_rotations: usize,
    pub valid: bool,
    pub head_hash: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditCheckpoint {
    pub entries: usize,
    pub head_hash: String,
    pub ts: u64,
    pub dual_sig: DualPqcSignature,
}

fn canonical_receipt_bytes(
    seq: u64,
    ts: u64,
    event_type: &str,
    subject: &str,
    action: &str,
    previous_hash: &str,
    next_signing_pks: Option<&PqcSigningPublicKeys>,
) -> Vec<u8> {
    let mut enc = CanonEncoder::new("alex-vault.v1.receipt-event");
    enc.field_u64(1, seq);
    enc.field_u64(2, ts);
    enc.field_str(3, event_type);
    enc.field_str(4, subject);
    enc.field_str(5, action);
    enc.field_str(6, previous_hash);
    if let Some(pks) = next_signing_pks {
        enc.field_str(7, &pks.ml_dsa_87_pk_b64);
        enc.field_str(8, &pks.slh_dsa_shake_256f_pk_b64);
    }
    enc.into_bytes()
}

fn canonical_checkpoint_bytes(entries: usize, head_hash: &str, ts: u64) -> Vec<u8> {
    let mut enc = CanonEncoder::new("alex-vault.v1.audit-checkpoint");
    enc.field_u64(1, entries as u64);
    enc.field_str(2, head_hash);
    enc.field_u64(3, ts);
    enc.into_bytes()
}

/// Outcome of automatic S3 write-ahead signing-key rotation recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationRecovery {
    /// No pending rotation staging file existed (or log itself was corrupted and left untouched).
    None,
    /// A committed rotation staged before a crash was verified and appended to `receipts.jsonl`.
    Recovered,
    /// An uncommitted or already-applied staging file was cleanly discarded.
    DiscardedStale,
}

/// Companion write-ahead staging path for an in-flight `vault.signing.rotate` receipt (S3).
pub fn pending_rotation_path(receipts_path: &Path) -> PathBuf {
    let mut os = receipts_path.as_os_str().to_os_string();
    os.push(".rotate.pending");
    PathBuf::from(os)
}

pub fn append_receipt(
    path: &Path,
    signing_keys: &PqcSigningSecretKeys,
    event_type: &str,
    subject: &str,
    action: &str,
) -> Result<AuditReceipt, CryptoError> {
    let receipt = build_receipt(path, signing_keys, event_type, subject, action, None)?;
    append_serialized_receipt(path, &receipt)?;
    Ok(receipt)
}

/// Emit a `vault.signing.rotate` receipt signed by the **OLD** signing key carrying `new_pks` (B5).
pub fn append_signing_rotation(
    path: &Path,
    old_signing_keys: &PqcSigningSecretKeys,
    vault_id: &str,
    new_pks: &PqcSigningPublicKeys,
) -> Result<AuditReceipt, CryptoError> {
    let staged = stage_signing_rotation(path, old_signing_keys, vault_id, new_pks)?;
    finalize_staged_rotation(path, &staged)?;
    Ok(staged)
}

/// Stage a `vault.signing.rotate` receipt signed by `old_signing_keys` atomically (`0600` + `fsync`)
/// to `<receipts>.rotate.pending` **BEFORE** committing the rotated vault manifest (S3).
pub fn stage_signing_rotation(
    path: &Path,
    old_signing_keys: &PqcSigningSecretKeys,
    vault_id: &str,
    new_pks: &PqcSigningPublicKeys,
) -> Result<AuditReceipt, CryptoError> {
    let action = format!("new_signing_pks_hash={}", new_pks.canonical_hash_hex());
    let receipt = build_receipt(
        path,
        old_signing_keys,
        EVENT_SIGNING_ROTATE,
        vault_id,
        &action,
        Some(new_pks.clone()),
    )?;
    let pending_path = pending_rotation_path(path);
    if let Some(parent) = pending_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|e| CryptoError::Encoding(format!("create receipts parent dir: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let bytes = serde_json::to_vec(&receipt)
        .map_err(|e| CryptoError::Encoding(format!("serialize staged rotation: {e}")))?;
    crate::store::write_private_atomic(&pending_path, &bytes)
        .map_err(|e| CryptoError::Encoding(format!("stage rotation receipt: {e}")))?;
    Ok(receipt)
}

/// Durably append an already-staged `vault.signing.rotate` receipt to `receipts.jsonl` (`fsync`)
/// and remove `<receipts>.rotate.pending`. Idempotent if the exact receipt is already at the tail (S3).
pub fn finalize_staged_rotation(path: &Path, staged: &AuditReceipt) -> Result<(), CryptoError> {
    let already_tail = last_receipt(path)
        .map(|last| last.event_hash == staged.event_hash)
        .unwrap_or(false);
    if !already_tail {
        append_serialized_receipt(path, staged)?;
    }
    let pending_path = pending_rotation_path(path);
    match std::fs::remove_file(&pending_path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(CryptoError::Encoding(format!(
            "remove staged rotation receipt {}: {e}",
            pending_path.display()
        ))),
    }
}

/// Automatically recover or discard `<receipts>.rotate.pending` after a crash during `rekey` (S3).
///
/// - If `receipts.jsonl` already ends at `current_pks` (crash occurred BEFORE manifest commit, OR
///   AFTER appending to `receipts.jsonl` and before unlinking the staging file), the stale staging
///   file is cleanly removed (`RotationRecovery::DiscardedStale`).
/// - If `receipts.jsonl` ends at an older key and the staged receipt cryptographically verifies as
///   the exact next `vault.signing.rotate` signed by that active key transitioning to `current_pks`,
///   it is durably appended to `receipts.jsonl` and the staging file is removed (`RotationRecovery::Recovered`).
/// - If the staged receipt is malformed or fails signature/chain verification, fails closed without
///   mutating `receipts.jsonl`!
pub fn recover_pending_rotation(
    path: &Path,
    genesis_pks: &PqcSigningPublicKeys,
    current_pks: &PqcSigningPublicKeys,
) -> Result<RotationRecovery, CryptoError> {
    let pending_path = pending_rotation_path(path);
    if std::fs::symlink_metadata(&pending_path).is_err() {
        return Ok(RotationRecovery::None);
    }

    let Ok(replay) = replay_receipts_log(path, genesis_pks) else {
        // Leave broken receipts logs untouched so verify_chain reports the exact corruption.
        return Ok(RotationRecovery::None);
    };

    if replay.active_pks == *current_pks {
        match std::fs::remove_file(&pending_path) {
            Ok(()) => return Ok(RotationRecovery::DiscardedStale),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(RotationRecovery::None),
            Err(e) => {
                return Err(CryptoError::Encoding(format!(
                    "discard stale staged rotation {}: {e}",
                    pending_path.display()
                )));
            }
        }
    }

    let staged = read_staged_rotation(&pending_path)?;
    validate_staged_rotation_receipt(&staged, &replay, current_pks)
        .map_err(CryptoError::Verify)?;
    finalize_staged_rotation(path, &staged)?;
    Ok(RotationRecovery::Recovered)
}

fn last_receipt(path: &Path) -> Option<AuditReceipt> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|body| {
            body.lines()
                .rev()
                .find(|l| !l.trim().is_empty())
                .map(str::to_string)
        })
        .and_then(|line| serde_json::from_str::<AuditReceipt>(&line).ok())
}

fn build_receipt(
    path: &Path,
    signing_keys: &PqcSigningSecretKeys,
    event_type: &str,
    subject: &str,
    action: &str,
    next_signing_pks: Option<PqcSigningPublicKeys>,
) -> Result<AuditReceipt, CryptoError> {
    let (prev_hash, next_seq) = last_receipt(path)
        .map(|last| (last.event_hash, last.seq + 1))
        .unwrap_or_else(|| (GENESIS_HASH.to_string(), 1));

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let canonical = canonical_receipt_bytes(
        next_seq,
        ts,
        event_type,
        subject,
        action,
        &prev_hash,
        next_signing_pks.as_ref(),
    );
    let event_hash = sha3_512_hex(&canonical);
    let ml_dsa_87_sig_b64 = sign_ml_dsa_87(
        &signing_keys.ml_dsa_87_sk,
        SigDomain::Receipt,
        event_hash.as_bytes(),
    )?;

    Ok(AuditReceipt {
        seq: next_seq,
        ts,
        event_type: event_type.to_string(),
        subject: subject.to_string(),
        action: action.to_string(),
        previous_hash: prev_hash,
        event_hash,
        ml_dsa_87_sig_b64,
        next_signing_pks,
    })
}

fn append_serialized_receipt(path: &Path, receipt: &AuditReceipt) -> Result<(), CryptoError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| CryptoError::Encoding(format!("open receipts: {e}")))?;

    let mut line = serde_json::to_string(receipt).expect("serialize receipt");
    line.push('\n');
    f.write_all(line.as_bytes())
        .map_err(|e| CryptoError::Encoding(format!("write receipt: {e}")))?;
    f.sync_all()
        .map_err(|e| CryptoError::Encoding(format!("sync receipt: {e}")))?;
    Ok(())
}

fn read_staged_rotation(pending_path: &Path) -> Result<AuditReceipt, CryptoError> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts
        .open(pending_path)
        .map_err(|e| CryptoError::Verify(format!("open staged rotation: {e}")))?;
    let mut buf = String::new();
    f.read_to_string(&mut buf)
        .map_err(|e| CryptoError::Verify(format!("read staged rotation: {e}")))?;
    serde_json::from_str(&buf)
        .map_err(|e| CryptoError::Verify(format!("malformed staged rotation JSON ({e})")))
}

struct ReplayState {
    entries: usize,
    key_rotations: usize,
    expected_prev: String,
    expected_seq: u64,
    active_pks: PqcSigningPublicKeys,
    file_existed: bool,
}

fn replay_receipts_log(
    path: &Path,
    genesis_pks: &PqcSigningPublicKeys,
) -> Result<ReplayState, AuditVerifyReport> {
    let body = match std::fs::read_to_string(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ReplayState {
                entries: 0,
                key_rotations: 0,
                expected_prev: GENESIS_HASH.to_string(),
                expected_seq: 1,
                active_pks: genesis_pks.clone(),
                file_existed: false,
            });
        }
        Err(e) => {
            return Err(AuditVerifyReport {
                entries: 0,
                key_rotations: 0,
                valid: false,
                head_hash: GENESIS_HASH.to_string(),
                error: Some(format!("failed reading receipts log: {e}")),
            });
        }
    };

    let mut expected_prev = GENESIS_HASH.to_string();
    let mut expected_seq = 1u64;
    let mut count = 0usize;
    let mut rotations = 0usize;
    let mut active_pks = genesis_pks.clone();

    for (idx, line) in body.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let rec: AuditReceipt = match serde_json::from_str(line) {
            Ok(r) => r,
            Err(e) => {
                return Err(AuditVerifyReport {
                    entries: count,
                    key_rotations: rotations,
                    valid: false,
                    head_hash: expected_prev,
                    error: Some(format!("line {}: malformed JSON ({e})", idx + 1)),
                });
            }
        };
        if rec.seq != expected_seq || rec.previous_hash != expected_prev {
            return Err(AuditVerifyReport {
                entries: count,
                key_rotations: rotations,
                valid: false,
                head_hash: expected_prev,
                error: Some(format!("line {}: broken hash chain or seq mismatch", idx + 1)),
            });
        }
        let canonical = canonical_receipt_bytes(
            rec.seq,
            rec.ts,
            &rec.event_type,
            &rec.subject,
            &rec.action,
            &rec.previous_hash,
            rec.next_signing_pks.as_ref(),
        );
        let computed = sha3_512_hex(&canonical);
        if computed != rec.event_hash {
            return Err(AuditVerifyReport {
                entries: count,
                key_rotations: rotations,
                valid: false,
                head_hash: expected_prev,
                error: Some(format!("line {}: SHA3-512 digest mismatch", idx + 1)),
            });
        }
        if let Err(e) = verify_ml_dsa_87(
            &active_pks.ml_dsa_87_pk_b64,
            SigDomain::Receipt,
            rec.event_hash.as_bytes(),
            &rec.ml_dsa_87_sig_b64,
        ) {
            return Err(AuditVerifyReport {
                entries: count,
                key_rotations: rotations,
                valid: false,
                head_hash: expected_prev,
                error: Some(format!("line {}: ML-DSA-87 signature invalid ({e})", idx + 1)),
            });
        }
        if rec.event_type == EVENT_SIGNING_ROTATE {
            let Some(next) = rec.next_signing_pks else {
                return Err(AuditVerifyReport {
                    entries: count,
                    key_rotations: rotations,
                    valid: false,
                    head_hash: expected_prev,
                    error: Some(format!("line {}: vault.signing.rotate missing next_signing_pks", idx + 1)),
                });
            };
            let expected_action = format!("new_signing_pks_hash={}", next.canonical_hash_hex());
            if rec.action != expected_action {
                return Err(AuditVerifyReport {
                    entries: count,
                    key_rotations: rotations,
                    valid: false,
                    head_hash: expected_prev,
                    error: Some(format!("line {}: rotation hash mismatch", idx + 1)),
                });
            }
            active_pks = next;
            rotations += 1;
        } else if rec.next_signing_pks.is_some() {
            return Err(AuditVerifyReport {
                entries: count,
                key_rotations: rotations,
                valid: false,
                head_hash: expected_prev,
                error: Some(format!(
                    "line {}: unexpected next_signing_pks on non-rotation event",
                    idx + 1
                )),
            });
        }

        expected_prev = rec.event_hash;
        expected_seq += 1;
        count += 1;
    }

    Ok(ReplayState {
        entries: count,
        key_rotations: rotations,
        expected_prev,
        expected_seq,
        active_pks,
        file_existed: true,
    })
}

fn validate_staged_rotation_receipt(
    rec: &AuditReceipt,
    replay: &ReplayState,
    current_pks: &PqcSigningPublicKeys,
) -> Result<(), String> {
    if rec.event_type != EVENT_SIGNING_ROTATE {
        return Err(format!(
            "staged receipt event_type `{}` is not `{EVENT_SIGNING_ROTATE}`",
            rec.event_type
        ));
    }
    if rec.seq != replay.expected_seq || rec.previous_hash != replay.expected_prev {
        return Err("staged rotation receipt broken hash chain or seq mismatch".into());
    }
    let canonical = canonical_receipt_bytes(
        rec.seq,
        rec.ts,
        &rec.event_type,
        &rec.subject,
        &rec.action,
        &rec.previous_hash,
        rec.next_signing_pks.as_ref(),
    );
    let computed = sha3_512_hex(&canonical);
    if computed != rec.event_hash {
        return Err("staged rotation receipt SHA3-512 digest mismatch".into());
    }
    verify_ml_dsa_87(
        &replay.active_pks.ml_dsa_87_pk_b64,
        SigDomain::Receipt,
        rec.event_hash.as_bytes(),
        &rec.ml_dsa_87_sig_b64,
    )
    .map_err(|e| format!("staged rotation receipt ML-DSA-87 signature invalid ({e})"))?;
    let Some(next) = rec.next_signing_pks.as_ref() else {
        return Err("staged rotation receipt missing next_signing_pks".into());
    };
    let expected_action = format!("new_signing_pks_hash={}", next.canonical_hash_hex());
    if rec.action != expected_action {
        return Err("staged rotation receipt action hash mismatch".into());
    }
    if next != current_pks {
        return Err("staged rotation receipt next_signing_pks does not match current vault signing_pks".into());
    }
    Ok(())
}

/// Verify the entire SHA3-512 hash chain and EVERY ML-DSA-87 (`SigDomain::Receipt`) signature,
/// starting from `genesis_pks`, following every signed `vault.signing.rotate` transition (including
/// any cryptographically valid pending staged rotation from an interrupted `rekey` — S3), and
/// asserting the final active key matches `current_pks` (B5).
pub fn verify_chain(
    path: &Path,
    genesis_pks: &PqcSigningPublicKeys,
    current_pks: &PqcSigningPublicKeys,
) -> AuditVerifyReport {
    let replay = match replay_receipts_log(path, genesis_pks) {
        Ok(r) => r,
        Err(report) => return report,
    };

    if replay.active_pks == *current_pks {
        return AuditVerifyReport {
            entries: replay.entries,
            key_rotations: replay.key_rotations,
            valid: true,
            head_hash: replay.expected_prev,
            error: None,
        };
    }

    // S3: If a crash occurred right after committing the rotated manifest and before appending
    // the staged rotation receipt, verify the pending WAL receipt against `active_pks -> current_pks`.
    let pending_path = pending_rotation_path(path);
    if std::fs::symlink_metadata(&pending_path).is_ok() {
        match read_staged_rotation(&pending_path)
            .map_err(|e| e.to_string())
            .and_then(|rec| {
                validate_staged_rotation_receipt(&rec, &replay, current_pks)?;
                Ok(rec)
            }) {
            Ok(rec) => {
                return AuditVerifyReport {
                    entries: replay.entries + 1,
                    key_rotations: replay.key_rotations + 1,
                    valid: true,
                    head_hash: rec.event_hash,
                    error: None,
                };
            }
            Err(reason) => {
                return AuditVerifyReport {
                    entries: replay.entries,
                    key_rotations: replay.key_rotations,
                    valid: false,
                    head_hash: replay.expected_prev,
                    error: Some(format!("staged rotation receipt invalid: {reason}")),
                };
            }
        }
    }

    AuditVerifyReport {
        entries: replay.entries,
        key_rotations: replay.key_rotations,
        valid: false,
        head_hash: replay.expected_prev,
        error: Some(if !replay.file_existed {
            "missing receipts log after signing-key rotation".into()
        } else {
            "final audit signing key does not match current vault signing_pks".into()
        }),
    }
}

pub fn sign_checkpoint(
    report: &AuditVerifyReport,
    keys: &PqcSigningSecretKeys,
) -> Result<AuditCheckpoint, CryptoError> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let msg = canonical_checkpoint_bytes(report.entries, &report.head_hash, ts);
    let dual_sig = sign_dual_pqc(keys, SigDomain::Checkpoint, &msg)?;
    Ok(AuditCheckpoint {
        entries: report.entries,
        head_hash: report.head_hash.clone(),
        ts,
        dual_sig,
    })
}

pub fn verify_checkpoint(
    cp: &AuditCheckpoint,
    pks: &PqcSigningPublicKeys,
) -> Result<(), CryptoError> {
    let msg = canonical_checkpoint_bytes(cp.entries, &cp.head_hash, cp.ts);
    verify_dual_pqc(pks, SigDomain::Checkpoint, &msg, &cp.dual_sig)
}
