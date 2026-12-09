//! Post-Quantum Tamper-Evident Audit Log (`receipts.jsonl`, atomic `0600`) with Key-Rotation Schedule (B5).
//!
//! - Canonical binary framing (`canon(x)`), `SHA3-512` hash chain, domain-isolated `ML-DSA-87`
//!   (`SigDomain::Receipt`) signatures per event, and dual-signed (`ML-DSA-87` + `SLH-DSA-SHAKE-256f`,
//!   `SigDomain::Checkpoint`) checkpoints.
//! - **Signing-Key Rotation Schedule (B5):** When `rekey` rotates signing keys, `append_signing_rotation`
//!   emits a `vault.signing.rotate` receipt **signed by the OLD key** carrying the new signing public keys.
//!   `verify_chain` starts from the authenticated genesis signing keys and follows every signed rotation
//!   through to the vault's current signing keys!

use crate::canon::CanonEncoder;
use crate::crypto::{
    CryptoError, DualPqcSignature, PqcSigningPublicKeys, PqcSigningSecretKeys, SigDomain,
    sha3_512_hex, sign_dual_pqc, sign_ml_dsa_87, verify_dual_pqc, verify_ml_dsa_87,
};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::Path;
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

pub fn append_receipt(
    path: &Path,
    signing_keys: &PqcSigningSecretKeys,
    event_type: &str,
    subject: &str,
    action: &str,
) -> Result<AuditReceipt, CryptoError> {
    append_receipt_inner(path, signing_keys, event_type, subject, action, None)
}

/// Emit a `vault.signing.rotate` receipt signed by the **OLD** signing key carrying `new_pks` (B5).
pub fn append_signing_rotation(
    path: &Path,
    old_signing_keys: &PqcSigningSecretKeys,
    vault_id: &str,
    new_pks: &PqcSigningPublicKeys,
) -> Result<AuditReceipt, CryptoError> {
    let action = format!("new_signing_pks_hash={}", new_pks.canonical_hash_hex());
    append_receipt_inner(
        path,
        old_signing_keys,
        EVENT_SIGNING_ROTATE,
        vault_id,
        &action,
        Some(new_pks.clone()),
    )
}

fn append_receipt_inner(
    path: &Path,
    signing_keys: &PqcSigningSecretKeys,
    event_type: &str,
    subject: &str,
    action: &str,
    next_signing_pks: Option<PqcSigningPublicKeys>,
) -> Result<AuditReceipt, CryptoError> {
    let (prev_hash, next_seq) = std::fs::read_to_string(path)
        .ok()
        .and_then(|body| body.lines().rev().find(|l| !l.trim().is_empty()).map(str::to_string))
        .and_then(|line| serde_json::from_str::<AuditReceipt>(&line).ok())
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

    let receipt = AuditReceipt {
        seq: next_seq,
        ts,
        event_type: event_type.to_string(),
        subject: subject.to_string(),
        action: action.to_string(),
        previous_hash: prev_hash,
        event_hash,
        ml_dsa_87_sig_b64,
        next_signing_pks,
    };

    if let Some(parent) = path.parent() {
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

    let mut line = serde_json::to_string(&receipt).expect("serialize receipt");
    line.push('\n');
    f.write_all(line.as_bytes())
        .map_err(|e| CryptoError::Encoding(format!("write receipt: {e}")))?;
    Ok(receipt)
}

/// Verify the entire SHA3-512 hash chain and EVERY ML-DSA-87 (`SigDomain::Receipt`) signature,
/// starting from `genesis_pks`, following every signed `vault.signing.rotate` transition, and
/// asserting the final active key matches `current_pks` (B5).
pub fn verify_chain(
    path: &Path,
    genesis_pks: &PqcSigningPublicKeys,
    current_pks: &PqcSigningPublicKeys,
) -> AuditVerifyReport {
    let Ok(body) = std::fs::read_to_string(path) else {
        return AuditVerifyReport {
            entries: 0,
            key_rotations: 0,
            valid: genesis_pks == current_pks,
            head_hash: GENESIS_HASH.to_string(),
            error: if genesis_pks == current_pks {
                None
            } else {
                Some("missing receipts log after signing-key rotation".into())
            },
        };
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
                return AuditVerifyReport {
                    entries: count,
                    key_rotations: rotations,
                    valid: false,
                    head_hash: expected_prev,
                    error: Some(format!("line {}: malformed JSON ({e})", idx + 1)),
                };
            }
        };
        if rec.seq != expected_seq || rec.previous_hash != expected_prev {
            return AuditVerifyReport {
                entries: count,
                key_rotations: rotations,
                valid: false,
                head_hash: expected_prev,
                error: Some(format!("line {}: broken hash chain or seq mismatch", idx + 1)),
            };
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
            return AuditVerifyReport {
                entries: count,
                key_rotations: rotations,
                valid: false,
                head_hash: expected_prev,
                error: Some(format!("line {}: SHA3-512 digest mismatch", idx + 1)),
            };
        }
        if let Err(e) = verify_ml_dsa_87(
            &active_pks.ml_dsa_87_pk_b64,
            SigDomain::Receipt,
            rec.event_hash.as_bytes(),
            &rec.ml_dsa_87_sig_b64,
        ) {
            return AuditVerifyReport {
                entries: count,
                key_rotations: rotations,
                valid: false,
                head_hash: expected_prev,
                error: Some(format!("line {}: ML-DSA-87 signature invalid ({e})", idx + 1)),
            };
        }
        if rec.event_type == EVENT_SIGNING_ROTATE {
            let Some(next) = rec.next_signing_pks else {
                return AuditVerifyReport {
                    entries: count,
                    key_rotations: rotations,
                    valid: false,
                    head_hash: expected_prev,
                    error: Some(format!("line {}: vault.signing.rotate missing next_signing_pks", idx + 1)),
                };
            };
            let expected_action = format!("new_signing_pks_hash={}", next.canonical_hash_hex());
            if rec.action != expected_action {
                return AuditVerifyReport {
                    entries: count,
                    key_rotations: rotations,
                    valid: false,
                    head_hash: expected_prev,
                    error: Some(format!("line {}: rotation hash mismatch", idx + 1)),
                };
            }
            active_pks = next;
            rotations += 1;
        } else if rec.next_signing_pks.is_some() {
            return AuditVerifyReport {
                entries: count,
                key_rotations: rotations,
                valid: false,
                head_hash: expected_prev,
                error: Some(format!(
                    "line {}: unexpected next_signing_pks on non-rotation event",
                    idx + 1
                )),
            };
        }

        expected_prev = rec.event_hash;
        expected_seq += 1;
        count += 1;
    }

    if active_pks != *current_pks {
        return AuditVerifyReport {
            entries: count,
            key_rotations: rotations,
            valid: false,
            head_hash: expected_prev,
            error: Some("final audit signing key does not match current vault signing_pks".into()),
        };
    }

    AuditVerifyReport {
        entries: count,
        key_rotations: rotations,
        valid: true,
        head_hash: expected_prev,
        error: None,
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
