//! Post-Quantum Tamper-Evident Audit Log (`receipts.jsonl`, mode `0600`).
//!
//! Every vault operation appends a canonical JSON event linked by a **SHA3-512** (NIST FIPS 202)
//! hash chain and signed with **ML-DSA-87** (NIST FIPS 204, Category 5). Records references,
//! destinations, and action outcomes ONLY — never secret values.

use crate::crypto::{
    CryptoError, DualPqcSignature, PqcSigningPublicKeys, PqcSigningSecretKeys, sha3_512_hex,
    sign_dual_pqc, sign_ml_dsa_87, verify_dual_pqc, verify_ml_dsa_87,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const GENESIS_HASH: &str = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditVerifyReport {
    pub entries: usize,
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

fn canonical_payload(
    seq: u64,
    ts: u64,
    event_type: &str,
    subject: &str,
    action: &str,
    previous_hash: &str,
) -> String {
    let mut map = BTreeMap::new();
    map.insert("action", action.to_string());
    map.insert("event_type", event_type.to_string());
    map.insert("previous_hash", previous_hash.to_string());
    map.insert("seq", seq.to_string());
    map.insert("subject", subject.to_string());
    map.insert("ts", ts.to_string());
    serde_json::to_string(&map).expect("canonical json")
}

/// Append a SHA3-512 hash-chained, ML-DSA-87 signed audit receipt to `path`.
pub fn append_receipt(
    path: &Path,
    signing_keys: &PqcSigningSecretKeys,
    event_type: &str,
    subject: &str,
    action: &str,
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

    let canonical = canonical_payload(next_seq, ts, event_type, subject, action, &prev_hash);
    let mut hash_input = Vec::with_capacity(prev_hash.len() + canonical.len() + 1);
    hash_input.extend_from_slice(prev_hash.as_bytes());
    hash_input.push(b'|');
    hash_input.extend_from_slice(canonical.as_bytes());
    let event_hash = sha3_512_hex(&hash_input);

    let ml_dsa_87_sig_b64 = sign_ml_dsa_87(&signing_keys.ml_dsa_87_sk, event_hash.as_bytes())?;

    let receipt = AuditReceipt {
        seq: next_seq,
        ts,
        event_type: event_type.to_string(),
        subject: subject.to_string(),
        action: action.to_string(),
        previous_hash: prev_hash,
        event_hash,
        ml_dsa_87_sig_b64,
    };

    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| CryptoError::Encoding(format!("open receipts: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    let mut line = serde_json::to_string(&receipt).expect("serialize receipt");
    line.push('\n');
    f.write_all(line.as_bytes())
        .map_err(|e| CryptoError::Encoding(format!("write receipt: {e}")))?;
    Ok(receipt)
}

/// Verify the entire SHA3-512 hash chain and EVERY ML-DSA-87 signature on `path`.
pub fn verify_chain(path: &Path, pks: &PqcSigningPublicKeys) -> AuditVerifyReport {
    let Ok(body) = std::fs::read_to_string(path) else {
        return AuditVerifyReport {
            entries: 0,
            valid: true,
            head_hash: GENESIS_HASH.to_string(),
            error: None,
        };
    };

    let mut expected_prev = GENESIS_HASH.to_string();
    let mut expected_seq = 1u64;
    let mut count = 0usize;

    for (idx, line) in body.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let rec: AuditReceipt = match serde_json::from_str(line) {
            Ok(r) => r,
            Err(e) => {
                return AuditVerifyReport {
                    entries: count,
                    valid: false,
                    head_hash: expected_prev,
                    error: Some(format!("line {}: malformed JSON ({e})", idx + 1)),
                };
            }
        };
        if rec.seq != expected_seq || rec.previous_hash != expected_prev {
            return AuditVerifyReport {
                entries: count,
                valid: false,
                head_hash: expected_prev,
                error: Some(format!("line {}: broken hash chain or seq mismatch", idx + 1)),
            };
        }
        let canonical = canonical_payload(
            rec.seq,
            rec.ts,
            &rec.event_type,
            &rec.subject,
            &rec.action,
            &rec.previous_hash,
        );
        let mut hash_input = Vec::with_capacity(rec.previous_hash.len() + canonical.len() + 1);
        hash_input.extend_from_slice(rec.previous_hash.as_bytes());
        hash_input.push(b'|');
        hash_input.extend_from_slice(canonical.as_bytes());
        let computed = sha3_512_hex(&hash_input);
        if computed != rec.event_hash {
            return AuditVerifyReport {
                entries: count,
                valid: false,
                head_hash: expected_prev,
                error: Some(format!("line {}: SHA3-512 digest mismatch", idx + 1)),
            };
        }
        if let Err(e) = verify_ml_dsa_87(&pks.ml_dsa_87_pk_b64, rec.event_hash.as_bytes(), &rec.ml_dsa_87_sig_b64) {
            return AuditVerifyReport {
                entries: count,
                valid: false,
                head_hash: expected_prev,
                error: Some(format!("line {}: ML-DSA-87 signature invalid ({e})", idx + 1)),
            };
        }
        expected_prev = rec.event_hash;
        expected_seq += 1;
        count += 1;
    }

    AuditVerifyReport {
        entries: count,
        valid: true,
        head_hash: expected_prev,
        error: None,
    }
}

/// Produce a dual-signed (`ML-DSA-87` + hash-based `SLH-DSA-SHAKE-256f`) checkpoint over the chain head.
pub fn sign_checkpoint(
    report: &AuditVerifyReport,
    keys: &PqcSigningSecretKeys,
) -> Result<AuditCheckpoint, CryptoError> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let msg = format!("alex-vault.checkpoint.v1|{}|{}|{}", report.entries, report.head_hash, ts);
    let dual_sig = sign_dual_pqc(keys, msg.as_bytes())?;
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
    let msg = format!("alex-vault.checkpoint.v1|{}|{}|{}", cp.entries, cp.head_hash, cp.ts);
    verify_dual_pqc(pks, msg.as_bytes(), &cp.dual_sig)
}
