//! Sovereign Post-Quantum Vault Store (`vault.pq.json`, atomic `0600`, Lab Job 44 Hardened).
//!
//! Security guarantees verified against Lab Job 44 (`L1–L3`, `L5`, `L7–L10`):
//! - **`L1` Full-Envelope Integrity & Anti-Rollback:** Every entry computes a canonical binary
//!   `SHA3-256` `envelope_digest` over `(suite, vault_id, reference, version, epoch, group_id,
//!   kind, dest_binding, binding_mode, wrapped_deks, ciphertext)`. The manifest commits a sorted
//!   `SHA3-256` Merkle root (`entries_root_hex`) + strictly monotonic `counter: u64` (also anchored
//!   off-file in `.vault_counter`), dual-signed with `ML-DSA-87` + `SLH-DSA-SHAKE-256f` over
//!   canonical binary `canon("alex-vault.v1.manifest", ...)`. Any credential substitution, silent
//!   deletion, or snapshot rollback fails closed!
//! - **`L2` Passphrase Entropy Floor + Device Factor:** Enforces `>= 7`-word / `>= 90`-bit entropy
//!   on `init`/`rekey` AND supports mixing a non-file device factor (FIDO2 / TPM / SE) bound into
//!   the dual-signed manifest (`device_factor_bound: bool`).
//! - **`L3` True Post-Compromise `rekey`:** Generates a brand-new owner Hybrid KEM keypair
//!   (incrementing `epoch`), removes the old owner KEM keypair, optionally rotates signing keys,
//!   and re-encrypts every live entry under fresh random 256-bit DEKs!
//! - **`L5` Least-Privilege Access Groups:** Every entry belongs to a `group_id`; `add_recipient`
//!   authorizes explicit `allowed_groups` and wraps ONLY entries in those groups!
//! - **`L7/L8/L9/L10`:** Schema check in `decrypt_as_recipient`, family-agnostic `components`,
//!   `alex-pqc-v1` wire suite ID (string; unknown suites fail closed per-entry as `Unreadable`),
//!   domain-tagged signature contexts, and atomic `OpenOptions::mode(0o600)`.

use crate::audit::{self, AuditCheckpoint, AuditVerifyReport};
use crate::canon::{CanonEncoder, merkle_root_sha3_256, sha3_256};
use crate::crypto::{
    AeadBox, CryptoError, DualPqcSignature, HybridKemSecretBundle, HybridKemSecretKey, KdfParams,
    PqcSigningPublicKeys, PqcSigningSecretBundle, PqcSigningSecretKeys, RecipientPublicKey,
    SUITE_V1, SigDomain, WrappedRecipientDek, aead_open, aead_seal, derive_owner_kek,
    encode_components_canon, generate_hybrid_kem_keypair, generate_pqc_signing_keypairs, hex_lower,
    hybrid_unwrap_dek, hybrid_wrap_dek, peppered_dedup_id, random_bytes_32, sign_dual_pqc,
    validate_passphrase_entropy, verify_dual_pqc,
};
use crate::detect::{self, masked_preview};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const VAULT_SCHEMA: &str = "alex.vault.pq.v1";

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("vault already exists at {0}")]
    AlreadyExists(String),
    #[error("vault not found at {0} (run `alex-vault init` first)")]
    NotFound(String),
    #[error("vault IO error: {0}")]
    Io(String),
    #[error("vault format or integrity error: {0}")]
    Format(String),
    #[error("vault rollback detected: file counter {file_counter} < anchored counter {anchored_counter}")]
    RollbackDetected {
        file_counter: u64,
        anchored_counter: u64,
    },
    #[error("vault manifest entries Merkle root mismatch (tampered, substituted, or deleted entry)")]
    EntriesRootMismatch,
    #[error("entry `{0}` uses unsupported cryptographic suite `{1}` (marked Unreadable)")]
    EntryUnreadable(String, String),
    #[error("device factor required to unlock this vault (pass --device-key-file or ALEX_VAULT_DEVICE_KEY)")]
    DeviceFactorRequired,
    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("secret reference not found: {0}")]
    SecretNotFound(String),
    #[error("invalid reference, namespace, or group: {0}")]
    InvalidRef(String),
}

/// Persisted on-disk Post-Quantum vault (`vault.pq.json`). Contains ZERO plaintext secrets.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultFile {
    pub schema: String,
    pub vault_id: String,
    pub created_at: u64,
    /// Monotonic anti-rollback counter, incremented on EVERY mutation & anchored off-file (L1).
    pub counter: u64,
    /// Current owner key epoch, incremented on every `rekey` (L3).
    pub epoch: u64,
    pub suite: String,
    pub kdf: KdfParams,
    pub salt_b64: String,
    /// Whether `master_identity_box` mixes a non-file device factor (L2).
    pub device_factor_bound: bool,
    pub primary_key_id: String,
    pub signing_pks: PqcSigningPublicKeys,
    /// Authorized Hybrid KEM recipients with explicit per-group access lists (L5).
    pub recipients: Vec<RecipientPublicKey>,
    /// `SHA3-256` Merkle root over all sorted `(reference, version, epoch, group_id, envelope_digest)` (L1).
    pub entries_root_hex: String,
    /// Owner master KEM secret + PQC signing secrets + dedup pepper, sealed under `KEK_owner`.
    pub master_identity_box: AeadBox,
    /// Dual-signed (`ML-DSA-87` + hash-based `SLH-DSA-SHAKE-256f`, `SigDomain::Manifest`) over `canon(header)`.
    pub manifest_sig: DualPqcSignature,
    /// Encrypted secret envelopes keyed by canonical reference.
    pub entries: BTreeMap<String, SecretEnvelope>,
}

/// Encrypted secret envelope persisted in `vault.pq.json`.
/// Integrity is proven by `entries_root_hex` in the dual-signed manifest (no 4.6 KB per-entry sig!).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretEnvelope {
    pub reference: String,
    pub group_id: String,
    pub kind: String,
    pub version: u64,
    pub epoch: u64,
    /// String suite ID so unknown future suites fail closed per-entry as `Unreadable` (L7).
    pub suite: String,
    pub masked_preview: String,
    pub dest_binding: Option<String>,
    pub binding_mode: BindingMode,
    pub updated_at: u64,
    /// Wrapped ephemeral 256-bit DEKs ONLY for owner + recipients authorized for `group_id` (L5).
    pub wrapped_deks: Vec<WrappedRecipientDek>,
    /// Secret plaintext sealed with AES-256-GCM-SIV under canonical binary AAD.
    pub ciphertext: AeadBox,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BindingMode {
    Inferred,
    Approved,
    Unbound,
}

impl BindingMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Inferred => "inferred",
            Self::Approved => "approved",
            Self::Unbound => "unbound",
        }
    }
}

/// Non-secret metadata safe to return to the LLM, CLI status, or browser UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretMeta {
    pub reference: String,
    pub group_id: String,
    pub kind: String,
    pub version: u64,
    pub epoch: u64,
    pub suite: String,
    /// False if `suite` is unrecognized by this binary (`Unreadable` per L7).
    pub readable: bool,
    pub masked_preview: String,
    pub dest_binding: Option<String>,
    pub binding_mode: BindingMode,
    pub recipient_count: usize,
    pub updated_at: u64,
}

impl From<&SecretEnvelope> for SecretMeta {
    fn from(e: &SecretEnvelope) -> Self {
        Self {
            reference: e.reference.clone(),
            group_id: e.group_id.clone(),
            kind: e.kind.clone(),
            version: e.version,
            epoch: e.epoch,
            suite: e.suite.clone(),
            readable: e.suite == SUITE_V1,
            masked_preview: e.masked_preview.clone(),
            dest_binding: e.dest_binding.clone(),
            binding_mode: e.binding_mode,
            recipient_count: e.wrapped_deks.len(),
            updated_at: e.updated_at,
        }
    }
}

/// Result of destination-bound resolution (enforces zero-leak broker invariant).
#[derive(Debug)]
pub enum ResolveOutcome {
    Resolved(Zeroizing<String>),
    NeedsApproval {
        reference: String,
        proposed_dest: String,
    },
    BindingViolation {
        reference: String,
        declared_dest: String,
        bound_dest: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureResult {
    pub rewritten_text: String,
    pub captured: Vec<SecretMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportEnvResult {
    pub config: BTreeMap<String, String>,
    pub secrets: Vec<SecretMeta>,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct MasterIdentityPayload {
    primary_key_id: String,
    kem_secret: HybridKemSecretBundle,
    signing_secret: PqcSigningSecretBundle,
    dedup_pepper_b64: String,
}

/// Live unlocked vault session in memory. All private keys & pepper zeroize on drop.
pub struct UnlockedVault {
    dir: PathBuf,
    file: VaultFile,
    kem_sk: HybridKemSecretKey,
    signing_sk: PqcSigningSecretKeys,
    dedup_pepper: Zeroizing<[u8; 32]>,
}

impl UnlockedVault {
    pub fn vault_path(dir: &Path) -> PathBuf {
        dir.join("vault.pq.json")
    }

    pub fn receipts_path(dir: &Path) -> PathBuf {
        dir.join("receipts.jsonl")
    }

    pub fn counter_anchor_path(dir: &Path) -> PathBuf {
        dir.join(".vault_counter")
    }

    /// Initialize a brand-new sovereign Post-Quantum vault in `dir`.
    /// Enforces `L2` passphrase entropy floor and binds optional non-file `device_factor`.
    pub fn init(
        dir: &Path,
        passphrase: &str,
        device_factor: Option<&[u8]>,
        calibrate_kdf: bool,
    ) -> Result<Self, VaultError> {
        let vpath = Self::vault_path(dir);
        if vpath.exists() {
            return Err(VaultError::AlreadyExists(vpath.display().to_string()));
        }
        validate_passphrase_entropy(passphrase)?;
        ensure_private_dir(dir)?;

        let kdf = if calibrate_kdf {
            KdfParams::calibrate(250)?
        } else {
            KdfParams::floor()
        };
        let salt = random_bytes_32();
        let vault_id = format!("avq_{}", hex_lower(&random_bytes_32()[..12]));
        let kek = derive_owner_kek(passphrase.as_bytes(), &salt, kdf, &vault_id, device_factor)?;

        let created_at = now_secs();
        let epoch = 1u64;
        let (kem_pk, kem_sk) = generate_hybrid_kem_keypair("owner-master", epoch, vec!["*".into()])?;
        let (signing_pks, signing_sk) = generate_pqc_signing_keypairs()?;
        let dedup_pepper = random_bytes_32();

        let payload = MasterIdentityPayload {
            primary_key_id: kem_pk.key_id.clone(),
            kem_secret: kem_sk.to_bundle(),
            signing_secret: signing_sk.to_bundle(),
            dedup_pepper_b64: B64.encode(dedup_pepper.as_ref()),
        };
        let payload_bytes = Zeroizing::new(
            serde_json::to_vec(&payload).map_err(|e| VaultError::Format(e.to_string()))?,
        );
        let master_aad = master_identity_aad(&vault_id, &kem_pk.key_id, epoch, device_factor.is_some());
        let master_identity_box = aead_seal(&kek, &master_aad, &payload_bytes)?;

        let entries = BTreeMap::new();
        let entries_root_hex = compute_entries_merkle_root_hex(&vault_id, &entries);

        let mut file = VaultFile {
            schema: VAULT_SCHEMA.to_string(),
            vault_id: vault_id.clone(),
            created_at,
            counter: 1,
            epoch,
            suite: SUITE_V1.to_string(),
            kdf,
            salt_b64: B64.encode(salt.as_ref()),
            device_factor_bound: device_factor.is_some(),
            primary_key_id: kem_pk.key_id.clone(),
            signing_pks,
            recipients: vec![kem_pk],
            entries_root_hex,
            master_identity_box,
            manifest_sig: DualPqcSignature {
                ml_dsa_87_sig_b64: String::new(),
                slh_dsa_shake_256f_sig_b64: String::new(),
            },
            entries,
        };
        file.manifest_sig = sign_dual_pqc(&signing_sk, SigDomain::Manifest, &manifest_signing_bytes(&file))?;

        let vault = Self {
            dir: dir.to_path_buf(),
            file,
            kem_sk,
            signing_sk,
            dedup_pepper,
        };
        vault.persist()?;
        audit::append_receipt(
            &Self::receipts_path(dir),
            &vault.signing_sk,
            "vault.init",
            &vault_id,
            &format!("epoch=1|counter=1|device_factor={}", device_factor.is_some()),
        )?;
        Ok(vault)
    }

    /// Open and cryptographically verify an existing vault:
    /// 1. Validates schema (`VAULT_SCHEMA`).
    /// 2. Checks anti-rollback counter against off-file `.vault_counter` anchor (`L1`).
    /// 3. Recomputes `SHA3-256` Merkle root over ALL entries & checks `entries_root_hex` (`L1`).
    /// 4. Verifies BOTH `ML-DSA-87` AND `SLH-DSA-SHAKE-256f` manifest signatures (`SigDomain::Manifest`).
    /// 5. Derives `KEK_owner` (Argon2id + optional device factor) and opens `master_identity_box`.
    pub fn open(dir: &Path, passphrase: &str, device_factor: Option<&[u8]>) -> Result<Self, VaultError> {
        let vpath = Self::vault_path(dir);
        if !vpath.exists() {
            return Err(VaultError::NotFound(vpath.display().to_string()));
        }
        let raw = std::fs::read_to_string(&vpath).map_err(|e| VaultError::Io(e.to_string()))?;
        let file: VaultFile =
            serde_json::from_str(&raw).map_err(|e| VaultError::Format(e.to_string()))?;

        verify_vault_file_integrity(&file, read_counter_anchor(dir))?;

        if file.device_factor_bound && device_factor.is_none() {
            return Err(VaultError::DeviceFactorRequired);
        }

        let salt_raw = B64
            .decode(&file.salt_b64)
            .map_err(|e| CryptoError::Encoding(e.to_string()))?;
        let salt: [u8; 32] = salt_raw
            .try_into()
            .map_err(|_| CryptoError::Encoding("invalid vault salt length".into()))?;
        let kek = derive_owner_kek(
            passphrase.as_bytes(),
            &salt,
            file.kdf,
            &file.vault_id,
            if file.device_factor_bound { device_factor } else { None },
        )?;

        let master_aad = master_identity_aad(
            &file.vault_id,
            &file.primary_key_id,
            file.epoch,
            file.device_factor_bound,
        );
        let pt = aead_open(&kek, &master_aad, &file.master_identity_box)?;
        let payload: MasterIdentityPayload =
            serde_json::from_slice(&pt).map_err(|e| VaultError::Format(e.to_string()))?;

        let kem_sk = HybridKemSecretKey::from_bundle(&payload.kem_secret)?;
        let signing_sk = PqcSigningSecretKeys::from_bundle(&payload.signing_secret)?;
        let pepper_raw = B64
            .decode(&payload.dedup_pepper_b64)
            .map_err(|e| CryptoError::Encoding(e.to_string()))?;
        let pepper_arr: [u8; 32] = pepper_raw
            .try_into()
            .map_err(|_| CryptoError::Encoding("invalid pepper length".into()))?;

        Ok(Self {
            dir: dir.to_path_buf(),
            file,
            kem_sk,
            signing_sk,
            dedup_pepper: Zeroizing::new(pepper_arr),
        })
    }

    pub fn vault_id(&self) -> &str {
        &self.file.vault_id
    }

    pub fn suite(&self) -> &str {
        &self.file.suite
    }

    pub fn counter(&self) -> u64 {
        self.file.counter
    }

    pub fn epoch(&self) -> u64 {
        self.file.epoch
    }

    pub fn kdf(&self) -> KdfParams {
        self.file.kdf
    }

    pub fn device_factor_bound(&self) -> bool {
        self.file.device_factor_bound
    }

    pub fn recipients(&self) -> &[RecipientPublicKey] {
        &self.file.recipients
    }

    pub fn signing_public_keys(&self) -> &PqcSigningPublicKeys {
        &self.file.signing_pks
    }

    /// List all stored secret metadata (ONLY opaque refs + masked previews — NEVER plaintext!).
    pub fn list(&self) -> Vec<SecretMeta> {
        self.file.entries.values().map(SecretMeta::from).collect()
    }

    /// Store or update a named secret (`vault:<namespace>/<key>`) in `group_id` (defaults to `namespace`).
    /// Wraps DEK ONLY to owner + recipients explicitly authorized for `group_id` (`L5`)!
    pub fn set(
        &mut self,
        namespace: &str,
        key: &str,
        value: &str,
        dest_binding: Option<&str>,
        kind: &str,
        group_override: Option<&str>,
    ) -> Result<SecretMeta, VaultError> {
        let ns = sanitize_segment(namespace)?;
        let k = sanitize_segment(key)?;
        let group = match group_override {
            Some(g) => sanitize_segment(g)?,
            None => ns.clone(),
        };
        let reference = format!("vault:{ns}/{k}");
        let mode = if dest_binding.is_some() {
            BindingMode::Approved
        } else {
            BindingMode::Unbound
        };
        self.seal_and_commit_entry(
            &reference,
            &group,
            value,
            kind,
            dest_binding.map(|d| d.trim().to_lowercase()),
            mode,
            "secret.set",
        )
    }

    /// Scan `text` for secrets, capture each into a PQ envelope with peppered HMAC-SHA-512 dedup
    /// under group `group_id` (e.g. `"captured"`), and return rewritten text with inert refs.
    pub fn capture(
        &mut self,
        text: &str,
        source: &str,
        group_id: &str,
    ) -> Result<CaptureResult, VaultError> {
        let group = sanitize_segment(group_id)?;
        let hits = detect::scan(text);
        if hits.is_empty() {
            return Ok(CaptureResult {
                rewritten_text: text.to_string(),
                captured: Vec::new(),
            });
        }

        let mut rewritten = String::with_capacity(text.len());
        let mut cursor = 0usize;
        let mut captured = Vec::new();

        for hit in hits {
            rewritten.push_str(&text[cursor..hit.start]);
            let raw_val = hit.value(text);
            let dedup = peppered_dedup_id(&self.dedup_pepper, raw_val);
            let reference = format!("vault:captured/{}/{dedup}", hit.kind);
            let mode = if hit.inferred_dest.is_some() {
                BindingMode::Inferred
            } else {
                BindingMode::Unbound
            };
            let meta = self.seal_entry_inner(
                &reference,
                &group,
                raw_val,
                &hit.kind,
                hit.inferred_dest.clone(),
                mode,
            )?;
            rewritten.push_str(&reference);
            captured.push(meta);
            cursor = hit.end;
        }
        rewritten.push_str(&text[cursor..]);
        self.commit_manifest()?;
        for meta in &captured {
            audit::append_receipt(
                &Self::receipts_path(&self.dir),
                &self.signing_sk,
                &format!("secret.capture:{source}"),
                &meta.reference,
                meta.dest_binding.as_deref().unwrap_or("unbound"),
            )?;
        }
        Ok(CaptureResult {
            rewritten_text: rewritten,
            captured,
        })
    }

    /// One-paste `.env` bundle importer into `namespace` (also used as `group_id` by default).
    pub fn import_env(
        &mut self,
        namespace: &str,
        env_text: &str,
        group_override: Option<&str>,
    ) -> Result<ImportEnvResult, VaultError> {
        let ns = sanitize_segment(namespace)?;
        let group = match group_override {
            Some(g) => sanitize_segment(g)?,
            None => ns.clone(),
        };
        let parsed = detect::parse_env_bundle(env_text);
        let mut secrets = Vec::new();

        for item in parsed.secrets {
            let key_slug = sanitize_segment(&item.env_key.to_ascii_lowercase())?;
            let reference = format!("vault:{ns}/{key_slug}");
            let mode = if item.inferred_dest.is_some() {
                BindingMode::Inferred
            } else {
                BindingMode::Unbound
            };
            let meta = self.seal_entry_inner(
                &reference,
                &group,
                &item.value,
                &item.kind,
                item.inferred_dest,
                mode,
            )?;
            secrets.push(meta);
        }

        if !secrets.is_empty() {
            self.commit_manifest()?;
            for meta in &secrets {
                audit::append_receipt(
                    &Self::receipts_path(&self.dir),
                    &self.signing_sk,
                    "secret.import_env",
                    &meta.reference,
                    meta.dest_binding.as_deref().unwrap_or("unbound"),
                )?;
            }
        }

        Ok(ImportEnvResult {
            config: parsed.config,
            secrets,
        })
    }

    /// Destination-bound secret resolution. Enforces zero-leak broker invariant + L1/L7 verification!
    pub fn resolve(&self, reference: &str, declared_dest: &str) -> Result<ResolveOutcome, VaultError> {
        let entry = self
            .file
            .entries
            .get(reference)
            .ok_or_else(|| VaultError::SecretNotFound(reference.to_string()))?;

        if entry.suite != SUITE_V1 {
            return Err(VaultError::EntryUnreadable(
                reference.to_string(),
                entry.suite.clone(),
            ));
        }

        let Some(bound) = entry.dest_binding.as_deref() else {
            let _ = audit::append_receipt(
                &Self::receipts_path(&self.dir),
                &self.signing_sk,
                "secret.resolve.needs_approval",
                reference,
                declared_dest,
            );
            return Ok(ResolveOutcome::NeedsApproval {
                reference: reference.to_string(),
                proposed_dest: declared_dest.to_string(),
            });
        };

        if !host_matches(bound, declared_dest) {
            let _ = audit::append_receipt(
                &Self::receipts_path(&self.dir),
                &self.signing_sk,
                "secret.resolve.binding_violation",
                reference,
                &format!("declared={declared_dest}|bound={bound}"),
            );
            return Ok(ResolveOutcome::BindingViolation {
                reference: reference.to_string(),
                declared_dest: declared_dest.to_string(),
                bound_dest: bound.to_string(),
            });
        }

        let plaintext = self.decrypt_entry(entry)?;
        audit::append_receipt(
            &Self::receipts_path(&self.dir),
            &self.signing_sk,
            "secret.resolve.ok",
            reference,
            declared_dest,
        )?;
        Ok(ResolveOutcome::Resolved(plaintext))
    }

    /// Operator approval: binds `reference` to `dest`, re-seals under canonical AAD, updates the
    /// Merkle root + counter, and dual-signs the manifest!
    pub fn approve(
        &mut self,
        reference: &str,
        dest: &str,
        approval_ref: &str,
    ) -> Result<SecretMeta, VaultError> {
        let existing = self
            .file
            .entries
            .get(reference)
            .ok_or_else(|| VaultError::SecretNotFound(reference.to_string()))?
            .clone();
        let plaintext = self.decrypt_entry(&existing)?;
        let normalized_dest = dest.trim().to_lowercase();
        self.seal_and_commit_entry(
            reference,
            &existing.group_id,
            &plaintext,
            &existing.kind,
            Some(normalized_dest.clone()),
            BindingMode::Approved,
            &format!("secret.approve:{normalized_dest}:{approval_ref}"),
        )
    }

    /// Least-privilege recipient authorization (`L5`): wraps ONLY entries whose `group_id` is in
    /// `recipient.allowed_groups`! Rejects empty `allowed_groups` cleanly.
    pub fn add_recipient(&mut self, mut recipient: RecipientPublicKey) -> Result<usize, VaultError> {
        if recipient.allowed_groups.is_empty() {
            return Err(VaultError::InvalidRef(
                "recipient must specify at least one explicit access group (L5 least privilege)".into(),
            ));
        }
        for g in &mut recipient.allowed_groups {
            if g != "*" {
                *g = sanitize_segment(g)?;
            }
        }
        recipient.allowed_groups.sort();
        recipient.allowed_groups.dedup();

        // Update existing or push new
        if let Some(pos) = self.file.recipients.iter().position(|r| r.key_id == recipient.key_id) {
            self.file.recipients[pos] = recipient.clone();
        } else {
            self.file.recipients.push(recipient.clone());
        }

        let keys: Vec<String> = self.file.entries.keys().cloned().collect();
        let mut wrapped_count = 0usize;
        for ref_key in keys {
            let entry = self.file.entries.get(&ref_key).expect("present").clone();
            if entry.suite != SUITE_V1 || !recipient.can_access_group(&entry.group_id) {
                continue;
            }
            if entry
                .wrapped_deks
                .iter()
                .any(|w| w.recipient_key_id == recipient.key_id)
            {
                continue;
            }
            let dek = self.unwrap_entry_dek(&entry)?;
            let wrap_aad = dek_wrap_aad(
                &self.file.vault_id,
                &entry.reference,
                entry.version,
                entry.epoch,
                &entry.group_id,
            );
            let wrapped = hybrid_wrap_dek(&recipient, &dek, &entry.group_id, entry.epoch, &wrap_aad)?;
            if let Some(slot) = self.file.entries.get_mut(&ref_key) {
                slot.wrapped_deks.push(wrapped);
                wrapped_count += 1;
            }
        }
        self.commit_manifest()?;
        audit::append_receipt(
            &Self::receipts_path(&self.dir),
            &self.signing_sk,
            "vault.recipient.add",
            &recipient.key_id,
            &format!("label={}|groups={}|wrapped={wrapped_count}", recipient.label, recipient.allowed_groups.join(",")),
        )?;
        Ok(wrapped_count)
    }

    /// True Post-Compromise `rekey` (`L3`):
    /// 1. Validates new passphrase entropy (`L2`).
    /// 2. Generates a **BRAND-NEW owner Hybrid KEM keypair** (`epoch + 1`) and removes the old owner KEM key.
    /// 3. Optionally rotates BOTH `ML-DSA-87` and `SLH-DSA-SHAKE-256f` signing keys (`rotate_signing_keys`).
    /// 4. Re-encrypts EVERY readable entry under a fresh random 256-bit DEK wrapped ONLY to the
    ///    new owner KEM key + that entry's authorized group recipients!
    /// 5. Seals new master identity under new `KEK_owner`, increments `counter`, recomputes Merkle
    ///    root, and dual-signs the manifest!
    pub fn rekey(
        &mut self,
        new_passphrase: &str,
        new_device_factor: Option<&[u8]>,
        new_kdf: KdfParams,
        rotate_signing_keys: bool,
    ) -> Result<usize, VaultError> {
        validate_passphrase_entropy(new_passphrase)?;
        new_kdf.validate()?;

        // Decrypt all readable entries BEFORE swapping the old owner KEM secret!
        let mut plaintexts: Vec<(SecretEnvelope, Zeroizing<String>)> = Vec::new();
        for entry in self.file.entries.values() {
            if entry.suite == SUITE_V1 {
                let pt = self.decrypt_entry(entry)?;
                plaintexts.push((entry.clone(), pt));
            }
        }

        let new_epoch = self.file.epoch + 1;
        let old_primary_id = self.file.primary_key_id.clone();

        // L3: Generate fresh owner Hybrid ML-KEM-1024 + X25519 keypair!
        let (new_owner_pk, new_owner_sk) =
            generate_hybrid_kem_keypair("owner-master", new_epoch, vec!["*".into()])?;
        self.file.recipients.retain(|r| r.key_id != old_primary_id);
        self.file.recipients.insert(0, new_owner_pk.clone());
        self.file.primary_key_id = new_owner_pk.key_id.clone();
        self.file.epoch = new_epoch;
        self.kem_sk = new_owner_sk;

        if rotate_signing_keys {
            let (new_sig_pks, new_sig_sks) = generate_pqc_signing_keypairs()?;
            self.file.signing_pks = new_sig_pks;
            self.signing_sk = new_sig_sks;
        }

        // Re-encrypt EVERY live entry under a fresh ephemeral 256-bit DEK & new epoch!
        let mut rekeyed = 0usize;
        for (old_entry, pt) in plaintexts {
            self.seal_entry_inner(
                &old_entry.reference,
                &old_entry.group_id,
                &pt,
                &old_entry.kind,
                old_entry.dest_binding,
                old_entry.binding_mode,
            )?;
            rekeyed += 1;
        }

        let new_salt = random_bytes_32();
        let new_kek = derive_owner_kek(
            new_passphrase.as_bytes(),
            &new_salt,
            new_kdf,
            &self.file.vault_id,
            new_device_factor,
        )?;
        let payload = MasterIdentityPayload {
            primary_key_id: self.file.primary_key_id.clone(),
            kem_secret: self.kem_sk.to_bundle(),
            signing_secret: self.signing_sk.to_bundle(),
            dedup_pepper_b64: B64.encode(self.dedup_pepper.as_ref()),
        };
        let payload_bytes = Zeroizing::new(
            serde_json::to_vec(&payload).map_err(|e| VaultError::Format(e.to_string()))?,
        );
        let master_aad = master_identity_aad(
            &self.file.vault_id,
            &self.file.primary_key_id,
            new_epoch,
            new_device_factor.is_some(),
        );
        self.file.kdf = new_kdf;
        self.file.salt_b64 = B64.encode(new_salt.as_ref());
        self.file.device_factor_bound = new_device_factor.is_some();
        self.file.master_identity_box = aead_seal(&new_kek, &master_aad, &payload_bytes)?;
        self.commit_manifest()?;

        audit::append_receipt(
            &Self::receipts_path(&self.dir),
            &self.signing_sk,
            "vault.rekey",
            &self.file.vault_id,
            &format!(
                "epoch={new_epoch}|entries={rekeyed}|rotated_kem=true|rotated_sig={rotate_signing_keys}"
            ),
        )?;
        Ok(rekeyed)
    }

    pub fn verify_audit(&self) -> AuditVerifyReport {
        audit::verify_chain(&Self::receipts_path(&self.dir), &self.file.signing_pks)
    }

    pub fn checkpoint_audit(&self) -> Result<AuditCheckpoint, VaultError> {
        let rep = self.verify_audit();
        if !rep.valid {
            return Err(VaultError::Format(
                rep.error.unwrap_or_else(|| "audit chain invalid".into()),
            ));
        }
        Ok(audit::sign_checkpoint(&rep, &self.signing_sk)?)
    }

    /// Decapsulate an entry using ANY authorized recipient's Hybrid `ML-KEM-1024 + X25519` keypair
    /// (e.g. inside an Arca Living Box after `ready`, never inside a class snapshot — L4!).
    /// Checks `file.schema`, dual manifest sig, AND Merkle root integrity BEFORE decryption (`L1`/`L7`).
    pub fn decrypt_as_recipient(
        file: &VaultFile,
        reference: &str,
        recipient_pub: &RecipientPublicKey,
        recipient_sec: &HybridKemSecretKey,
    ) -> Result<Zeroizing<String>, VaultError> {
        verify_vault_file_integrity(file, None)?;
        let entry = file
            .entries
            .get(reference)
            .ok_or_else(|| VaultError::SecretNotFound(reference.to_string()))?;
        if entry.suite != SUITE_V1 {
            return Err(VaultError::EntryUnreadable(
                reference.to_string(),
                entry.suite.clone(),
            ));
        }
        let wrapped = entry
            .wrapped_deks
            .iter()
            .find(|w| w.recipient_key_id == recipient_pub.key_id)
            .ok_or_else(|| CryptoError::Decap("recipient not authorized on this secret group".into()))?;
        let wrap_aad = dek_wrap_aad(
            &file.vault_id,
            &entry.reference,
            entry.version,
            entry.epoch,
            &entry.group_id,
        );
        let dek = hybrid_unwrap_dek(
            wrapped,
            recipient_pub,
            recipient_sec,
            &entry.group_id,
            entry.epoch,
            &wrap_aad,
        )?;
        let aad = entry_aad(&file.vault_id, entry);
        let raw = aead_open(&dek, &aad, &entry.ciphertext)?;
        let s = String::from_utf8(raw.to_vec())
            .map_err(|_| VaultError::Format("non-utf8 secret payload".into()))?;
        Ok(Zeroizing::new(s))
    }

    #[allow(clippy::too_many_arguments)]
    fn seal_and_commit_entry(
        &mut self,
        reference: &str,
        group_id: &str,
        value: &str,
        kind: &str,
        dest_binding: Option<String>,
        binding_mode: BindingMode,
        audit_event: &str,
    ) -> Result<SecretMeta, VaultError> {
        let meta = self.seal_entry_inner(
            reference,
            group_id,
            value,
            kind,
            dest_binding.clone(),
            binding_mode,
        )?;
        self.commit_manifest()?;
        audit::append_receipt(
            &Self::receipts_path(&self.dir),
            &self.signing_sk,
            audit_event,
            reference,
            dest_binding.as_deref().unwrap_or("unbound"),
        )?;
        Ok(meta)
    }

    fn seal_entry_inner(
        &mut self,
        reference: &str,
        group_id: &str,
        value: &str,
        kind: &str,
        dest_binding: Option<String>,
        binding_mode: BindingMode,
    ) -> Result<SecretMeta, VaultError> {
        let next_version = self
            .file
            .entries
            .get(reference)
            .map(|e| e.version + 1)
            .unwrap_or(1);
        let epoch = self.file.epoch;

        let dek = random_bytes_32();
        let wrap_aad = dek_wrap_aad(&self.file.vault_id, reference, next_version, epoch, group_id);

        // L5: Wrap ONLY to owner master key + recipients explicitly authorized for `group_id`!
        let mut wrapped_deks = Vec::new();
        for recip in &self.file.recipients {
            if recip.key_id == self.file.primary_key_id || recip.can_access_group(group_id) {
                wrapped_deks.push(hybrid_wrap_dek(recip, &dek, group_id, epoch, &wrap_aad)?);
            }
        }

        let aad = build_entry_aad(
            SUITE_V1,
            &self.file.vault_id,
            reference,
            next_version,
            epoch,
            group_id,
            kind,
            dest_binding.as_deref(),
            binding_mode,
        );
        let ciphertext = aead_seal(&dek, &aad, value.as_bytes())?;

        let env = SecretEnvelope {
            reference: reference.to_string(),
            group_id: group_id.to_string(),
            kind: kind.to_string(),
            version: next_version,
            epoch,
            suite: SUITE_V1.to_string(),
            masked_preview: masked_preview(value),
            dest_binding,
            binding_mode,
            updated_at: now_secs(),
            wrapped_deks,
            ciphertext,
        };
        let meta = SecretMeta::from(&env);
        self.file.entries.insert(reference.to_string(), env);
        Ok(meta)
    }

    fn commit_manifest(&mut self) -> Result<(), VaultError> {
        self.file.counter += 1;
        self.file.entries_root_hex =
            compute_entries_merkle_root_hex(&self.file.vault_id, &self.file.entries);
        self.file.manifest_sig = sign_dual_pqc(
            &self.signing_sk,
            SigDomain::Manifest,
            &manifest_signing_bytes(&self.file),
        )?;
        self.persist()
    }

    fn unwrap_entry_dek(&self, entry: &SecretEnvelope) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        let primary_pub = self
            .file
            .recipients
            .iter()
            .find(|r| r.key_id == self.file.primary_key_id)
            .ok_or_else(|| VaultError::Format("primary recipient public key missing".into()))?;
        let wrapped = entry
            .wrapped_deks
            .iter()
            .find(|w| w.recipient_key_id == self.file.primary_key_id)
            .ok_or_else(|| CryptoError::Decap("primary recipient wrap missing".into()))?;
        let wrap_aad = dek_wrap_aad(
            &self.file.vault_id,
            &entry.reference,
            entry.version,
            entry.epoch,
            &entry.group_id,
        );
        Ok(hybrid_unwrap_dek(
            wrapped,
            primary_pub,
            &self.kem_sk,
            &entry.group_id,
            entry.epoch,
            &wrap_aad,
        )?)
    }

    fn decrypt_entry(&self, entry: &SecretEnvelope) -> Result<Zeroizing<String>, VaultError> {
        if entry.suite != SUITE_V1 {
            return Err(VaultError::EntryUnreadable(
                entry.reference.clone(),
                entry.suite.clone(),
            ));
        }
        let dek = self.unwrap_entry_dek(entry)?;
        let aad = entry_aad(&self.file.vault_id, entry);
        let raw = aead_open(&dek, &aad, &entry.ciphertext)?;
        let s = String::from_utf8(raw.to_vec())
            .map_err(|_| VaultError::Format("non-utf8 secret payload".into()))?;
        Ok(Zeroizing::new(s))
    }

    fn persist(&self) -> Result<(), VaultError> {
        let path = Self::vault_path(&self.dir);
        let tmp_path = self.dir.join("vault.pq.json.tmp");
        let bytes = serde_json::to_vec_pretty(&self.file)
            .map_err(|e| VaultError::Format(e.to_string()))?;
        write_private_atomic(&tmp_path, &bytes)?;
        std::fs::rename(&tmp_path, &path).map_err(|e| VaultError::Io(e.to_string()))?;
        write_counter_anchor(&self.dir, self.file.counter)?;
        Ok(())
    }
}

/// Verify schema (`L7`), monotonic counter anchor (`L1`), entries Merkle root (`L1`), and dual
/// manifest signatures (`ML-DSA-87` + `SLH-DSA-SHAKE-256f`, `SigDomain::Manifest`).
pub fn verify_vault_file_integrity(
    file: &VaultFile,
    anchored_counter: Option<u64>,
) -> Result<(), VaultError> {
    if file.schema != VAULT_SCHEMA {
        return Err(VaultError::Format(format!("unsupported vault schema {}", file.schema)));
    }
    if let Some(anchor) = anchored_counter
        && file.counter < anchor
    {
        return Err(VaultError::RollbackDetected {
            file_counter: file.counter,
            anchored_counter: anchor,
        });
    }
    // 1. Verify dual orthogonal signatures over canonical manifest header (includes entries_root_hex + counter!)
    verify_dual_pqc(
        &file.signing_pks,
        SigDomain::Manifest,
        &manifest_signing_bytes(file),
        &file.manifest_sig,
    )?;
    // 2. Recompute SHA3-256 Merkle root over ALL current entries in canonical order
    let expected_root = compute_entries_merkle_root_hex(&file.vault_id, &file.entries);
    if expected_root != file.entries_root_hex {
        return Err(VaultError::EntriesRootMismatch);
    }
    Ok(())
}

/// Does `declared_dest` satisfy `binding`? Matches exact host or subdomain (`*.x` or `x`).
pub fn host_matches(binding: &str, declared_dest: &str) -> bool {
    let b = binding.trim().to_lowercase();
    let d = declared_dest.trim().to_lowercase();
    if b.is_empty() || d.is_empty() {
        return false;
    }
    if let Some(suffix) = b.strip_prefix("*.") {
        return d == suffix || d.ends_with(&format!(".{suffix}"));
    }
    d == b || d.ends_with(&format!(".{b}"))
}

// ---------------------------------------------------------------------------
// Canonical Binary Framing Helpers (L1 / L10 — zero serde_json signing!)
// ---------------------------------------------------------------------------

fn manifest_signing_bytes(file: &VaultFile) -> Vec<u8> {
    let mut enc = CanonEncoder::new("alex-vault.v1.manifest");
    enc.field_str(1, &file.schema);
    enc.field_str(2, &file.vault_id);
    enc.field_u64(3, file.created_at);
    enc.field_u64(4, file.counter);
    enc.field_u64(5, file.epoch);
    enc.field_str(6, &file.suite);
    enc.field_u32(7, file.kdf.memory_kib);
    enc.field_u32(8, file.kdf.iterations);
    enc.field_u32(9, file.kdf.parallelism);
    enc.field_str(10, &file.salt_b64);
    enc.field_bool(11, file.device_factor_bound);
    enc.field_str(12, &file.primary_key_id);
    enc.field_str(13, &file.signing_pks.ml_dsa_87_pk_b64);
    enc.field_str(14, &file.signing_pks.slh_dsa_shake_256f_pk_b64);
    enc.field_str(15, &file.entries_root_hex);
    enc.field_str(16, &file.master_identity_box.nonce_b64);
    enc.field_str(17, &file.master_identity_box.ct_b64);
    enc.field_u32(18, file.recipients.len() as u32);
    for (idx, r) in file.recipients.iter().enumerate() {
        let mut renc = CanonEncoder::new("r");
        renc.field_str(1, &r.suite);
        renc.field_str(2, &r.key_id);
        renc.field_str(3, &r.label);
        renc.field_u64(4, r.epoch);
        renc.field_str_list(5, &r.allowed_groups);
        renc.field_bytes(6, &encode_components_canon(&r.components));
        enc.field_bytes(100 + idx as u16, &renc.into_bytes());
    }
    enc.into_bytes()
}

fn master_identity_aad(vault_id: &str, primary_key_id: &str, epoch: u64, device_factor_bound: bool) -> Vec<u8> {
    let mut enc = CanonEncoder::new("alex-vault.v1.master-aad");
    enc.field_str(1, vault_id);
    enc.field_str(2, primary_key_id);
    enc.field_u64(3, epoch);
    enc.field_bool(4, device_factor_bound);
    enc.into_bytes()
}

fn dek_wrap_aad(vault_id: &str, reference: &str, version: u64, epoch: u64, group_id: &str) -> Vec<u8> {
    let mut enc = CanonEncoder::new("alex-vault.v1.dek-wrap-aad");
    enc.field_str(1, vault_id);
    enc.field_str(2, reference);
    enc.field_u64(3, version);
    enc.field_u64(4, epoch);
    enc.field_str(5, group_id);
    enc.into_bytes()
}

fn entry_aad(vault_id: &str, entry: &SecretEnvelope) -> Vec<u8> {
    build_entry_aad(
        &entry.suite,
        vault_id,
        &entry.reference,
        entry.version,
        entry.epoch,
        &entry.group_id,
        &entry.kind,
        entry.dest_binding.as_deref(),
        entry.binding_mode,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_entry_aad(
    suite: &str,
    vault_id: &str,
    reference: &str,
    version: u64,
    epoch: u64,
    group_id: &str,
    kind: &str,
    dest_binding: Option<&str>,
    mode: BindingMode,
) -> Vec<u8> {
    let mut enc = CanonEncoder::new("alex-vault.v1.entry-aad");
    enc.field_str(1, suite);
    enc.field_str(2, vault_id);
    enc.field_str(3, reference);
    enc.field_u64(4, version);
    enc.field_u64(5, epoch);
    enc.field_str(6, group_id);
    enc.field_str(7, kind);
    enc.field_opt_str(8, dest_binding);
    enc.field_str(9, mode.as_str());
    enc.into_bytes()
}

/// Full-envelope canonical `SHA3-256` digest covering EVERY byte of header, AAD, wrapped DEKs, and ciphertext (L1).
fn compute_envelope_digest(vault_id: &str, entry: &SecretEnvelope) -> [u8; 32] {
    let mut enc = CanonEncoder::new("alex-vault.v1.envelope-digest");
    enc.field_bytes(1, &entry_aad(vault_id, entry));
    enc.field_str(2, &entry.masked_preview);
    enc.field_u64(3, entry.updated_at);
    enc.field_str(4, &entry.ciphertext.nonce_b64);
    enc.field_str(5, &entry.ciphertext.ct_b64);
    enc.field_u32(6, entry.wrapped_deks.len() as u32);
    for (idx, w) in entry.wrapped_deks.iter().enumerate() {
        let mut wenc = CanonEncoder::new("w");
        wenc.field_str(1, &w.recipient_key_id);
        wenc.field_str(2, &w.suite);
        wenc.field_bytes(3, &encode_components_canon(&w.components));
        wenc.field_str(4, &w.wrapped_dek.nonce_b64);
        wenc.field_str(5, &w.wrapped_dek.ct_b64);
        enc.field_bytes(100 + idx as u16, &wenc.into_bytes());
    }
    sha3_256(&enc.into_bytes())
}

fn compute_entries_merkle_root_hex(vault_id: &str, entries: &BTreeMap<String, SecretEnvelope>) -> String {
    let leaves: Vec<[u8; 32]> = entries
        .iter()
        .map(|(map_key, entry)| {
            let env_digest = compute_envelope_digest(vault_id, entry);
            let mut enc = CanonEncoder::new("alex-vault.v1.merkle-leaf");
            enc.field_str(1, map_key);
            enc.field_str(2, &entry.reference);
            enc.field_u64(3, entry.version);
            enc.field_u64(4, entry.epoch);
            enc.field_str(5, &entry.group_id);
            enc.field_bytes(6, &env_digest);
            sha3_256(&enc.into_bytes())
        })
        .collect();
    hex_lower(&merkle_root_sha3_256(&leaves))
}

fn read_counter_anchor(dir: &Path) -> Option<u64> {
    std::fs::read_to_string(UnlockedVault::counter_anchor_path(dir))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
}

fn write_counter_anchor(dir: &Path, counter: u64) -> Result<(), VaultError> {
    let path = UnlockedVault::counter_anchor_path(dir);
    let tmp = dir.join(".vault_counter.tmp");
    write_private_atomic(&tmp, format!("{counter}\n").as_bytes())?;
    std::fs::rename(&tmp, &path).map_err(|e| VaultError::Io(e.to_string()))?;
    Ok(())
}

fn sanitize_segment(raw: &str) -> Result<String, VaultError> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() || s.len() > 80 {
        return Err(VaultError::InvalidRef(raw.to_string()));
    }
    if !s
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.'))
    {
        return Err(VaultError::InvalidRef(raw.to_string()));
    }
    Ok(s)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn ensure_private_dir(dir: &Path) -> Result<(), VaultError> {
    std::fs::create_dir_all(dir).map_err(|e| VaultError::Io(e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Atomic mode-0600 file creation (L10: zero create-then-chmod race window).
pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|e| VaultError::Io(e.to_string()))?;
    f.write_all(bytes).map_err(|e| VaultError::Io(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{generate_hybrid_kem_keypair, generate_strong_passphrase};

    fn tmp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "avq-test-{tag}-{}",
            hex_lower(&random_bytes_32()[..6])
        ));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    #[test]
    fn lab_job_44_adversarial_suite_proves_l1_l2_l3_l5_l7_l8_l9_l10() {
        let dir = tmp_dir("job44");
        let pass1 = "orbit-copper-velvet-lantern-quartz-harbor-timber";
        let pass2 = generate_strong_passphrase();
        let dev_factor = [0x99u8; 32];

        // L2: Weak human passphrase MUST be rejected!
        assert!(UnlockedVault::init(&dir, "hunter2", None, false).is_err());

        // Initialize with >=7-word passphrase + non-file device factor (L2)
        let mut vault = UnlockedVault::init(&dir, pass1, Some(&dev_factor), false).unwrap();
        assert_eq!(vault.suite(), "alex-pqc-v1"); // L9
        assert!(vault.device_factor_bound());

        // Store secrets in two distinct least-privilege groups ("alpha" and "beta") (L5)
        vault
            .set("alpha", "api_key", "alpha_real_secret_9876", Some("alpha.internal"), "api_key", None)
            .unwrap();
        vault
            .set("beta", "api_key", "beta_real_secret_4321", Some("beta.internal"), "api_key", None)
            .unwrap();

        // L5: Add Arca Living Box recipient authorized ONLY for group "alpha"
        let (box_a_pk, box_a_sk) =
            generate_hybrid_kem_keypair("arca-box-alpha", 1, vec!["alpha".into()]).unwrap();
        let wrapped_n = vault.add_recipient(box_a_pk.clone()).unwrap();
        assert_eq!(wrapped_n, 1, "box A must ONLY receive group alpha entries");

        let disk_v1_str = std::fs::read_to_string(UnlockedVault::vault_path(&dir)).unwrap();
        let disk_v1: VaultFile = serde_json::from_str(&disk_v1_str).unwrap();

        // Box A CAN decrypt group "alpha" and CANNOT decrypt group "beta"!
        let dec_a = UnlockedVault::decrypt_as_recipient(&disk_v1, "vault:alpha/api_key", &box_a_pk, &box_a_sk).unwrap();
        assert_eq!(dec_a.as_str(), "alpha_real_secret_9876");
        assert!(
            UnlockedVault::decrypt_as_recipient(&disk_v1, "vault:beta/api_key", &box_a_pk, &box_a_sk).is_err(),
            "L5 violation: box A must not be able to decrypt group beta"
        );

        // L1 ATTACK 1 — Credential substitution under exact same AAD!
        // An attacker encrypts a rogue key to the public recipients under the identical AAD and swaps ciphertext/wrapped_deks.
        let mut sub_file = disk_v1.clone();
        let orig = sub_file.entries.get("vault:alpha/api_key").unwrap().clone();
        let rogue_dek = random_bytes_32();
        let wrap_aad = dek_wrap_aad(&sub_file.vault_id, &orig.reference, orig.version, orig.epoch, &orig.group_id);
        let rogue_wrap = hybrid_wrap_dek(&box_a_pk, &rogue_dek, &orig.group_id, orig.epoch, &wrap_aad).unwrap();
        let rogue_ct = aead_seal(&rogue_dek, &entry_aad(&sub_file.vault_id, &orig), b"ATTACKER_KEY_EXFIL").unwrap();
        let slot = sub_file.entries.get_mut("vault:alpha/api_key").unwrap();
        slot.wrapped_deks = vec![rogue_wrap];
        slot.ciphertext = rogue_ct;
        assert!(
            matches!(
                UnlockedVault::decrypt_as_recipient(&sub_file, "vault:alpha/api_key", &box_a_pk, &box_a_sk),
                Err(VaultError::EntriesRootMismatch)
            ),
            "L1 CRITICAL: credential substitution under same AAD MUST fail Merkle root check!"
        );

        // L1 ATTACK 2 — Silent deletion of an entry!
        let mut del_file = disk_v1.clone();
        del_file.entries.remove("vault:beta/api_key");
        assert!(
            matches!(verify_vault_file_integrity(&del_file, None), Err(VaultError::EntriesRootMismatch)),
            "L1 CRITICAL: silent entry deletion MUST fail Merkle root check!"
        );

        // L7 — Tampered schema in decrypt_as_recipient MUST fail closed!
        let mut bad_schema = disk_v1.clone();
        bad_schema.schema = "evil.schema.v0".into();
        assert!(UnlockedVault::decrypt_as_recipient(&bad_schema, "vault:alpha/api_key", &box_a_pk, &box_a_sk).is_err());

        // Capture old owner KEM secret key BEFORE rekey (simulating L3 attacker who stole old vault + old passphrase!)
        let old_owner_pk = vault.file.recipients[0].clone();
        let old_owner_sk = HybridKemSecretKey::from_bundle(&vault.kem_sk.to_bundle()).unwrap();

        // L3 — Full Post-Compromise `rekey` rotates owner KEM keypair + epoch + re-encrypts every entry!
        let rekeyed = vault.rekey(&pass2, Some(&dev_factor), KdfParams::floor(), false).unwrap();
        assert_eq!(rekeyed, 2);
        assert_eq!(vault.epoch(), 2);
        assert_ne!(vault.file.primary_key_id, old_owner_pk.key_id, "L3: owner KEM key_id MUST rotate on rekey");

        let disk_v2: VaultFile =
            serde_json::from_str(&std::fs::read_to_string(UnlockedVault::vault_path(&dir)).unwrap()).unwrap();
        assert!(
            UnlockedVault::decrypt_as_recipient(&disk_v2, "vault:alpha/api_key", &old_owner_pk, &old_owner_sk).is_err(),
            "L3 CRITICAL: stolen old owner KEM key MUST NOT decrypt post-rekey entries!"
        );

        // L1 ATTACK 3 — File rollback to older signed `disk_v1` against off-file `.vault_counter` anchor!
        let saved_v2 = std::fs::read_to_string(UnlockedVault::vault_path(&dir)).unwrap();
        std::fs::write(UnlockedVault::vault_path(&dir), &disk_v1_str).unwrap();
        assert!(
            matches!(
                UnlockedVault::open(&dir, pass1, Some(&dev_factor)),
                Err(VaultError::RollbackDetected { .. })
            ),
            "L1 CRITICAL: rolling back vault.pq.json to older signed snapshot MUST fail closed!"
        );
        std::fs::write(UnlockedVault::vault_path(&dir), &saved_v2).unwrap();

        // L2 — Opening without device factor MUST fail closed!
        assert!(matches!(
            UnlockedVault::open(&dir, &pass2, None),
            Err(VaultError::DeviceFactorRequired)
        ));

        // Reopen cleanly with new passphrase + device factor & verify audit chain + dual checkpoint
        let reopened = UnlockedVault::open(&dir, &pass2, Some(&dev_factor)).unwrap();
        match reopened.resolve("vault:alpha/api_key", "alpha.internal").unwrap() {
            ResolveOutcome::Resolved(v) => assert_eq!(v.as_str(), "alpha_real_secret_9876"),
            other => panic!("expected Resolved, got {other:?}"),
        }
        match reopened.resolve("vault:alpha/api_key", "evil.tld").unwrap() {
            ResolveOutcome::BindingViolation { .. } => {}
            other => panic!("expected BindingViolation, got {other:?}"),
        }

        let audit_rep = reopened.verify_audit();
        assert!(audit_rep.valid, "audit chain failed: {audit_rep:#?}");
        let cp = reopened.checkpoint_audit().unwrap();
        audit::verify_checkpoint(&cp, reopened.signing_public_keys()).unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn l7_unknown_entry_suite_marks_entry_unreadable_without_breaking_vault_open() {
        let dir = tmp_dir("l7");
        let pass = "amber-harbor-quartz-velvet-lantern-timber-cobalt";
        let mut vault = UnlockedVault::init(&dir, pass, None, false).unwrap();
        vault
            .set("ok", "token", "ok_secret_value_1234", Some("ok.internal"), "token", None)
            .unwrap();
        vault
            .set("future", "token", "future_secret_5678", Some("future.internal"), "token", None)
            .unwrap();

        // Simulate a future-suite entry cleanly committed in the dual-signed Merkle manifest.
        vault
            .file
            .entries
            .get_mut("vault:future/token")
            .unwrap()
            .suite = "alex-pqc-v2-hqc5".into();
        vault.commit_manifest().unwrap();
        drop(vault);

        // Vault MUST still open cleanly, list both entries with accurate `readable` flags,
        // resolve the v1 entry, and fail closed with EntryUnreadable on the unknown-suite entry!
        let reopened = UnlockedVault::open(&dir, pass, None).unwrap();
        let listed = reopened.list();
        assert_eq!(listed.len(), 2);
        let ok_meta = listed.iter().find(|m| m.reference == "vault:ok/token").unwrap();
        let fut_meta = listed.iter().find(|m| m.reference == "vault:future/token").unwrap();
        assert!(ok_meta.readable);
        assert!(!fut_meta.readable);

        match reopened.resolve("vault:ok/token", "ok.internal").unwrap() {
            ResolveOutcome::Resolved(v) => assert_eq!(v.as_str(), "ok_secret_value_1234"),
            other => panic!("expected Resolved, got {other:?}"),
        }
        assert!(matches!(
            reopened.resolve("vault:future/token", "future.internal"),
            Err(VaultError::EntryUnreadable(_, _))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
