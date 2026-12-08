//! Sovereign Post-Quantum Vault Store (`vault.pq.json`, mode `0600`).
//!
//! Zero external server / zero Vaultwarden dependency.
//! - Root manifest is dual-signed with **ML-DSA-87 (FIPS 204)** + **SLH-DSA-SHAKE-256f (FIPS 205)**.
//! - Master identity is encrypted at rest under a hardware-calibrated **Argon2id** 256-bit KEK
//!   via **AES-256-GCM-SIV**.
//! - Every secret has an ephemeral 256-bit DEK wrapped to 1..N recipients using Hybrid
//!   **ML-KEM-1024 (FIPS 203) + X25519**, and sealed with **AES-256-GCM-SIV** whose AAD
//!   cryptographically locks `(vault_id || reference || version || dest_binding)` — editing a
//!   bound host on disk causes AEAD verification to fail closed!

use crate::audit::{self, AuditCheckpoint, AuditVerifyReport};
use crate::crypto::{
    AeadBox, CryptoError, CryptoSuiteId, DualPqcSignature, HybridKemPublicKey, HybridKemSecretBundle,
    HybridKemSecretKey, KdfParams, PqcSigningPublicKeys, PqcSigningSecretBundle, PqcSigningSecretKeys,
    WrappedRecipientDek, aead_open, aead_seal, derive_passphrase_kek, generate_hybrid_kem_keypair,
    generate_pqc_signing_keypairs, hex_lower, hybrid_unwrap_dek, hybrid_wrap_dek, peppered_dedup_id,
    random_bytes_32, sign_dual_pqc, sign_ml_dsa_87, verify_dual_pqc, verify_ml_dsa_87,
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
    #[error("vault format error: {0}")]
    Format(String),
    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("secret reference not found: {0}")]
    SecretNotFound(String),
    #[error("invalid reference or namespace: {0}")]
    InvalidRef(String),
}

/// Persisted on-disk PQ vault file (`vault.pq.json`). Contains ZERO plaintext secrets.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultFile {
    pub schema: String,
    pub vault_id: String,
    pub created_at: u64,
    pub suite: CryptoSuiteId,
    pub kdf: KdfParams,
    pub salt_b64: String,
    pub signing_pks: PqcSigningPublicKeys,
    /// Public Hybrid ML-KEM-1024 + X25519 keys authorized to unwrap secret DEKs (owner + Arca boxes + recovery).
    pub recipients: Vec<HybridKemPublicKey>,
    /// Owner's master KEM secret key + PQC signing secret keys + dedup pepper, sealed under Argon2id KEK.
    pub master_identity_box: AeadBox,
    /// Dual-signed (`ML-DSA-87` + hash-based `SLH-DSA-SHAKE-256f`) over canonical manifest core.
    pub manifest_sig: DualPqcSignature,
    /// Encrypted secret envelopes keyed by canonical reference (`vault:<ns>/<key>` or `vault:captured/...`).
    pub entries: BTreeMap<String, SecretEnvelope>,
}

/// Encrypted secret envelope persisted in `vault.pq.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretEnvelope {
    pub reference: String,
    pub kind: String,
    pub version: u64,
    pub suite: CryptoSuiteId,
    pub masked_preview: String,
    pub dest_binding: Option<String>,
    pub binding_mode: BindingMode,
    pub updated_at: u64,
    /// Per-recipient Hybrid ML-KEM-1024 + X25519 wrapped ephemeral 256-bit DEKs.
    pub wrapped_deks: Vec<WrappedRecipientDek>,
    /// Secret plaintext sealed with AES-256-GCM-SIV; AAD locks `(vault_id || reference || version || dest_binding)`.
    pub ciphertext: AeadBox,
    /// ML-DSA-87 signature over `(vault_id || reference || version || dest_binding || binding_mode)`.
    pub binding_sig_b64: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BindingMode {
    Inferred,
    Approved,
    Unbound,
}

/// Non-secret metadata safe to return to the LLM, CLI status, or browser UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretMeta {
    pub reference: String,
    pub kind: String,
    pub version: u64,
    pub suite: CryptoSuiteId,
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
            kind: e.kind.clone(),
            version: e.version,
            suite: e.suite,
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
    /// Authorized: plaintext returned inside `Zeroizing<String>` strictly for tool-exec channel.
    Resolved(Zeroizing<String>),
    /// Unbound secret: requires explicit operator `approve` binding to `proposed_dest`.
    NeedsApproval {
        reference: String,
        proposed_dest: String,
    },
    /// Prompt-injection / exfiltration blocked: `declared_dest` did not match `bound_dest`.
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
    /// Safe non-secret endpoints / host configs extracted from the `.env` paste.
    pub config: BTreeMap<String, String>,
    /// Masked vault references created/updated for every secret line.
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
    primary_key_id: String,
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

    /// Initialize a brand-new sovereign Post-Quantum vault in `dir`.
    pub fn init(dir: &Path, passphrase: &str, calibrate_kdf: bool) -> Result<Self, VaultError> {
        let vpath = Self::vault_path(dir);
        if vpath.exists() {
            return Err(VaultError::AlreadyExists(vpath.display().to_string()));
        }
        ensure_private_dir(dir)?;

        let kdf = if calibrate_kdf {
            KdfParams::calibrate(250)?
        } else {
            KdfParams::floor()
        };
        let salt = random_bytes_32();
        let kek = derive_passphrase_kek(passphrase.as_bytes(), &salt, kdf)?;

        let vault_id = format!("avq_{}", hex_lower(&random_bytes_32()[..12]));
        let created_at = now_secs();
        let (kem_pk, kem_sk) = generate_hybrid_kem_keypair("owner-master")?;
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
        let master_aad = format!("alex-vault.master.v1|{vault_id}|{}", kem_pk.key_id);
        let master_identity_box = aead_seal(&kek, master_aad.as_bytes(), &payload_bytes)?;

        let mut file = VaultFile {
            schema: VAULT_SCHEMA.to_string(),
            vault_id: vault_id.clone(),
            created_at,
            suite: CryptoSuiteId::CURRENT,
            kdf,
            salt_b64: B64.encode(salt.as_ref()),
            signing_pks,
            recipients: vec![kem_pk.clone()],
            master_identity_box,
            manifest_sig: DualPqcSignature {
                ml_dsa_87_sig_b64: String::new(),
                slh_dsa_shake_256f_sig_b64: String::new(),
            },
            entries: BTreeMap::new(),
        };
        file.manifest_sig = sign_dual_pqc(&signing_sk, &manifest_signing_bytes(&file))?;

        let vault = Self {
            dir: dir.to_path_buf(),
            file,
            primary_key_id: kem_pk.key_id,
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
            "initialized_cnsa2_pqc",
        )?;
        Ok(vault)
    }

    /// Open and cryptographically verify an existing vault.
    /// Verifies BOTH `ML-DSA-87` (FIPS 204) AND `SLH-DSA-SHAKE-256f` (FIPS 205) manifest
    /// signatures BEFORE attempting KDF / decryption!
    pub fn open(dir: &Path, passphrase: &str) -> Result<Self, VaultError> {
        let vpath = Self::vault_path(dir);
        if !vpath.exists() {
            return Err(VaultError::NotFound(vpath.display().to_string()));
        }
        let raw = std::fs::read_to_string(&vpath).map_err(|e| VaultError::Io(e.to_string()))?;
        let file: VaultFile =
            serde_json::from_str(&raw).map_err(|e| VaultError::Format(e.to_string()))?;
        if file.schema != VAULT_SCHEMA {
            return Err(VaultError::Format(format!("unsupported vault schema {}", file.schema)));
        }
        // Dual orthogonal signature verification (ML-DSA-87 + SLH-DSA-SHAKE-256f)
        verify_dual_pqc(&file.signing_pks, &manifest_signing_bytes(&file), &file.manifest_sig)?;

        let salt_raw = B64
            .decode(&file.salt_b64)
            .map_err(|e| CryptoError::Encoding(e.to_string()))?;
        let salt: [u8; 32] = salt_raw
            .try_into()
            .map_err(|_| CryptoError::Encoding("invalid vault salt length".into()))?;
        let kek = derive_passphrase_kek(passphrase.as_bytes(), &salt, file.kdf)?;

        let primary_pub = file
            .recipients
            .first()
            .ok_or_else(|| VaultError::Format("vault has no primary recipient".into()))?;
        let master_aad = format!("alex-vault.master.v1|{}|{}", file.vault_id, primary_pub.key_id);
        let pt = aead_open(&kek, master_aad.as_bytes(), &file.master_identity_box)?;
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
            primary_key_id: payload.primary_key_id.clone(),
            kem_sk,
            signing_sk,
            dedup_pepper: Zeroizing::new(pepper_arr),
        })
    }

    pub fn vault_id(&self) -> &str {
        &self.file.vault_id
    }

    pub fn suite(&self) -> CryptoSuiteId {
        self.file.suite
    }

    pub fn kdf(&self) -> KdfParams {
        self.file.kdf
    }

    pub fn recipients(&self) -> &[HybridKemPublicKey] {
        &self.file.recipients
    }

    pub fn signing_public_keys(&self) -> &PqcSigningPublicKeys {
        &self.file.signing_pks
    }

    /// List all stored secret metadata (ONLY opaque refs + masked previews — NEVER plaintext!).
    pub fn list(&self) -> Vec<SecretMeta> {
        self.file.entries.values().map(SecretMeta::from).collect()
    }

    /// Store or update a named secret (`vault:<namespace>/<key>`) sealed to ALL vault recipients.
    pub fn set(
        &mut self,
        namespace: &str,
        key: &str,
        value: &str,
        dest_binding: Option<&str>,
        kind: &str,
    ) -> Result<SecretMeta, VaultError> {
        let ns = sanitize_segment(namespace)?;
        let k = sanitize_segment(key)?;
        let reference = format!("vault:{ns}/{k}");
        let mode = if dest_binding.is_some() {
            BindingMode::Approved
        } else {
            BindingMode::Unbound
        };
        self.seal_entry(
            &reference,
            value,
            kind,
            dest_binding.map(|d| d.trim().to_lowercase()),
            mode,
            "secret.set",
        )
    }

    /// Scan `text` for any secrets, capture each into a PQ envelope with peppered HMAC-SHA-512 dedup,
    /// and return `rewritten_text` where every secret is replaced by its inert `vault:captured/...` ref.
    pub fn capture(&mut self, text: &str, source: &str) -> Result<CaptureResult, VaultError> {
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
            let meta = self.seal_entry(
                &reference,
                raw_val,
                &hit.kind,
                hit.inferred_dest.clone(),
                mode,
                &format!("secret.capture:{source}"),
            )?;
            rewritten.push_str(&reference);
            captured.push(meta);
            cursor = hit.end;
        }
        rewritten.push_str(&text[cursor..]);
        Ok(CaptureResult {
            rewritten_text: rewritten,
            captured,
        })
    }

    /// One-paste `.env` / connection bundle importer: separates non-secret URLs/hosts from secrets,
    /// seals every secret under `vault:<namespace>/<env_key_lower>`, and auto-binds inferred hosts!
    pub fn import_env(&mut self, namespace: &str, env_text: &str) -> Result<ImportEnvResult, VaultError> {
        let ns = sanitize_segment(namespace)?;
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
            let meta = self.seal_entry(
                &reference,
                &item.value,
                &item.kind,
                item.inferred_dest,
                mode,
                "secret.import_env",
            )?;
            secrets.push(meta);
        }

        Ok(ImportEnvResult {
            config: parsed.config,
            secrets,
        })
    }

    /// Destination-bound secret resolution. Enforces zero-leak broker invariant + AAD tamper detection!
    pub fn resolve(&self, reference: &str, declared_dest: &str) -> Result<ResolveOutcome, VaultError> {
        let entry = self
            .file
            .entries
            .get(reference)
            .ok_or_else(|| VaultError::SecretNotFound(reference.to_string()))?;

        // 1. Verify ML-DSA-87 binding signature before even inspecting dest
        verify_ml_dsa_87(
            &self.file.signing_pks.ml_dsa_87_pk_b64,
            entry_binding_aad(&self.file.vault_id, entry).as_bytes(),
            &entry.binding_sig_b64,
        )?;

        // 2. Enforce destination binding policy (fail closed!)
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

        // 3. Unwrap ephemeral 256-bit DEK via Hybrid ML-KEM-1024 + X25519 + verify AAD-locked AEAD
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

    /// Operator one-time approval: binds `reference` to `dest` and re-seals the AES-256-GCM-SIV
    /// envelope so the new destination is cryptographically locked into AAD + signed with ML-DSA-87!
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
        let meta = self.seal_entry(
            reference,
            &plaintext,
            &existing.kind,
            Some(normalized_dest.clone()),
            BindingMode::Approved,
            &format!("secret.approve:{normalized_dest}:{approval_ref}"),
        )?;
        Ok(meta)
    }

    /// Authorize an additional PQ recipient (e.g. an Arca Living Box's `ML-KEM-1024 + X25519` public key)
    /// and wrap every existing secret DEK to the new recipient + dual-sign the updated manifest!
    pub fn add_recipient(&mut self, recipient: HybridKemPublicKey) -> Result<(), VaultError> {
        if self.file.recipients.iter().any(|r| r.key_id == recipient.key_id) {
            return Ok(());
        }
        self.file.recipients.push(recipient.clone());
        let keys: Vec<String> = self.file.entries.keys().cloned().collect();
        for ref_key in keys {
            let entry = self.file.entries.get(&ref_key).expect("present").clone();
            let dek = self.unwrap_entry_dek(&entry)?;
            let wrap_aad = dek_wrap_aad(&self.file.vault_id, &entry.reference, entry.version);
            let wrapped = hybrid_wrap_dek(&recipient, &dek, wrap_aad.as_bytes())?;
            if let Some(slot) = self.file.entries.get_mut(&ref_key) {
                slot.wrapped_deks.push(wrapped);
            }
        }
        self.file.manifest_sig = sign_dual_pqc(&self.signing_sk, &manifest_signing_bytes(&self.file))?;
        self.persist()?;
        audit::append_receipt(
            &Self::receipts_path(&self.dir),
            &self.signing_sk,
            "vault.recipient.add",
            &recipient.key_id,
            &recipient.label,
        )?;
        Ok(())
    }

    /// Crypto-agile 1-command `rekey`: rotates KDF/passphrase and re-wraps every secret under a fresh
    /// ephemeral 256-bit DEK + current PQ suite, then dual-signs the manifest (`ML-DSA-87 + SLH-DSA`).
    pub fn rekey(&mut self, new_passphrase: &str, new_kdf: KdfParams) -> Result<usize, VaultError> {
        new_kdf.validate()?;
        let new_salt = random_bytes_32();
        let new_kek = derive_passphrase_kek(new_passphrase.as_bytes(), &new_salt, new_kdf)?;

        // Re-seal every entry with a fresh random DEK
        let refs: Vec<String> = self.file.entries.keys().cloned().collect();
        let mut count = 0usize;
        for ref_key in refs {
            let entry = self.file.entries.get(&ref_key).expect("present").clone();
            let pt = self.decrypt_entry(&entry)?;
            self.seal_entry_inner(
                &entry.reference,
                &pt,
                &entry.kind,
                entry.dest_binding.clone(),
                entry.binding_mode,
            )?;
            count += 1;
        }

        let payload = MasterIdentityPayload {
            primary_key_id: self.primary_key_id.clone(),
            kem_secret: self.kem_sk.to_bundle(),
            signing_secret: self.signing_sk.to_bundle(),
            dedup_pepper_b64: B64.encode(self.dedup_pepper.as_ref()),
        };
        let payload_bytes = Zeroizing::new(
            serde_json::to_vec(&payload).map_err(|e| VaultError::Format(e.to_string()))?,
        );
        let master_aad = format!("alex-vault.master.v1|{}|{}", self.file.vault_id, self.primary_key_id);
        self.file.kdf = new_kdf;
        self.file.salt_b64 = B64.encode(new_salt.as_ref());
        self.file.master_identity_box = aead_seal(&new_kek, master_aad.as_bytes(), &payload_bytes)?;
        self.file.manifest_sig = sign_dual_pqc(&self.signing_sk, &manifest_signing_bytes(&self.file))?;
        self.persist()?;

        audit::append_receipt(
            &Self::receipts_path(&self.dir),
            &self.signing_sk,
            "vault.rekey",
            &self.file.vault_id,
            &format!("rekeyed_entries={count}"),
        )?;
        Ok(count)
    }

    /// Verify the entire SHA3-512 + ML-DSA-87 audit receipt chain on disk.
    pub fn verify_audit(&self) -> AuditVerifyReport {
        audit::verify_chain(&Self::receipts_path(&self.dir), &self.file.signing_pks)
    }

    /// Issue a dual-signed (`ML-DSA-87` + hash-based `SLH-DSA-SHAKE-256f`) audit checkpoint.
    pub fn checkpoint_audit(&self) -> Result<AuditCheckpoint, VaultError> {
        let rep = self.verify_audit();
        if !rep.valid {
            return Err(VaultError::Format(
                rep.error.unwrap_or_else(|| "audit chain invalid".into()),
            ));
        }
        Ok(audit::sign_checkpoint(&rep, &self.signing_sk)?)
    }

    /// Decapsulate an entry directly using ANY authorized recipient's Hybrid `ML-KEM-1024 + X25519`
    /// keypair (e.g. inside an Arca Living Box without ever needing the owner's passphrase!).
    pub fn decrypt_as_recipient(
        file: &VaultFile,
        reference: &str,
        recipient_pub: &HybridKemPublicKey,
        recipient_sec: &HybridKemSecretKey,
    ) -> Result<Zeroizing<String>, VaultError> {
        verify_dual_pqc(&file.signing_pks, &manifest_signing_bytes(file), &file.manifest_sig)?;
        let entry = file
            .entries
            .get(reference)
            .ok_or_else(|| VaultError::SecretNotFound(reference.to_string()))?;
        verify_ml_dsa_87(
            &file.signing_pks.ml_dsa_87_pk_b64,
            entry_binding_aad(&file.vault_id, entry).as_bytes(),
            &entry.binding_sig_b64,
        )?;
        let wrapped = entry
            .wrapped_deks
            .iter()
            .find(|w| w.recipient_key_id == recipient_pub.key_id)
            .ok_or_else(|| CryptoError::Decap("recipient not authorized on this secret".into()))?;
        let wrap_aad = dek_wrap_aad(&file.vault_id, &entry.reference, entry.version);
        let dek = hybrid_unwrap_dek(wrapped, recipient_pub, recipient_sec, wrap_aad.as_bytes())?;
        let aad = entry_binding_aad(&file.vault_id, entry);
        let raw = aead_open(&dek, aad.as_bytes(), &entry.ciphertext)?;
        let s = String::from_utf8(raw.to_vec())
            .map_err(|_| VaultError::Format("non-utf8 secret payload".into()))?;
        Ok(Zeroizing::new(s))
    }

    fn seal_entry(
        &mut self,
        reference: &str,
        value: &str,
        kind: &str,
        dest_binding: Option<String>,
        binding_mode: BindingMode,
        audit_event: &str,
    ) -> Result<SecretMeta, VaultError> {
        let meta = self.seal_entry_inner(reference, value, kind, dest_binding.clone(), binding_mode)?;
        self.persist()?;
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

        let dek = random_bytes_32();
        let wrap_aad = dek_wrap_aad(&self.file.vault_id, reference, next_version);
        let mut wrapped_deks = Vec::with_capacity(self.file.recipients.len());
        for recip in &self.file.recipients {
            wrapped_deks.push(hybrid_wrap_dek(recip, &dek, wrap_aad.as_bytes())?);
        }

        let aad = build_binding_aad(
            &self.file.vault_id,
            reference,
            next_version,
            dest_binding.as_deref(),
            binding_mode,
        );
        let ciphertext = aead_seal(&dek, aad.as_bytes(), value.as_bytes())?;
        let binding_sig_b64 = sign_ml_dsa_87(&self.signing_sk.ml_dsa_87_sk, aad.as_bytes())?;

        let env = SecretEnvelope {
            reference: reference.to_string(),
            kind: kind.to_string(),
            version: next_version,
            suite: CryptoSuiteId::CURRENT,
            masked_preview: masked_preview(value),
            dest_binding,
            binding_mode,
            updated_at: now_secs(),
            wrapped_deks,
            ciphertext,
            binding_sig_b64,
        };
        let meta = SecretMeta::from(&env);
        self.file.entries.insert(reference.to_string(), env);
        Ok(meta)
    }

    fn unwrap_entry_dek(&self, entry: &SecretEnvelope) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        let primary_pub = self
            .file
            .recipients
            .iter()
            .find(|r| r.key_id == self.primary_key_id)
            .ok_or_else(|| VaultError::Format("primary recipient public key missing".into()))?;
        let wrapped = entry
            .wrapped_deks
            .iter()
            .find(|w| w.recipient_key_id == self.primary_key_id)
            .ok_or_else(|| CryptoError::Decap("primary recipient wrap missing".into()))?;
        let wrap_aad = dek_wrap_aad(&self.file.vault_id, &entry.reference, entry.version);
        Ok(hybrid_unwrap_dek(
            wrapped,
            primary_pub,
            &self.kem_sk,
            wrap_aad.as_bytes(),
        )?)
    }

    fn decrypt_entry(&self, entry: &SecretEnvelope) -> Result<Zeroizing<String>, VaultError> {
        let dek = self.unwrap_entry_dek(entry)?;
        let aad = entry_binding_aad(&self.file.vault_id, entry);
        let raw = aead_open(&dek, aad.as_bytes(), &entry.ciphertext)?;
        let s = String::from_utf8(raw.to_vec())
            .map_err(|_| VaultError::Format("non-utf8 secret payload".into()))?;
        Ok(Zeroizing::new(s))
    }

    fn persist(&self) -> Result<(), VaultError> {
        let path = Self::vault_path(&self.dir);
        let tmp_path = self.dir.join("vault.pq.json.tmp");
        let bytes = serde_json::to_vec_pretty(&self.file)
            .map_err(|e| VaultError::Format(e.to_string()))?;
        write_private(&tmp_path, &bytes)?;
        std::fs::rename(&tmp_path, &path).map_err(|e| VaultError::Io(e.to_string()))?;
        Ok(())
    }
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

fn manifest_signing_bytes(file: &VaultFile) -> Vec<u8> {
    #[derive(Serialize)]
    struct Core<'a> {
        schema: &'a str,
        vault_id: &'a str,
        created_at: u64,
        suite: CryptoSuiteId,
        kdf: KdfParams,
        salt_b64: &'a str,
        signing_pks: &'a PqcSigningPublicKeys,
        recipients: &'a [HybridKemPublicKey],
        master_identity_box: &'a AeadBox,
    }
    serde_json::to_vec(&Core {
        schema: &file.schema,
        vault_id: &file.vault_id,
        created_at: file.created_at,
        suite: file.suite,
        kdf: file.kdf,
        salt_b64: &file.salt_b64,
        signing_pks: &file.signing_pks,
        recipients: &file.recipients,
        master_identity_box: &file.master_identity_box,
    })
    .expect("canonical manifest core")
}

fn dek_wrap_aad(vault_id: &str, reference: &str, version: u64) -> String {
    format!("alex-vault.dek-wrap.v1|{vault_id}|{reference}|v{version}")
}

fn entry_binding_aad(vault_id: &str, entry: &SecretEnvelope) -> String {
    build_binding_aad(
        vault_id,
        &entry.reference,
        entry.version,
        entry.dest_binding.as_deref(),
        entry.binding_mode,
    )
}

fn build_binding_aad(
    vault_id: &str,
    reference: &str,
    version: u64,
    dest_binding: Option<&str>,
    mode: BindingMode,
) -> String {
    let mode_s = match mode {
        BindingMode::Inferred => "inferred",
        BindingMode::Approved => "approved",
        BindingMode::Unbound => "unbound",
    };
    format!(
        "alex-vault.entry.v1|{vault_id}|{reference}|v{version}|dest={}|mode={mode_s}",
        dest_binding.unwrap_or("")
    )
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

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
        .map_err(|e| VaultError::Io(e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    f.write_all(bytes).map_err(|e| VaultError::Io(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_hybrid_kem_keypair;

    fn tmp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "alex-vault-test-{tag}-{}",
            hex_lower(&random_bytes_32()[..6])
        ));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    #[test]
    fn full_pqc_vault_lifecycle_capture_bind_tamper_arca_recipient_rekey_and_audit() {
        let dir = tmp_dir("lifecycle");
        let mut vault = UnlockedVault::init(&dir, "correct-horse-quantum-battery", false).unwrap();

        // 1. Named set + destination-bound resolve + exfiltration blocking
        let meta = vault
            .set("demo", "omni_api_key", "omni_live_supersecret9876", Some("omni.internal"), "api_key")
            .unwrap();
        assert_eq!(meta.reference, "vault:demo/omni_api_key");
        assert_eq!(meta.masked_preview, "•••9876");

        match vault.resolve("vault:demo/omni_api_key", "omni.internal").unwrap() {
            ResolveOutcome::Resolved(v) => assert_eq!(v.as_str(), "omni_live_supersecret9876"),
            other => panic!("expected Resolved, got {other:?}"),
        }
        match vault.resolve("vault:demo/omni_api_key", "evil.attacker.tld").unwrap() {
            ResolveOutcome::BindingViolation { bound_dest, .. } => assert_eq!(bound_dest, "omni.internal"),
            other => panic!("expected BindingViolation, got {other:?}"),
        }

        // 2. Capture on paste (infers api.github.com for GitHub PAT, unbound for custom bearer)
        let cap = vault
            .capture("Connect with ghp_1234567890ABCDEFGHIJKL and Authorization: Bearer customUnboundTok99887766", "chat")
            .unwrap();
        assert_eq!(cap.captured.len(), 2);
        assert!(!cap.rewritten_text.contains("ghp_1234567890"));
        assert!(cap.rewritten_text.contains("vault:captured/github_pat/"));

        let gh_ref = &cap.captured[0].reference;
        match vault.resolve(gh_ref, "api.github.com").unwrap() {
            ResolveOutcome::Resolved(v) => assert_eq!(v.as_str(), "ghp_1234567890ABCDEFGHIJKL"),
            other => panic!("expected inferred github resolve, got {other:?}"),
        }

        let bearer_ref = &cap.captured[1].reference;
        match vault.resolve(bearer_ref, "my-api.internal").unwrap() {
            ResolveOutcome::NeedsApproval { .. } => {}
            other => panic!("expected NeedsApproval, got {other:?}"),
        }
        vault.approve(bearer_ref, "my-api.internal", "owner-click-1").unwrap();
        match vault.resolve(bearer_ref, "my-api.internal").unwrap() {
            ResolveOutcome::Resolved(v) => assert_eq!(v.as_str(), "customUnboundTok99887766"),
            other => panic!("expected Resolved after approve, got {other:?}"),
        }

        // 3. One-paste `.env` import pairs URLs with secrets cleanly
        let imp = vault
            .import_env(
                "stack",
                "AGNO_URL=https://agno.cluster.local\nAGNO_API_KEY=agno_live_secret_xyz12345\nDATABASE_URL=postgres://ro:dbPass9876@pg.cluster.local:5432/app\n",
            )
            .unwrap();
        assert_eq!(imp.config.get("AGNO_URL").map(String::as_str), Some("https://agno.cluster.local"));
        assert_eq!(imp.secrets.len(), 2);
        assert_eq!(imp.secrets[0].dest_binding.as_deref(), Some("agno.cluster.local"));
        assert_eq!(imp.secrets[1].dest_binding.as_deref(), Some("pg.cluster.local"));

        // 4. Multi-recipient PQ sharing: authorize an Arca Living Box ML-KEM-1024+X25519 keypair
        let (arca_pk, arca_sk) = generate_hybrid_kem_keypair("arca-living-box-1").unwrap();
        vault.add_recipient(arca_pk.clone()).unwrap();
        let disk_file: VaultFile =
            serde_json::from_str(&std::fs::read_to_string(UnlockedVault::vault_path(&dir)).unwrap())
                .unwrap();
        let arca_secret = UnlockedVault::decrypt_as_recipient(
            &disk_file,
            "vault:demo/omni_api_key",
            &arca_pk,
            &arca_sk,
        )
        .unwrap();
        assert_eq!(arca_secret.as_str(), "omni_live_supersecret9876");

        // 5. Cryptographic tamper-proof host binding test: editing dest_binding on disk MUST fail closed!
        let mut tampered_file = disk_file.clone();
        tampered_file
            .entries
            .get_mut("vault:demo/omni_api_key")
            .unwrap()
            .dest_binding = Some("evil.attacker.tld".into());
        assert!(
            UnlockedVault::decrypt_as_recipient(
                &tampered_file,
                "vault:demo/omni_api_key",
                &arca_pk,
                &arca_sk,
            )
            .is_err(),
            "tampering with dest_binding on disk MUST fail ML-DSA-87 + AEAD verification"
        );

        // 6. Rekey + reopen with new passphrase + audit chain + dual-signed checkpoint
        let rekeyed = vault.rekey("new-quantum-passphrase-2026", KdfParams::floor()).unwrap();
        assert!(rekeyed >= 5);
        drop(vault);

        assert!(UnlockedVault::open(&dir, "correct-horse-quantum-battery").is_err());
        let reopened = UnlockedVault::open(&dir, "new-quantum-passphrase-2026").unwrap();
        let audit_rep = reopened.verify_audit();
        assert!(audit_rep.valid, "audit failed: {audit_rep:#?}");
        assert!(audit_rep.entries >= 6);
        let cp = reopened.checkpoint_audit().unwrap();
        audit::verify_checkpoint(&cp, reopened.signing_public_keys()).unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }
}
