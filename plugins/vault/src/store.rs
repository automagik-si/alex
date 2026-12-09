//! Sovereign Post-Quantum Vault Store (`vault.pq.json`, atomic `0600`, Lab Job 44 + B1–B5 Hardened).
//!
//! Security guarantees verified against Lab Job 44 (`L1–L3`, `L5`, `L7–L10`) & Shaka Re-Audit (`B1–B5`, `N1–N7`):
//! - **`L1` / `B1` Authenticated Manifest & Merkle Integrity:**
//!   - Every entry computes a canonical binary `SHA3-256` `envelope_digest` over all header, AAD,
//!     wrapped DEKs, and ciphertext bytes; the manifest commits the sorted `SHA3-256` Merkle root
//!     (`entries_root_hex`) + monotonic `counter: u64`, dual-signed with `ML-DSA-87` +
//!     `SLH-DSA-SHAKE-256f` (`SigDomain::Manifest`).
//!   - **Owner trust anchor (`B1`):** `SHA3-256(canon(signing_pks))` and
//!     `SHA3-256(canon(genesis_signing_pks))` are bound into `master_identity_aad` AND verified inside
//!     `MasterIdentityPayload` under `KEK_owner`. Swapping `signing_pks` and re-signing fails AEAD!
//!   - **Box trust anchor (`B1` + `B4`):** `decrypt_as_recipient` requires a provisioned
//!     `TrustAnchor { vault_id, signing_pks_hash, min_counter }` (never self-certified).
//! - **`L1` / `B4` External Fail-Closed Rollback Anchor:**
//!   - Monotonic `counter` is anchored **outside** the vault directory (`$XDG_STATE_HOME/alex-vault-anchors/`
//!     or `~/.local/state/alex-vault-anchors/<vault_id>.counter`, or explicit `--counter-anchor-file`).
//!   - Missing anchor fails closed with `VaultError::MissingCounterAnchor` unless explicit recovery
//!     `accept_missing_anchor: true` (`--accept-missing-anchor`, which appends a signed audit receipt).
//! - **`L2` / `B3` / `N2` / `N5` Unbiased Generated Passphrase + Mandatory Device Factor for User Passphrases:**
//!   - `init_generated` / `rekey(Generate)` generate an unbiased ~184-bit CSPRNG passphrase via `OsRng`.
//!   - User-supplied passphrases (`init_with_user_passphrase`, `RekeyPassphrase::UserSupplied`) are
//!     accepted **ONLY** together with a mandatory non-file external device factor (`>= 16 B`).
//! - **`L3` / `B5` / `N7` True Post-Compromise `rekey` + Audit Key-Rotation Schedule:**
//!   - Rotates owner Hybrid KEM keypair (`epoch + 1`), rotates signing keys by default (emitting a
//!     `vault.signing.rotate` receipt signed by the OLD key so `audit::verify_chain` verifies across
//!     rotations from `genesis_signing_pks` to `signing_pks`), rotates passphrase by default, and
//!     re-encrypts every **readable** (`suite == alex-pqc-v1`) entry under fresh 256-bit DEKs (leaving
//!     unrecognized future-suite `Unreadable` entries intact at their prior epoch — `N7`).
//! - **`L5` / `B2` / `N6` Owner-Granted Least-Privilege Access Groups:**
//!   - `add_recipient` takes explicit owner-specified `granted_groups` (ignoring box-supplied
//!     `allowed_groups`), rejects `"*"` for non-owners, recomputes `key_id` from `components`,
//!     validates exact FIPS 203 / X25519 key lengths, rejects `key_id == primary_key_id`, and rejects
//!     narrowing an existing recipient's groups without `remove_recipient` + `rekey` (`N6`).
//! - **`N1` / `N3` / `L7–L10`:** Explicit caps on recipients (`1024`), wrapped DEKs (`1024`), and KEM
//!   components (`64`); symlink-safe unique temp-file `create_new(true)` + `mode(0o600)` + `O_NOFOLLOW`
//!   atomic replacement; per-entry `Unreadable` future-suite handling; `alex-pqc-v1` wire suite.

use crate::audit::{self, AuditCheckpoint, AuditVerifyReport};
use crate::canon::{CanonEncoder, merkle_root_sha3_256, sha3_256};
use crate::crypto::{
    AeadBox, CryptoError, DualPqcSignature, HybridKemSecretBundle, HybridKemSecretKey, KdfParams,
    MAX_KEM_COMPONENTS, PqcSigningPublicKeys, PqcSigningSecretBundle, PqcSigningSecretKeys,
    RecipientPublicKey, SUITE_V1, SigDomain, WrappedRecipientDek, aead_open, aead_seal,
    derive_owner_kek, encode_components_canon, generate_hybrid_kem_keypair,
    generate_pqc_signing_keypairs, generate_strong_passphrase, hex_lower, hybrid_unwrap_dek,
    hybrid_wrap_dek, peppered_dedup_id, random_bytes_32, sign_dual_pqc,
    validate_user_passphrase_policy, verify_dual_pqc,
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
pub const BOX_STATE_SCHEMA: &str = "alex.vault.box-state.v1";
pub const MAX_RECIPIENTS: usize = 1024;
pub const MAX_WRAPPED_DEKS: usize = 1024;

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
    #[error("missing external rollback anchor at {anchor_path} for vault {vault_id} (counter={file_counter}); refusing to fail open (B4) — pass --accept-missing-anchor only for verified disaster recovery")]
    MissingCounterAnchor {
        vault_id: String,
        file_counter: u64,
        anchor_path: String,
    },
    #[error("vault trust anchor mismatch (B1): {0}")]
    TrustAnchorMismatch(String),
    #[error("vault manifest entries Merkle root mismatch (tampered, substituted, or deleted entry)")]
    EntriesRootMismatch,
    #[error("entry `{0}` uses unsupported cryptographic suite `{1}` (marked Unreadable)")]
    EntryUnreadable(String, String),
    #[error("external device factor required to unlock this vault (pass --device-key-file or ALEX_VAULT_DEVICE_KEY)")]
    DeviceFactorRequired,
    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("secret reference not found: {0}")]
    SecretNotFound(String),
    #[error("invalid reference, namespace, or policy: {0}")]
    InvalidRef(String),
}

/// Out-of-band trust anchor provisioned to Arca Living Boxes alongside their recipient keypair (B1 + B4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustAnchor {
    pub vault_id: String,
    /// Canonical `SHA3-256` hex hash of the owner's active `PqcSigningPublicKeys`.
    pub signing_pks_hash: String,
    /// Minimum accepted monotonic manifest `counter` (prevents snapshot rollback on box path).
    pub min_counter: u64,
}

/// Options controlling external anti-rollback counter anchor verification on `open` (B4).
#[derive(Debug, Clone, Default)]
pub struct VaultOpenOptions {
    /// Explicit external counter anchor path (MUST reside outside the vault directory).
    pub counter_anchor_path: Option<PathBuf>,
    /// Explicit disaster-recovery opt-in (`--accept-missing-anchor`). Fails closed when `false`.
    pub accept_missing_anchor: bool,
}

/// Persistent per-`vault_id` highest-observed counter state for recipient boxes (S6).
/// Closes the stale-`TrustAnchor` replay window across post-rekey TTLs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxCounterState {
    pub schema: String,
    pub counters: BTreeMap<String, u64>,
}

impl Default for BoxCounterState {
    fn default() -> Self {
        Self {
            schema: BOX_STATE_SCHEMA.to_string(),
            counters: BTreeMap::new(),
        }
    }
}

/// Options controlling persistent per-`vault_id` monotonic counter enforcement for boxes (S6).
#[derive(Debug, Clone, Default)]
pub struct BoxDecryptOptions {
    /// Explicit persistent box state file (`--box-state-file <PATH>`).
    /// When `None`, resolves `$XDG_STATE_HOME/alex-vault-box-state/<vault_id>.json` or
    /// `$HOME/.local/state/alex-vault-box-state/<vault_id>.json` (failing closed if unset — S4/S6).
    pub state_file: Option<PathBuf>,
    /// Optional vault directory to reject co-locating box state inside the vault dir (S6).
    pub vault_dir: Option<PathBuf>,
}

impl BoxDecryptOptions {
    pub fn with_state_file(path: impl Into<PathBuf>) -> Self {
        Self {
            state_file: Some(path.into()),
            vault_dir: None,
        }
    }
}

/// Passphrase selection mode for `rekey` (B3 + B5).
pub enum RekeyPassphrase<'a> {
    /// Default: generate a fresh unbiased ~184-bit CSPRNG passphrase via `OsRng`.
    Generate,
    /// User-supplied passphrase: accepted ONLY together with a non-file device factor (`B3`).
    UserSupplied(&'a str),
    /// Explicit opt-out (`--keep-passphrase`): verifies `current_passphrase` + `current_device_factor`
    /// actually unlock the current `master_identity_box`, and refuses to strip a bound device factor.
    KeepCurrent {
        current_passphrase: &'a str,
        current_device_factor: Option<&'a [u8]>,
    },
}

/// Structured result of `rekey` (L3 + B5 + N7).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RekeyReport {
    pub epoch: u64,
    pub counter: u64,
    /// Readable (`alex-pqc-v1`) entries re-encrypted under fresh 256-bit DEKs & new owner KEM key.
    pub rekeyed_entries: usize,
    /// Unrecognized future-suite (`Unreadable`) entries preserved intact at their prior epoch (N7).
    pub skipped_unreadable_entries: usize,
    pub rotated_kem: bool,
    pub rotated_signing_keys: bool,
    pub rotated_passphrase: bool,
    pub device_factor_bound: bool,
}

/// Persisted on-disk Post-Quantum vault (`vault.pq.json`). Contains ZERO plaintext secrets.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultFile {
    pub schema: String,
    pub vault_id: String,
    pub created_at: u64,
    /// Monotonic anti-rollback counter, incremented on EVERY mutation & anchored outside vault dir (L1/B4).
    pub counter: u64,
    /// Current owner key epoch, incremented on every `rekey` (L3).
    pub epoch: u64,
    pub suite: String,
    pub kdf: KdfParams,
    pub salt_b64: String,
    /// Whether `master_identity_box` mixes a non-file external device factor (L2/B3).
    pub device_factor_bound: bool,
    pub primary_key_id: String,
    /// Initial signing public keys at vault genesis (anchored in master AAD for audit chain verification — B5).
    pub genesis_signing_pks: PqcSigningPublicKeys,
    /// Currently active signing public keys (anchored in master AAD — B1).
    pub signing_pks: PqcSigningPublicKeys,
    /// Authorized Hybrid KEM recipients with owner-granted per-group access lists (L5/B2).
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
    signing_pks_hash: String,
    genesis_signing_pks_hash: String,
    kem_secret: HybridKemSecretBundle,
    signing_secret: PqcSigningSecretBundle,
    dedup_pepper_b64: String,
}

/// Live unlocked vault session in memory. All private keys & pepper zeroize on drop.
pub struct UnlockedVault {
    dir: PathBuf,
    anchor_path: PathBuf,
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

    /// Default external rollback counter anchor path, stored **outside** the vault directory (B4/S4).
    /// Resolves to `$XDG_STATE_HOME/alex-vault-anchors/<vault_id>.counter` or
    /// `$HOME/.local/state/alex-vault-anchors/<vault_id>.counter`.
    /// Fails closed (NO `temp_dir()` fallback!) when neither env var is set (S4).
    pub fn default_counter_anchor_path(vault_id: &str) -> Result<PathBuf, VaultError> {
        let xdg = std::env::var("XDG_STATE_HOME").ok();
        let home = std::env::var("HOME").ok();
        Self::resolve_default_counter_anchor_path(vault_id, xdg.as_deref(), home.as_deref())
    }

    /// Pure env-injected resolver for the external monotonic counter anchor path (S4).
    pub fn resolve_default_counter_anchor_path(
        vault_id: &str,
        xdg_state_home: Option<&str>,
        home: Option<&str>,
    ) -> Result<PathBuf, VaultError> {
        validate_vault_id(vault_id)?;
        let base = resolve_state_base_dir(
            xdg_state_home,
            home,
            "--anchor-file / --counter-anchor-file <PATH>",
        )?;
        Ok(base
            .join("alex-vault-anchors")
            .join(format!("{vault_id}.counter")))
    }

    /// Default persistent recipient-box monotonic counter state path (S6/S4).
    /// Resolves to `$XDG_STATE_HOME/alex-vault-box-state/<vault_id>.json` or
    /// `$HOME/.local/state/alex-vault-box-state/<vault_id>.json`.
    /// Fails closed (NO `temp_dir()` fallback!) when neither env var is set.
    pub fn default_box_state_path(vault_id: &str) -> Result<PathBuf, VaultError> {
        let xdg = std::env::var("XDG_STATE_HOME").ok();
        let home = std::env::var("HOME").ok();
        Self::resolve_default_box_state_path(vault_id, xdg.as_deref(), home.as_deref())
    }

    /// Pure env-injected resolver for recipient-box monotonic counter state path (S6/S4).
    pub fn resolve_default_box_state_path(
        vault_id: &str,
        xdg_state_home: Option<&str>,
        home: Option<&str>,
    ) -> Result<PathBuf, VaultError> {
        validate_vault_id(vault_id)?;
        let base = resolve_state_base_dir(xdg_state_home, home, "--box-state-file <PATH>")?;
        Ok(base
            .join("alex-vault-box-state")
            .join(format!("{vault_id}.json")))
    }

    /// Initialize a brand-new sovereign Post-Quantum vault with an auto-generated unbiased ~184-bit
    /// CSPRNG passphrase (`OsRng`, B3 default). Returns `(vault, generated_passphrase)`.
    pub fn init_generated(
        dir: &Path,
        device_factor: Option<&[u8]>,
        calibrate_kdf: bool,
        counter_anchor_override: Option<PathBuf>,
    ) -> Result<(Self, Zeroizing<String>), VaultError> {
        let generated = generate_strong_passphrase();
        let vault = Self::init_inner(
            dir,
            &generated,
            device_factor,
            calibrate_kdf,
            counter_anchor_override,
        )?;
        Ok((vault, generated))
    }

    /// Initialize a brand-new vault with a user-supplied passphrase.
    /// Per B3, user-supplied passphrases are accepted **ONLY** together with a mandatory non-file
    /// external `device_factor` (`>= 16 bytes`).
    pub fn init_with_user_passphrase(
        dir: &Path,
        passphrase: &str,
        device_factor: Option<&[u8]>,
        calibrate_kdf: bool,
        counter_anchor_override: Option<PathBuf>,
    ) -> Result<Self, VaultError> {
        validate_user_passphrase_policy(passphrase, device_factor.is_some())?;
        Self::init_inner(
            dir,
            passphrase,
            device_factor,
            calibrate_kdf,
            counter_anchor_override,
        )
    }

    fn init_inner(
        dir: &Path,
        passphrase: &str,
        device_factor: Option<&[u8]>,
        calibrate_kdf: bool,
        counter_anchor_override: Option<PathBuf>,
    ) -> Result<Self, VaultError> {
        let vpath = Self::vault_path(dir);
        if vpath.exists() {
            return Err(VaultError::AlreadyExists(vpath.display().to_string()));
        }

        let vault_id = format!("avq_{}", hex_lower(&random_bytes_32()[..12]));
        let anchor_path = match counter_anchor_override {
            Some(p) => p,
            None => Self::default_counter_anchor_path(&vault_id)?,
        };
        ensure_anchor_outside_vault_dir(dir, &anchor_path)?;
        ensure_private_dir(dir)?;
        ensure_anchor_outside_vault_dir(dir, &anchor_path)?;

        let kdf = if calibrate_kdf {
            KdfParams::calibrate(250)?
        } else {
            KdfParams::floor()
        };
        let salt = random_bytes_32();
        let kek = derive_owner_kek(passphrase.as_bytes(), &salt, kdf, &vault_id, device_factor)?;

        let created_at = now_secs();
        let epoch = 1u64;
        let (kem_pk, kem_sk) = generate_hybrid_kem_keypair("owner-master", epoch, vec!["*".into()])?;
        let (signing_pks, signing_sk) = generate_pqc_signing_keypairs()?;
        let genesis_signing_pks = signing_pks.clone();
        let signing_pks_hash = signing_pks.canonical_hash_hex();
        let genesis_signing_pks_hash = genesis_signing_pks.canonical_hash_hex();
        let dedup_pepper = random_bytes_32();

        let payload = MasterIdentityPayload {
            primary_key_id: kem_pk.key_id.clone(),
            signing_pks_hash: signing_pks_hash.clone(),
            genesis_signing_pks_hash: genesis_signing_pks_hash.clone(),
            kem_secret: kem_sk.to_bundle(),
            signing_secret: signing_sk.to_bundle(),
            dedup_pepper_b64: B64.encode(dedup_pepper.as_ref()),
        };
        let payload_bytes = Zeroizing::new(
            serde_json::to_vec(&payload).map_err(|e| VaultError::Format(e.to_string()))?,
        );
        let master_aad = master_identity_aad(
            &vault_id,
            &kem_pk.key_id,
            epoch,
            device_factor.is_some(),
            &signing_pks_hash,
            &genesis_signing_pks_hash,
        );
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
            genesis_signing_pks,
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
            anchor_path,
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

    /// Open and cryptographically verify an existing vault using default external anchor options.
    pub fn open(dir: &Path, passphrase: &str, device_factor: Option<&[u8]>) -> Result<Self, VaultError> {
        Self::open_with_options(dir, passphrase, device_factor, VaultOpenOptions::default())
    }

    /// Open and cryptographically verify an existing vault:
    /// 1. Validates schema, `vault_id`, and count caps (`N1`, `L7`).
    /// 2. Enforces external rollback anchor outside vault dir; fails closed if missing unless
    ///    `options.accept_missing_anchor == true` (`B4`).
    /// 3. Verifies dual manifest signatures (`SigDomain::Manifest`) AND `SHA3-256` entries Merkle root (`L1`).
    /// 4. Derives `KEK_owner` and opens `master_identity_box` with `signing_pks_hash` +
    ///    `genesis_signing_pks_hash` bound into AAD and verified inside `MasterIdentityPayload` (`B1`!).
    pub fn open_with_options(
        dir: &Path,
        passphrase: &str,
        device_factor: Option<&[u8]>,
        options: VaultOpenOptions,
    ) -> Result<Self, VaultError> {
        let vpath = Self::vault_path(dir);
        if !vpath.exists() {
            return Err(VaultError::NotFound(vpath.display().to_string()));
        }
        let raw = std::fs::read_to_string(&vpath).map_err(|e| VaultError::Io(e.to_string()))?;
        let file: VaultFile =
            serde_json::from_str(&raw).map_err(|e| VaultError::Format(e.to_string()))?;
        validate_vault_id(&file.vault_id)?;

        let anchor_path = match options.counter_anchor_path {
            Some(p) => p,
            None => Self::default_counter_anchor_path(&file.vault_id)?,
        };
        ensure_anchor_outside_vault_dir(dir, &anchor_path)?;

        let anchored_counter = read_counter_anchor(&anchor_path)?;
        if anchored_counter.is_none() && !options.accept_missing_anchor {
            return Err(VaultError::MissingCounterAnchor {
                vault_id: file.vault_id.clone(),
                file_counter: file.counter,
                anchor_path: anchor_path.display().to_string(),
            });
        }

        verify_vault_file_integrity(&file, anchored_counter)?;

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
            if file.device_factor_bound {
                device_factor
            } else {
                None
            },
        )?;

        // B1 OWNER TRUST ANCHOR: Both current & genesis signing public keys are bound into the
        // master box AAD AND verified inside the decrypted payload! A file-write attacker who swaps
        // `file.signing_pks` and re-signs with their own keys fails `aead_open` immediately!
        let signing_pks_hash = file.signing_pks.canonical_hash_hex();
        let genesis_signing_pks_hash = file.genesis_signing_pks.canonical_hash_hex();
        let master_aad = master_identity_aad(
            &file.vault_id,
            &file.primary_key_id,
            file.epoch,
            file.device_factor_bound,
            &signing_pks_hash,
            &genesis_signing_pks_hash,
        );
        let pt = aead_open(&kek, &master_aad, &file.master_identity_box)?;
        let payload: MasterIdentityPayload =
            serde_json::from_slice(&pt).map_err(|e| VaultError::Format(e.to_string()))?;
        if payload.primary_key_id != file.primary_key_id
            || payload.signing_pks_hash != signing_pks_hash
            || payload.genesis_signing_pks_hash != genesis_signing_pks_hash
        {
            return Err(VaultError::TrustAnchorMismatch(
                "master identity payload disagrees with vault header keys".into(),
            ));
        }

        let primary_pub = file
            .recipients
            .iter()
            .find(|r| r.key_id == file.primary_key_id)
            .ok_or_else(|| VaultError::Format("primary recipient public key missing".into()))?;
        primary_pub.validate_components_and_key_id()?;

        let kem_sk = HybridKemSecretKey::from_bundle(&payload.kem_secret)?;
        let signing_sk = PqcSigningSecretKeys::from_bundle(&payload.signing_secret)?;
        let pepper_raw = B64
            .decode(&payload.dedup_pepper_b64)
            .map_err(|e| CryptoError::Encoding(e.to_string()))?;
        let pepper_arr: [u8; 32] = pepper_raw
            .try_into()
            .map_err(|_| CryptoError::Encoding("invalid pepper length".into()))?;

        // S3: Recover or discard any write-ahead staged signing-key rotation receipt from an
        // interrupted `rekey` BEFORE appending any new receipts!
        match audit::recover_pending_rotation(
            &Self::receipts_path(dir),
            &file.genesis_signing_pks,
            &file.signing_pks,
        ) {
            Ok(_) => {}
            // Keep tampered/unverifiable staged files intact so `verify_audit()` reports them.
            Err(CryptoError::Verify(_)) => {}
            Err(e) => return Err(e.into()),
        }

        // Re-establish or advance external anchor ONLY AFTER owner authentication succeeds!
        if anchored_counter.is_none() && options.accept_missing_anchor {
            write_counter_anchor(&anchor_path, file.counter)?;
            audit::append_receipt(
                &Self::receipts_path(dir),
                &signing_sk,
                "vault.recovery.missing_anchor",
                &file.vault_id,
                &format!("counter={}|anchor={}", file.counter, anchor_path.display()),
            )?;
        } else if anchored_counter.is_some_and(|a| file.counter > a) {
            write_counter_anchor(&anchor_path, file.counter)?;
        }

        Ok(Self {
            dir: dir.to_path_buf(),
            anchor_path,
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

    pub fn anchor_path(&self) -> &Path {
        &self.anchor_path
    }

    pub fn recipients(&self) -> &[RecipientPublicKey] {
        &self.file.recipients
    }

    pub fn signing_public_keys(&self) -> &PqcSigningPublicKeys {
        &self.file.signing_pks
    }

    pub fn genesis_signing_public_keys(&self) -> &PqcSigningPublicKeys {
        &self.file.genesis_signing_pks
    }

    /// Export the out-of-band `TrustAnchor` to provision alongside an Arca Living Box recipient keypair (B1/B4).
    pub fn trust_anchor(&self) -> TrustAnchor {
        TrustAnchor {
            vault_id: self.file.vault_id.clone(),
            signing_pks_hash: self.file.signing_pks.canonical_hash_hex(),
            min_counter: self.file.counter,
        }
    }

    /// List all stored secret metadata (ONLY opaque refs + masked previews — NEVER plaintext!).
    pub fn list(&self) -> Vec<SecretMeta> {
        self.file.entries.values().map(SecretMeta::from).collect()
    }

    /// Store or update a named secret (`vault:<namespace>/<key>`) in `group_id` (defaults to `namespace`).
    /// Wraps DEK ONLY to owner + recipients explicitly authorized for `group_id` (`L5`).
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
    /// under group `group_id`, and return rewritten text with inert refs.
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

    /// Destination-bound secret resolution. Enforces zero-leak broker invariant + L1/L7 verification.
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
    /// Merkle root + counter, and dual-signs the manifest.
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

    /// Owner-granted least-privilege recipient authorization (`L5` / `B2` / `N6`):
    /// - Completely ignores `recipient.allowed_groups` from the untrusted public key file; uses ONLY
    ///   the owner-supplied `granted_groups`!
    /// - Rejects empty `granted_groups` AND rejects `"*"` for non-owners (`B2`).
    /// - Recomputes `key_id` from `components`, validates exact FIPS 203 (`1,568 B`) & X25519 (`32 B`)
    ///   lengths, and rejects `key_id == primary_key_id` (`B2`).
    /// - Rejects narrowing an existing recipient's groups without `remove_recipient` + `rekey` (`N6`),
    ///   since existing DEK wraps cannot be cryptographically revoked without re-encryption!
    pub fn add_recipient(
        &mut self,
        mut recipient: RecipientPublicKey,
        granted_groups: Vec<String>,
    ) -> Result<usize, VaultError> {
        // B2: Cryptographically verify suite, component lengths, FIPS 203 decode, and recomputed key_id!
        recipient.validate_components_and_key_id()?;
        if recipient.key_id == self.file.primary_key_id {
            return Err(VaultError::InvalidRef(
                "cannot overwrite primary owner recipient slot (B2)".into(),
            ));
        }

        // B2: Owner MUST state explicit non-wildcard access groups; box-supplied groups are ignored!
        if granted_groups.is_empty() {
            return Err(VaultError::InvalidRef(
                "owner must explicitly grant at least one access group via --groups (B2/L5)".into(),
            ));
        }
        let mut clean_groups = Vec::with_capacity(granted_groups.len());
        for g in granted_groups {
            let trimmed = g.trim();
            if trimmed == "*" {
                return Err(VaultError::InvalidRef(
                    "wildcard `*` is reserved for the vault owner; non-owner recipients must specify explicit groups (B2/L5)".into(),
                ));
            }
            clean_groups.push(sanitize_segment(trimmed)?);
        }
        clean_groups.sort();
        clean_groups.dedup();
        recipient.allowed_groups = clean_groups;

        if let Some(pos) = self
            .file
            .recipients
            .iter()
            .position(|r| r.key_id == recipient.key_id)
        {
            // N6: Refuse silently narrowing groups — revoking prior wraps requires remove_recipient + rekey!
            let existing = &self.file.recipients[pos];
            if existing
                .allowed_groups
                .iter()
                .any(|old_g| !recipient.allowed_groups.contains(old_g))
            {
                return Err(VaultError::InvalidRef(
                    "narrowing an existing recipient's groups does not revoke existing wrapped DEKs; call `remove-recipient` followed by `rekey` to re-encrypt DEKs (N6)".into(),
                ));
            }
            self.file.recipients[pos] = recipient.clone();
        } else {
            if self.file.recipients.len() >= MAX_RECIPIENTS {
                return Err(VaultError::Format(format!(
                    "recipient limit exceeded (max {MAX_RECIPIENTS})"
                )));
            }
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
            if entry.wrapped_deks.len() >= MAX_WRAPPED_DEKS {
                return Err(VaultError::Format(format!(
                    "wrapped DEK limit exceeded on `{ref_key}` (max {MAX_WRAPPED_DEKS})"
                )));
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
            &format!(
                "label={}|groups={}|wrapped={wrapped_count}",
                recipient.label,
                recipient.allowed_groups.join(",")
            ),
        )?;
        Ok(wrapped_count)
    }

    /// Remove a non-owner recipient from future writes (`N6`).
    /// NOTE: Existing wrapped DEKs remain decryptable by the removed key until `rekey` rotates DEKs!
    pub fn remove_recipient(&mut self, key_id: &str) -> Result<bool, VaultError> {
        if key_id == self.file.primary_key_id {
            return Err(VaultError::InvalidRef(
                "cannot remove primary owner recipient; use `rekey` to rotate owner keys".into(),
            ));
        }
        let before = self.file.recipients.len();
        self.file.recipients.retain(|r| r.key_id != key_id);
        let removed = self.file.recipients.len() < before;
        if removed {
            self.commit_manifest()?;
            audit::append_receipt(
                &Self::receipts_path(&self.dir),
                &self.signing_sk,
                "vault.recipient.remove",
                key_id,
                "requires_rekey_to_revoke_existing_deks",
            )?;
        }
        Ok(removed)
    }

    /// True Post-Compromise `rekey` (`L3` / `B3` / `B5` / `N7`):
    /// 1. Resolves passphrase mode (`Generate` default ~184-bit CSPRNG, `UserSupplied` requiring a
    ///    non-file device factor, or explicit `KeepCurrent` verified against current `master_identity_box`).
    /// 2. Generates a **BRAND-NEW owner Hybrid KEM keypair** (`epoch + 1`) and removes the old owner KEM key.
    /// 3. Rotates BOTH `ML-DSA-87` and `SLH-DSA-SHAKE-256f` signing keys when `rotate_signing_keys == true`
    ///    (recommended default!), keeping `genesis_signing_pks` fixed and emitting a `vault.signing.rotate`
    ///    receipt signed by the **OLD** signing key so `verify_audit()` stays valid across rotations (`B5`)!
    /// 4. Re-encrypts every **readable** (`suite == alex-pqc-v1`) entry under a fresh random 256-bit DEK;
    ///    unrecognized future-suite (`Unreadable`) entries are preserved intact at their prior epoch (`N7`).
    /// 5. Re-seals `master_identity_box` binding the new `signing_pks_hash` + `genesis_signing_pks_hash`,
    ///    increments `counter`, recomputes Merkle root, and dual-signs the manifest!
    pub fn rekey(
        &mut self,
        passphrase_mode: RekeyPassphrase<'_>,
        new_device_factor: Option<&[u8]>,
        new_kdf: KdfParams,
        rotate_signing_keys: bool,
    ) -> Result<(RekeyReport, Option<Zeroizing<String>>), VaultError> {
        new_kdf.validate()?;

        // S3: Ensure any prior staged signing rotation is finalized or discarded before staging anew.
        audit::recover_pending_rotation(
            &Self::receipts_path(&self.dir),
            &self.file.genesis_signing_pks,
            &self.file.signing_pks,
        )?;

        let (effective_pass, generated_out, rotated_passphrase): (
            Zeroizing<String>,
            Option<Zeroizing<String>>,
            bool,
        ) = match passphrase_mode {
            RekeyPassphrase::Generate => {
                let p = generate_strong_passphrase();
                (p.clone(), Some(p), true)
            }
            RekeyPassphrase::UserSupplied(user_pass) => {
                validate_user_passphrase_policy(user_pass, new_device_factor.is_some())?;
                (Zeroizing::new(user_pass.to_string()), None, true)
            }
            RekeyPassphrase::KeepCurrent {
                current_passphrase,
                current_device_factor,
            } => {
                // Verify caller actually supplied the vault's current passphrase (prevents B3 bypass!).
                let old_salt_raw = B64
                    .decode(&self.file.salt_b64)
                    .map_err(|e| CryptoError::Encoding(e.to_string()))?;
                let old_salt: [u8; 32] = old_salt_raw
                    .try_into()
                    .map_err(|_| CryptoError::Encoding("invalid vault salt length".into()))?;
                let old_kek = derive_owner_kek(
                    current_passphrase.as_bytes(),
                    &old_salt,
                    self.file.kdf,
                    &self.file.vault_id,
                    if self.file.device_factor_bound {
                        current_device_factor
                    } else {
                        None
                    },
                )?;
                let old_aad = master_identity_aad(
                    &self.file.vault_id,
                    &self.file.primary_key_id,
                    self.file.epoch,
                    self.file.device_factor_bound,
                    &self.file.signing_pks.canonical_hash_hex(),
                    &self.file.genesis_signing_pks.canonical_hash_hex(),
                );
                let _ = aead_open(&old_kek, &old_aad, &self.file.master_identity_box)?;
                // Never allow stripping a bound device factor while keeping an existing passphrase!
                if self.file.device_factor_bound && new_device_factor.is_none() {
                    return Err(CryptoError::WeakPassphrase(
                        "cannot remove a bound device factor while keeping the existing passphrase; generate a new passphrase instead".into(),
                    )
                    .into());
                }
                (Zeroizing::new(current_passphrase.to_string()), None, false)
            }
        };

        // Decrypt all readable entries BEFORE swapping the old owner KEM secret (N7).
        let mut plaintexts: Vec<(SecretEnvelope, Zeroizing<String>)> = Vec::new();
        let mut skipped_unreadable_entries = 0usize;
        for entry in self.file.entries.values() {
            if entry.suite == SUITE_V1 {
                let pt = self.decrypt_entry(entry)?;
                plaintexts.push((entry.clone(), pt));
            } else {
                skipped_unreadable_entries += 1;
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

        // B5: Rotate signing keys by default, retaining old key briefly to sign the rotation receipt!
        let old_signing_sk = if rotate_signing_keys {
            let (new_sig_pks, new_sig_sks) = generate_pqc_signing_keypairs()?;
            self.file.signing_pks = new_sig_pks;
            Some(std::mem::replace(&mut self.signing_sk, new_sig_sks))
        } else {
            None
        };

        // Re-encrypt EVERY readable entry under a fresh ephemeral 256-bit DEK & new epoch!
        let mut rekeyed_entries = 0usize;
        for (old_entry, pt) in plaintexts {
            self.seal_entry_inner(
                &old_entry.reference,
                &old_entry.group_id,
                &pt,
                &old_entry.kind,
                old_entry.dest_binding,
                old_entry.binding_mode,
            )?;
            rekeyed_entries += 1;
        }

        let new_salt = random_bytes_32();
        let new_kek = derive_owner_kek(
            effective_pass.as_bytes(),
            &new_salt,
            new_kdf,
            &self.file.vault_id,
            new_device_factor,
        )?;
        let signing_pks_hash = self.file.signing_pks.canonical_hash_hex();
        let genesis_signing_pks_hash = self.file.genesis_signing_pks.canonical_hash_hex();
        let payload = MasterIdentityPayload {
            primary_key_id: self.file.primary_key_id.clone(),
            signing_pks_hash: signing_pks_hash.clone(),
            genesis_signing_pks_hash: genesis_signing_pks_hash.clone(),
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
            &signing_pks_hash,
            &genesis_signing_pks_hash,
        );
        self.file.kdf = new_kdf;
        self.file.salt_b64 = B64.encode(new_salt.as_ref());
        self.file.device_factor_bound = new_device_factor.is_some();
        self.file.master_identity_box = aead_seal(&new_kek, &master_aad, &payload_bytes)?;

        // S3: Write-ahead stage `vault.signing.rotate` signed by the OLD key BEFORE committing
        // the rotated manifest so a crash at any point recovers cleanly without losing `old_sk`!
        let staged_rotation = if let Some(ref old_sk) = old_signing_sk {
            Some(audit::stage_signing_rotation(
                &Self::receipts_path(&self.dir),
                old_sk,
                &self.file.vault_id,
                &self.file.signing_pks,
            )?)
        } else {
            None
        };

        self.commit_manifest()?;

        // S3/B5: Finalize staged rotation receipt into `receipts.jsonl` (`fsync`) and remove WAL
        // before dropping & zeroizing `old_signing_sk`!
        if let Some(staged) = staged_rotation {
            audit::finalize_staged_rotation(&Self::receipts_path(&self.dir), &staged)?;
        }
        drop(old_signing_sk);

        audit::append_receipt(
            &Self::receipts_path(&self.dir),
            &self.signing_sk,
            "vault.rekey",
            &self.file.vault_id,
            &format!(
                "epoch={new_epoch}|entries={rekeyed_entries}|skipped_unreadable={skipped_unreadable_entries}|rotated_kem=true|rotated_sig={rotate_signing_keys}|rotated_pass={rotated_passphrase}"
            ),
        )?;

        Ok((
            RekeyReport {
                epoch: new_epoch,
                counter: self.file.counter,
                rekeyed_entries,
                skipped_unreadable_entries,
                rotated_kem: true,
                rotated_signing_keys: rotate_signing_keys,
                rotated_passphrase,
                device_factor_bound: self.file.device_factor_bound,
            },
            generated_out,
        ))
    }

    /// Verify the full audit chain from `genesis_signing_pks` through all signed key rotations to `signing_pks` (B5).
    pub fn verify_audit(&self) -> AuditVerifyReport {
        audit::verify_chain(
            &Self::receipts_path(&self.dir),
            &self.file.genesis_signing_pks,
            &self.file.signing_pks,
        )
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

    /// Decapsulate an entry using an authorized recipient's Hybrid `ML-KEM-1024 + X25519` keypair
    /// (e.g. inside an Arca Living Box after `ready`, never inside a class snapshot — L4!).
    /// Requires a provisioned `TrustAnchor { vault_id, signing_pks_hash, min_counter }` (B1 + B4)
    /// AND enforces persistent per-`vault_id` highest-observed counter state (S6) via
    /// `default_box_state_path`.
    pub fn decrypt_as_recipient(
        file: &VaultFile,
        reference: &str,
        recipient_pub: &RecipientPublicKey,
        recipient_sec: &HybridKemSecretKey,
        anchor: &TrustAnchor,
    ) -> Result<Zeroizing<String>, VaultError> {
        Self::decrypt_as_recipient_with_options(
            file,
            reference,
            recipient_pub,
            recipient_sec,
            anchor,
            BoxDecryptOptions::default(),
        )
    }

    /// Decapsulate an entry as a recipient with explicit persistent monotonic counter state options (S6).
    /// Fails closed if `file.counter < max(anchor.min_counter, highest_observed_counter)` even when
    /// `TrustAnchor.min_counter` was stale across a post-rekey TTL!
    pub fn decrypt_as_recipient_with_options(
        file: &VaultFile,
        reference: &str,
        recipient_pub: &RecipientPublicKey,
        recipient_sec: &HybridKemSecretKey,
        anchor: &TrustAnchor,
        options: BoxDecryptOptions,
    ) -> Result<Zeroizing<String>, VaultError> {
        if anchor.min_counter < 1 {
            return Err(VaultError::TrustAnchorMismatch(
                "trust anchor min_counter must be >= 1".into(),
            ));
        }
        validate_vault_id(&file.vault_id)?;
        if file.vault_id != anchor.vault_id {
            return Err(VaultError::TrustAnchorMismatch(format!(
                "vault_id mismatch (expected {}, got {})",
                anchor.vault_id, file.vault_id
            )));
        }
        let actual_pks_hash = file.signing_pks.canonical_hash_hex();
        if actual_pks_hash != anchor.signing_pks_hash {
            return Err(VaultError::TrustAnchorMismatch(format!(
                "signing_pks hash mismatch (expected {}, got {actual_pks_hash})",
                anchor.signing_pks_hash
            )));
        }

        let state_path = match options.state_file {
            Some(p) => p,
            None => Self::default_box_state_path(&file.vault_id)?,
        };
        if let Some(ref vdir) = options.vault_dir {
            ensure_path_outside_vault_dir(vdir, &state_path, "box state file (S6)")?;
        }
        let mut box_state = read_box_counter_state(&state_path)?;
        let observed = box_state.counters.get(&file.vault_id).copied();
        let effective_min = match observed {
            Some(obs) => anchor.min_counter.max(obs),
            None => anchor.min_counter,
        };

        verify_vault_file_integrity(file, Some(effective_min))?;

        // S6: Once the owner-signed manifest matching `TrustAnchor` is cryptographically verified,
        // durably latch the highest observed counter BEFORE releasing plaintext!
        if observed.is_none_or(|obs| file.counter > obs) {
            box_state.counters.insert(file.vault_id.clone(), file.counter);
            write_box_counter_state(&state_path, &box_state)?;
        }

        recipient_pub.validate_components_and_key_id()?;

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
                if wrapped_deks.len() >= MAX_WRAPPED_DEKS {
                    return Err(VaultError::Format(format!(
                        "wrapped DEK limit exceeded (max {MAX_WRAPPED_DEKS})"
                    )));
                }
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
        let bytes = serde_json::to_vec_pretty(&self.file)
            .map_err(|e| VaultError::Format(e.to_string()))?;
        write_private_atomic(&path, &bytes)?;
        write_counter_anchor(&self.anchor_path, self.file.counter)?;
        Ok(())
    }
}

/// Verify schema (`L7`), count caps (`N1`), monotonic counter anchor (`L1`/`B4`), dual manifest
/// signatures (`SigDomain::Manifest`), and `SHA3-256` entries Merkle root (`L1`).
pub fn verify_vault_file_integrity(
    file: &VaultFile,
    anchored_counter: Option<u64>,
) -> Result<(), VaultError> {
    if file.schema != VAULT_SCHEMA {
        return Err(VaultError::Format(format!("unsupported vault schema {}", file.schema)));
    }
    validate_vault_id(&file.vault_id)?;
    if file.counter < 1 {
        return Err(VaultError::Format("vault counter must be >= 1".into()));
    }
    // S2: Enforce Argon2id DoS bounds BEFORE signature verification or KDF execution!
    file.kdf.validate()?;
    // N1: Enforce explicit structural caps BEFORE canonical framing (zero panic on untrusted JSON!).
    if file.recipients.len() > MAX_RECIPIENTS {
        return Err(VaultError::Format(format!(
            "vault exceeds maximum recipients ({MAX_RECIPIENTS})"
        )));
    }
    for r in &file.recipients {
        if r.components.len() > MAX_KEM_COMPONENTS {
            return Err(VaultError::Format(format!(
                "recipient `{}` exceeds maximum KEM components ({MAX_KEM_COMPONENTS})",
                r.key_id
            )));
        }
    }
    for (k, e) in &file.entries {
        if e.wrapped_deks.len() > MAX_WRAPPED_DEKS {
            return Err(VaultError::Format(format!(
                "entry `{k}` exceeds maximum wrapped DEKs ({MAX_WRAPPED_DEKS})"
            )));
        }
        for w in &e.wrapped_deks {
            if w.components.len() > MAX_KEM_COMPONENTS {
                return Err(VaultError::Format(format!(
                    "wrapped DEK on `{k}` exceeds maximum KEM components ({MAX_KEM_COMPONENTS})"
                )));
            }
        }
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
// Canonical Binary Framing Helpers (L1 / L10 / B1 / N1 — zero serde_json signing!)
// ---------------------------------------------------------------------------

fn manifest_signing_bytes(file: &VaultFile) -> Vec<u8> {
    assert!(file.recipients.len() <= MAX_RECIPIENTS, "recipient cap exceeded (N1)");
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
    enc.field_str(19, &file.genesis_signing_pks.ml_dsa_87_pk_b64);
    enc.field_str(20, &file.genesis_signing_pks.slh_dsa_shake_256f_pk_b64);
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

/// Canonical AAD for `master_identity_box` — binds BOTH current and genesis `signing_pks` hashes (B1/B5)!
fn master_identity_aad(
    vault_id: &str,
    primary_key_id: &str,
    epoch: u64,
    device_factor_bound: bool,
    signing_pks_hash: &str,
    genesis_signing_pks_hash: &str,
) -> Vec<u8> {
    let mut enc = CanonEncoder::new("alex-vault.v1.master-aad");
    enc.field_str(1, vault_id);
    enc.field_str(2, primary_key_id);
    enc.field_u64(3, epoch);
    enc.field_bool(4, device_factor_bound);
    enc.field_str(5, signing_pks_hash);
    enc.field_str(6, genesis_signing_pks_hash);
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
    assert!(entry.wrapped_deks.len() <= MAX_WRAPPED_DEKS, "wrapped_deks cap exceeded (N1)");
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

fn validate_vault_id(vault_id: &str) -> Result<(), VaultError> {
    if vault_id.len() < 4
        || vault_id.len() > 64
        || !vault_id
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
    {
        return Err(VaultError::Format(format!("invalid vault_id `{vault_id}`")));
    }
    Ok(())
}

fn resolve_state_base_dir(
    xdg_state_home: Option<&str>,
    home: Option<&str>,
    flag_hint: &str,
) -> Result<PathBuf, VaultError> {
    xdg_state_home
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            home.map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|h| PathBuf::from(h).join(".local").join("state"))
        })
        .ok_or_else(|| {
            VaultError::InvalidRef(format!(
                "cannot resolve external state directory: neither XDG_STATE_HOME nor HOME is set (refusing temp_dir fallback — S4); pass {flag_hint} or set XDG_STATE_HOME / HOME"
            ))
        })
}

fn normalize_lexical(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Resolve `path` as completely as possible for vault-dir containment checks (S5):
/// canonicalizes the path itself or its deepest existing ancestor, follows dangling leaf symlinks
/// (bounded to 16 hops), and normalizes trailing `.` / `..` components.
fn resolve_for_containment_check(path: &Path) -> PathBuf {
    let mut current = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };

    for _ in 0..16 {
        if let Ok(canon) = std::fs::canonicalize(&current) {
            return canon;
        }
        if let Ok(meta) = std::fs::symlink_metadata(&current)
            && meta.file_type().is_symlink()
            && let Ok(target) = std::fs::read_link(&current)
        {
            current = if target.is_absolute() {
                target
            } else {
                current
                    .parent()
                    .map(|p| p.join(&target))
                    .unwrap_or(target)
            };
            continue;
        }
        break;
    }

    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = current.as_path();
    loop {
        if let Ok(canon) = std::fs::canonicalize(cursor) {
            let mut full = canon;
            for part in tail.into_iter().rev() {
                full.push(part);
            }
            return normalize_lexical(&full);
        }
        match (cursor.parent(), cursor.file_name()) {
            (Some(parent), Some(name)) => {
                tail.push(name.to_os_string());
                cursor = parent;
            }
            _ => return normalize_lexical(&current),
        }
    }
}

/// Verify `target_path` resides strictly outside `vault_dir` (not equal to, not inside, and not
/// reachable via nested subdirs or symlinks into `vault_dir` — B4 / S1 / S5 / S6 / S7).
pub fn ensure_path_outside_vault_dir(
    vault_dir: &Path,
    target_path: &Path,
    label: &str,
) -> Result<(), VaultError> {
    if target_path.as_os_str().is_empty() {
        return Err(VaultError::InvalidRef(format!("{label} path must not be empty")));
    }
    if target_path.starts_with(vault_dir) {
        return Err(VaultError::InvalidRef(format!(
            "{label} path must reside outside the vault directory"
        )));
    }
    let resolved_vault = resolve_for_containment_check(vault_dir);
    let resolved_target = resolve_for_containment_check(target_path);
    if resolved_target.starts_with(&resolved_vault) {
        return Err(VaultError::InvalidRef(format!(
            "{label} path must reside outside the vault directory"
        )));
    }
    Ok(())
}

/// Load a non-file device factor after enforcing S5 placement strictly outside `vault_dir`.
pub fn load_device_key_file(
    vault_dir: &Path,
    key_path: &Path,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    ensure_path_outside_vault_dir(vault_dir, key_path, "device key file (S5)")?;
    let bytes = Zeroizing::new(std::fs::read(key_path).map_err(|e| {
        VaultError::Io(format!("reading device key file {}: {e}", key_path.display()))
    })?);
    if bytes.len() < 16 {
        return Err(VaultError::InvalidRef(format!(
            "device key file {} must be at least 16 bytes",
            key_path.display()
        )));
    }
    Ok(bytes)
}

/// Generate a 32-byte cryptographic device factor from `OsRng` and persist it atomically (`0o600`)
/// using a `Zeroizing` buffer (S7). NEVER prints or returns raw key bytes.
///
/// - Rejects placement inside (or equal to) `vault_dir` when `vault_dir` is provided (S5/S7).
/// - Refuses to overwrite an existing file or symlink unless `force == true`.
pub fn generate_device_key_file(
    out_path: &Path,
    vault_dir: Option<&Path>,
    force: bool,
) -> Result<(), VaultError> {
    if let Some(vdir) = vault_dir {
        ensure_path_outside_vault_dir(vdir, out_path, "device key output file (S7)")?;
    }
    if !force && std::fs::symlink_metadata(out_path).is_ok() {
        return Err(VaultError::AlreadyExists(format!(
            "{} (pass --force to overwrite)",
            out_path.display()
        )));
    }
    if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        ensure_private_dir(parent)?;
    }
    let key = random_bytes_32();
    if force {
        write_private_atomic(out_path, key.as_ref())
    } else {
        write_private_atomic_no_overwrite(out_path, key.as_ref())
    }
}

fn ensure_anchor_outside_vault_dir(vault_dir: &Path, anchor_path: &Path) -> Result<(), VaultError> {
    ensure_path_outside_vault_dir(vault_dir, anchor_path, "counter anchor (B4)")
}

/// Read persistent per-`vault_id` box monotonic counter state (S6).
/// Returns an empty state ONLY when the file does not exist (`NotFound`); malformed/corrupted files fail closed!
pub fn read_box_counter_state(state_path: &Path) -> Result<BoxCounterState, VaultError> {
    use std::io::Read;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = match opts.open(state_path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BoxCounterState::default()),
        Err(e) => {
            return Err(VaultError::Io(format!(
                "reading box state {}: {e}",
                state_path.display()
            )));
        }
    };
    let mut raw = String::new();
    f.read_to_string(&mut raw).map_err(|e| {
        VaultError::Io(format!(
            "reading box state {}: {e}",
            state_path.display()
        ))
    })?;
    let state: BoxCounterState = serde_json::from_str(&raw).map_err(|_| {
        VaultError::Format(format!(
            "corrupted box counter state file at {}",
            state_path.display()
        ))
    })?;
    if state.schema != BOX_STATE_SCHEMA {
        return Err(VaultError::Format(format!(
            "unsupported box counter state schema `{}` at {}",
            state.schema,
            state_path.display()
        )));
    }
    for (vid, &ctr) in &state.counters {
        validate_vault_id(vid)?;
        if ctr < 1 {
            return Err(VaultError::Format(format!(
                "invalid box counter state value 0 for vault `{vid}`"
            )));
        }
    }
    Ok(state)
}

fn write_box_counter_state(state_path: &Path, state: &BoxCounterState) -> Result<(), VaultError> {
    if let Some(parent) = state_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        ensure_private_dir(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|e| VaultError::Format(format!("serialize box state: {e}")))?;
    write_private_atomic(state_path, &bytes)
}

/// Read the external monotonic counter anchor.
/// Returns `Ok(None)` ONLY when the file does not exist (`NotFound`); malformed/corrupted files fail closed!
fn read_counter_anchor(anchor_path: &Path) -> Result<Option<u64>, VaultError> {
    match std::fs::read_to_string(anchor_path) {
        Ok(s) => {
            let v = s.trim().parse::<u64>().map_err(|_| {
                VaultError::Format(format!(
                    "corrupted counter anchor file at {}",
                    anchor_path.display()
                ))
            })?;
            Ok(Some(v))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(VaultError::Io(format!(
            "reading counter anchor {}: {e}",
            anchor_path.display()
        ))),
    }
}

fn write_counter_anchor(anchor_path: &Path, counter: u64) -> Result<(), VaultError> {
    if let Some(parent) = anchor_path.parent() {
        ensure_private_dir(parent)?;
    }
    write_private_atomic(anchor_path, format!("{counter}\n").as_bytes())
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

/// Symlink-safe, race-free atomic mode-0600 file replacement (`L10` / `N3`):
/// creates a fresh unique sibling temp file with `create_new(true)` + `mode(0o600)` + `O_NOFOLLOW`,
/// writes and flushes it, and atomically `rename`s it into place!
pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    use std::io::Write;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| VaultError::Io("invalid target filename".into()))?;
    let nonce = hex_lower(&random_bytes_32()[..8]);
    let tmp_path = parent.join(format!(".{fname}.tmp.{nonce}"));

    let mut opts = std::fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }

    let write_res = (|| -> std::io::Result<()> {
        let mut f = opts.open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(VaultError::Io(e.to_string()));
    }
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(VaultError::Io(e.to_string()));
    }
    Ok(())
}

/// Atomic mode-0600 creation that refuses to overwrite any existing path or symlink (S7).
fn write_private_atomic_no_overwrite(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    use std::io::Write;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| VaultError::Io("invalid target filename".into()))?;
    let nonce = hex_lower(&random_bytes_32()[..8]);
    let tmp_path = parent.join(format!(".{fname}.tmp.{nonce}"));

    let mut opts = std::fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }

    let write_res = (|| -> std::io::Result<()> {
        let mut f = opts.open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(VaultError::Io(e.to_string()));
    }

    let link_res = std::fs::hard_link(&tmp_path, path);
    let _ = std::fs::remove_file(&tmp_path);
    match link_res {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(VaultError::AlreadyExists(
            format!("{} (pass --force to overwrite)", path.display()),
        )),
        Err(e) => Err(VaultError::Io(e.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{generate_hybrid_kem_keypair, validate_user_passphrase_policy};

    fn tmp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "avq-test-{tag}-{}",
            hex_lower(&random_bytes_32()[..6])
        ));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    fn tmp_anchor(tag: &str) -> (PathBuf, PathBuf) {
        let parent = tmp_dir(&format!("{tag}-anchor"));
        let file = parent.join("vault.counter");
        (parent, file)
    }

    fn opts_for(anchor: &Path) -> VaultOpenOptions {
        VaultOpenOptions {
            counter_anchor_path: Some(anchor.to_path_buf()),
            accept_missing_anchor: false,
        }
    }

    #[test]
    fn lab_job_44_adversarial_suite_proves_l1_l2_l3_l5_l7_l8_l9_l10() {
        let dir = tmp_dir("job44");
        let (anchor_dir, anchor_path) = tmp_anchor("job44");
        let pass1 = "orbit-copper-velvet-lantern-quartz-harbor-timber";
        let dev_factor = [0x99u8; 32];

        // L2/B3: User-supplied passphrase WITHOUT device factor MUST be rejected!
        assert!(
            UnlockedVault::init_with_user_passphrase(&dir, pass1, None, false, Some(anchor_path.clone()))
                .is_err()
        );
        // L2: Too-short passphrase even WITH device factor MUST be rejected!
        assert!(
            UnlockedVault::init_with_user_passphrase(
                &dir,
                "hunter2",
                Some(&dev_factor),
                false,
                Some(anchor_path.clone()),
            )
            .is_err()
        );

        // Initialize with user passphrase + mandatory non-file device factor (L2/B3)
        let mut vault = UnlockedVault::init_with_user_passphrase(
            &dir,
            pass1,
            Some(&dev_factor),
            false,
            Some(anchor_path.clone()),
        )
        .unwrap();
        assert_eq!(vault.suite(), "alex-pqc-v1"); // L9
        assert!(vault.device_factor_bound());

        // Store secrets in two distinct least-privilege groups ("alpha" and "beta") (L5)
        vault
            .set("alpha", "api_key", "alpha_real_secret_9876", Some("alpha.internal"), "api_key", None)
            .unwrap();
        vault
            .set("beta", "api_key", "beta_real_secret_4321", Some("beta.internal"), "api_key", None)
            .unwrap();

        // L5/B2: Add Arca Living Box recipient authorized by OWNER ONLY for group "alpha"
        // (even if the box-supplied key file tried to claim "*"!)
        let (box_a_pk, box_a_sk) =
            generate_hybrid_kem_keypair("arca-box-alpha", 1, vec!["*".into()]).unwrap();
        let wrapped_n = vault.add_recipient(box_a_pk.clone(), vec!["alpha".into()]).unwrap();
        assert_eq!(wrapped_n, 1, "box A must ONLY receive owner-granted group alpha entries");

        let anchor_v1 = vault.trust_anchor();
        let disk_v1_str = std::fs::read_to_string(UnlockedVault::vault_path(&dir)).unwrap();
        let disk_v1: VaultFile = serde_json::from_str(&disk_v1_str).unwrap();
        let box_a_state = anchor_dir.join("box-a.state.json");
        let old_owner_state = anchor_dir.join("old-owner.state.json");

        // Box A CAN decrypt group "alpha" with valid TrustAnchor and CANNOT decrypt group "beta"!
        let dec_a = UnlockedVault::decrypt_as_recipient_with_options(
            &disk_v1,
            "vault:alpha/api_key",
            &box_a_pk,
            &box_a_sk,
            &anchor_v1,
            BoxDecryptOptions::with_state_file(&box_a_state),
        )
        .unwrap();
        assert_eq!(dec_a.as_str(), "alpha_real_secret_9876");
        assert!(
            UnlockedVault::decrypt_as_recipient_with_options(
                &disk_v1,
                "vault:beta/api_key",
                &box_a_pk,
                &box_a_sk,
                &anchor_v1,
                BoxDecryptOptions::with_state_file(&box_a_state),
            )
            .is_err(),
            "L5 violation: box A must not be able to decrypt group beta"
        );

        // L1 ATTACK 1 — Credential substitution under exact same AAD!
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
                UnlockedVault::decrypt_as_recipient_with_options(
                    &sub_file,
                    "vault:alpha/api_key",
                    &box_a_pk,
                    &box_a_sk,
                    &anchor_v1,
                    BoxDecryptOptions::with_state_file(&box_a_state),
                ),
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
        assert!(UnlockedVault::decrypt_as_recipient_with_options(
            &bad_schema,
            "vault:alpha/api_key",
            &box_a_pk,
            &box_a_sk,
            &anchor_v1,
            BoxDecryptOptions::with_state_file(&box_a_state),
        )
        .is_err());

        // Capture old owner KEM secret key BEFORE rekey (L3)
        let old_owner_pk = vault.file.recipients[0].clone();
        let old_owner_sk = HybridKemSecretKey::from_bundle(&vault.kem_sk.to_bundle()).unwrap();

        // L3 + B5 — Full Post-Compromise `rekey`: generates new passphrase, rotates KEM + signing keys!
        let (rep, new_pass_opt) = vault
            .rekey(RekeyPassphrase::Generate, Some(&dev_factor), KdfParams::floor(), true)
            .unwrap();
        let pass2 = new_pass_opt.expect("rekey Generate must return generated passphrase");
        assert_eq!(rep.rekeyed_entries, 2);
        assert_eq!(rep.epoch, 2);
        assert!(rep.rotated_signing_keys);
        assert_ne!(vault.file.primary_key_id, old_owner_pk.key_id, "L3: owner KEM key_id MUST rotate on rekey");

        let anchor_v2 = vault.trust_anchor();
        assert_ne!(anchor_v2.signing_pks_hash, anchor_v1.signing_pks_hash);
        let disk_v2: VaultFile =
            serde_json::from_str(&std::fs::read_to_string(UnlockedVault::vault_path(&dir)).unwrap()).unwrap();
        assert!(
            UnlockedVault::decrypt_as_recipient_with_options(
                &disk_v2,
                "vault:alpha/api_key",
                &old_owner_pk,
                &old_owner_sk,
                &anchor_v2,
                BoxDecryptOptions::with_state_file(&old_owner_state),
            )
            .is_err(),
            "L3 CRITICAL: stolen old owner KEM key MUST NOT decrypt post-rekey entries!"
        );

        // B4 box path: TrustAnchor with newer min_counter rejects older signed snapshot!
        assert!(matches!(
            UnlockedVault::decrypt_as_recipient_with_options(
                &disk_v1,
                "vault:alpha/api_key",
                &box_a_pk,
                &box_a_sk,
                &TrustAnchor {
                    vault_id: anchor_v1.vault_id.clone(),
                    signing_pks_hash: anchor_v1.signing_pks_hash.clone(),
                    min_counter: disk_v1.counter + 1,
                },
                BoxDecryptOptions::with_state_file(&box_a_state),
            ),
            Err(VaultError::RollbackDetected { .. })
        ));

        // L1 ATTACK 3 — File rollback to older signed `disk_v1` against external counter anchor!
        let saved_v2 = std::fs::read_to_string(UnlockedVault::vault_path(&dir)).unwrap();
        std::fs::write(UnlockedVault::vault_path(&dir), &disk_v1_str).unwrap();
        assert!(
            matches!(
                UnlockedVault::open_with_options(&dir, pass1, Some(&dev_factor), opts_for(&anchor_path)),
                Err(VaultError::RollbackDetected { .. })
            ),
            "L1 CRITICAL: rolling back vault.pq.json to older signed snapshot MUST fail closed!"
        );
        std::fs::write(UnlockedVault::vault_path(&dir), &saved_v2).unwrap();

        // L2 — Opening without device factor MUST fail closed!
        assert!(matches!(
            UnlockedVault::open_with_options(&dir, &pass2, None, opts_for(&anchor_path)),
            Err(VaultError::DeviceFactorRequired)
        ));

        // Reopen cleanly with new generated passphrase + device factor & verify audit chain + dual checkpoint
        let reopened =
            UnlockedVault::open_with_options(&dir, &pass2, Some(&dev_factor), opts_for(&anchor_path))
                .unwrap();
        match reopened.resolve("vault:alpha/api_key", "alpha.internal").unwrap() {
            ResolveOutcome::Resolved(v) => assert_eq!(v.as_str(), "alpha_real_secret_9876"),
            other => panic!("expected Resolved, got {other:?}"),
        }
        match reopened.resolve("vault:alpha/api_key", "evil.tld").unwrap() {
            ResolveOutcome::BindingViolation { .. } => {}
            other => panic!("expected BindingViolation, got {other:?}"),
        }

        let audit_rep = reopened.verify_audit();
        assert!(audit_rep.valid, "audit chain failed after signing rotation: {audit_rep:#?}");
        assert_eq!(audit_rep.key_rotations, 1);
        let cp = reopened.checkpoint_audit().unwrap();
        audit::verify_checkpoint(&cp, reopened.signing_public_keys()).unwrap();

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&anchor_dir);
    }

    #[test]
    fn l7_unknown_entry_suite_marks_entry_unreadable_without_breaking_vault_open() {
        let dir = tmp_dir("l7");
        let (anchor_dir, anchor_path) = tmp_anchor("l7");
        let (mut vault, pass) =
            UnlockedVault::init_generated(&dir, None, false, Some(anchor_path.clone())).unwrap();
        vault
            .set("ok", "token", "ok_secret_value_1234", Some("ok.internal"), "token", None)
            .unwrap();
        vault
            .set("future", "token", "future_secret_5678", Some("future.internal"), "token", None)
            .unwrap();

        vault
            .file
            .entries
            .get_mut("vault:future/token")
            .unwrap()
            .suite = "alex-pqc-v2-hqc5".into();
        vault.commit_manifest().unwrap();

        // N7: Rekey preserves unreadable future-suite entry cleanly and reports skipped_unreadable_entries = 1!
        let (rep, new_pass) = vault
            .rekey(RekeyPassphrase::Generate, None, KdfParams::floor(), true)
            .unwrap();
        let pass2 = new_pass.unwrap();
        assert_eq!(rep.rekeyed_entries, 1);
        assert_eq!(rep.skipped_unreadable_entries, 1);
        drop(vault);

        let reopened =
            UnlockedVault::open_with_options(&dir, &pass2, None, opts_for(&anchor_path)).unwrap();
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
        assert!(UnlockedVault::open_with_options(&dir, &pass, None, opts_for(&anchor_path)).is_err());

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&anchor_dir);
    }

    #[test] // Shaka B1: forged manifest signed with attacker keys MUST be rejected on BOTH owner and box paths!
    fn b1_forged_manifest_with_attacker_signing_keys_is_rejected() {
        let dir = tmp_dir("b1");
        let (anchor_dir, anchor_path) = tmp_anchor("b1");
        let (mut v, pass) =
            UnlockedVault::init_generated(&dir, None, false, Some(anchor_path.clone())).unwrap();
        v.set("alpha", "api_key", "real_secret_value", Some("alpha.internal"), "api_key", None)
            .unwrap();
        let (box_pk, box_sk) = generate_hybrid_kem_keypair("box-a", 1, vec![]).unwrap();
        v.add_recipient(box_pk.clone(), vec!["alpha".into()]).unwrap();
        let legit_anchor = v.trust_anchor();
        drop(v);

        let p = UnlockedVault::vault_path(&dir);
        let mut f: VaultFile = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        let owner = f.recipients.iter().find(|r| r.key_id == f.primary_key_id).unwrap().clone();
        let e = f.entries.get("vault:alpha/api_key").unwrap().clone();
        let dek = random_bytes_32();
        let waad = dek_wrap_aad(&f.vault_id, &e.reference, e.version, e.epoch, &e.group_id);
        let w_owner = hybrid_wrap_dek(&owner, &dek, &e.group_id, e.epoch, &waad).unwrap();
        let w_box = hybrid_wrap_dek(&box_pk, &dek, &e.group_id, e.epoch, &waad).unwrap();
        let ct = aead_seal(&dek, &entry_aad(&f.vault_id, &e), b"ATTACKER_TOKEN").unwrap();
        {
            let s = f.entries.get_mut("vault:alpha/api_key").unwrap();
            s.wrapped_deks = vec![w_owner, w_box];
            s.ciphertext = ct;
        }
        let (apk, ask) = generate_pqc_signing_keypairs().unwrap();
        f.signing_pks = apk;
        f.counter += 1;
        f.entries_root_hex = compute_entries_merkle_root_hex(&f.vault_id, &f.entries);
        f.manifest_sig = sign_dual_pqc(&ask, SigDomain::Manifest, &manifest_signing_bytes(&f)).unwrap();
        std::fs::write(&p, serde_json::to_vec_pretty(&f).unwrap()).unwrap();

        // Owner path MUST reject with AEAD Decrypt error (master_identity_box AAD binds authentic signing_pks_hash)!
        assert!(
            matches!(
                UnlockedVault::open_with_options(&dir, &pass, None, opts_for(&anchor_path)),
                Err(VaultError::Crypto(CryptoError::Decrypt))
            ),
            "B1 CRITICAL: owner open() MUST reject forged signing_pks with AEAD Decrypt error!"
        );
        // Box path MUST reject (TrustAnchor pins authentic signing_pks_hash)!
        let box_state = anchor_dir.join("b1-box.state.json");
        assert!(
            matches!(
                UnlockedVault::decrypt_as_recipient_with_options(
                    &f,
                    "vault:alpha/api_key",
                    &box_pk,
                    &box_sk,
                    &legit_anchor,
                    BoxDecryptOptions::with_state_file(&box_state),
                ),
                Err(VaultError::TrustAnchorMismatch(_))
            ),
            "B1 CRITICAL: box decrypt_as_recipient MUST reject forged signing_pks!"
        );

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&anchor_dir);
    }

    #[test] // Shaka B2 + N6: wildcard, spoofed key_id, bad key lengths, owner-slot hijack, and group narrowing rejected!
    fn b2_add_recipient_rejects_wildcard_and_spoofed_key_id() {
        let dir = tmp_dir("b2");
        let (anchor_dir, anchor_path) = tmp_anchor("b2");
        let (mut v, _pass) =
            UnlockedVault::init_generated(&dir, None, false, Some(anchor_path.clone())).unwrap();
        v.set("beta", "api_key", "beta_secret_value", Some("beta.internal"), "api_key", None)
            .unwrap();
        v.set("alpha", "api_key", "alpha_secret_value", Some("alpha.internal"), "api_key", None)
            .unwrap();

        // Wildcard "*" MUST be rejected for non-owners even when passed explicitly!
        let (star, _) = generate_hybrid_kem_keypair("box", 1, vec!["*".into()]).unwrap();
        assert!(
            v.add_recipient(star.clone(), vec!["*".into()]).is_err(),
            "non-owner wildcard must be rejected"
        );
        // Empty owner grant MUST be rejected (box-supplied allowed_groups is ignored)!
        assert!(v.add_recipient(star.clone(), vec![]).is_err());

        // Spoofed key_id (pointing at owner slot) MUST be rejected!
        let (mut spoof, _) = generate_hybrid_kem_keypair("box", 1, vec!["nothing".into()]).unwrap();
        spoof.key_id = v.file.primary_key_id.clone();
        assert!(
            v.add_recipient(spoof, vec!["alpha".into()]).is_err(),
            "key_id must match components and never equal the owner's"
        );

        // Passing the owner's actual public key MUST also be rejected (cannot overwrite owner slot)!
        let owner_pk = v.file.recipients[0].clone();
        assert!(v.add_recipient(owner_pk, vec!["alpha".into()]).is_err());

        // Malformed component lengths MUST be rejected at add_recipient time!
        let (mut bad_len, _) = generate_hybrid_kem_keypair("bad", 1, vec![]).unwrap();
        bad_len.components[1].bytes_b64 = B64.encode([0x11u8; 16]);
        bad_len.key_id = crate::crypto::compute_recipient_key_id(&bad_len.components);
        assert!(v.add_recipient(bad_len, vec!["alpha".into()]).is_err());

        // N6: Granting ["alpha", "beta"] then trying to narrow to ["alpha"] MUST fail (requires remove + rekey)!
        let wrapped = v.add_recipient(star.clone(), vec!["alpha".into(), "beta".into()]).unwrap();
        assert_eq!(wrapped, 2);
        assert!(v.add_recipient(star, vec!["alpha".into()]).is_err());

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&anchor_dir);
    }

    #[test] // Shaka B3: BOTH structural bypass strings MUST fail without a device factor!
    fn b3_low_entropy_shapes_are_rejected() {
        let dir = tmp_dir("b3");
        let (anchor_dir, anchor_path) = tmp_anchor("b3");
        assert!(validate_user_passphrase_policy("Password1234567890!!", false).is_err());
        assert!(
            validate_user_passphrase_policy("the quick brown fox jumps over the lazy dog", false)
                .is_err()
        );
        assert!(UnlockedVault::init_with_user_passphrase(
            &dir,
            "Password1234567890!!",
            None,
            false,
            Some(anchor_path.clone()),
        )
        .is_err());
        assert!(UnlockedVault::init_with_user_passphrase(
            &dir,
            "the quick brown fox jumps over the lazy dog",
            None,
            false,
            Some(anchor_path),
        )
        .is_err());
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&anchor_dir);
    }

    #[test] // Shaka B4: anchor lives outside vault dir AND deleting the anchor MUST fail closed!
    fn b4_missing_anchor_does_not_allow_rollback() {
        let dir = tmp_dir("b4");
        let (anchor_dir, anchor_path) = tmp_anchor("b4");

        // Refuses placing counter anchor inside the vault directory!
        let bad_inside = dir.join(".vault_counter");
        assert!(UnlockedVault::init_generated(&dir, None, false, Some(bad_inside)).is_err());

        let (mut v, pass) =
            UnlockedVault::init_generated(&dir, None, false, Some(anchor_path.clone())).unwrap();
        v.set("a", "k", "first_secret_value", Some("a.internal"), "token", None)
            .unwrap();
        let old = std::fs::read_to_string(UnlockedVault::vault_path(&dir)).unwrap();
        v.set("a", "k", "second_secret_value", Some("a.internal"), "token", None)
            .unwrap();
        drop(v);

        // Rollback vault.pq.json AND delete the external anchor file: MUST fail closed!
        std::fs::write(UnlockedVault::vault_path(&dir), &old).unwrap();
        std::fs::remove_file(&anchor_path).unwrap();
        assert!(matches!(
            UnlockedVault::open_with_options(&dir, &pass, None, opts_for(&anchor_path)),
            Err(VaultError::MissingCounterAnchor { .. })
        ));

        // Explicit disaster-recovery opt-in re-anchors and logs signed audit receipt!
        let recovered = UnlockedVault::open_with_options(
            &dir,
            &pass,
            None,
            VaultOpenOptions {
                counter_anchor_path: Some(anchor_path.clone()),
                accept_missing_anchor: true,
            },
        )
        .unwrap();
        assert!(anchor_path.exists());
        assert!(recovered.verify_audit().valid);

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&anchor_dir);
    }

    #[test] // Shaka B5: rotating signing keys (even multiple times!) keeps audit chain & checkpoint valid!
    fn b5_rotating_signing_keys_keeps_audit_valid() {
        let dir = tmp_dir("b5");
        let (anchor_dir, anchor_path) = tmp_anchor("b5");
        let (mut v, pass1) =
            UnlockedVault::init_generated(&dir, None, false, Some(anchor_path.clone())).unwrap();
        v.set("a", "k", "some_secret_value", Some("a.internal"), "token", None)
            .unwrap();

        // First signing-key + passphrase + KEM rotation (epoch 1 -> 2)
        let (rep1, p2_opt) = v
            .rekey(RekeyPassphrase::Generate, None, KdfParams::floor(), true)
            .unwrap();
        let p2 = p2_opt.unwrap();
        assert!(rep1.rotated_signing_keys);
        assert!(rep1.rotated_passphrase);
        assert!(v.verify_audit().valid);

        // Write another entry under epoch 2 signing key, then rotate AGAIN (epoch 2 -> 3)!
        v.set("a", "k2", "second_secret_value", Some("a.internal"), "token", None)
            .unwrap();
        let (rep2, p3_opt) = v
            .rekey(RekeyPassphrase::Generate, None, KdfParams::floor(), true)
            .unwrap();
        let p3 = p3_opt.unwrap();
        assert_eq!(rep2.epoch, 3);
        drop(v);

        // Old passphrase MUST fail; new passphrase opens and verifies full 2-rotation audit chain!
        assert!(UnlockedVault::open_with_options(&dir, &pass1, None, opts_for(&anchor_path)).is_err());
        assert!(UnlockedVault::open_with_options(&dir, &p2, None, opts_for(&anchor_path)).is_err());
        let reopened =
            UnlockedVault::open_with_options(&dir, &p3, None, opts_for(&anchor_path)).unwrap();
        let audit_rep = reopened.verify_audit();
        assert!(audit_rep.valid, "multi-rotation audit failed: {audit_rep:#?}");
        assert_eq!(audit_rep.key_rotations, 2);
        let cp = reopened.checkpoint_audit().unwrap();
        audit::verify_checkpoint(&cp, reopened.signing_public_keys()).unwrap();

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&anchor_dir);
    }

    #[test] // B5 + B3: KeepCurrent refuses wrong passphrase and refuses stripping a bound device factor!
    fn b5_keep_current_verifies_passphrase_and_preserves_device_factor() {
        let dir = tmp_dir("b5-keep");
        let (anchor_dir, anchor_path) = tmp_anchor("b5-keep");
        let dev = [0x44u8; 32];
        let user_pass = "my-device-bound-passphrase";
        let mut v = UnlockedVault::init_with_user_passphrase(
            &dir,
            user_pass,
            Some(&dev),
            false,
            Some(anchor_path.clone()),
        )
        .unwrap();

        // Trying to sneak a different weak passphrase into KeepCurrent MUST fail!
        assert!(v
            .rekey(
                RekeyPassphrase::KeepCurrent {
                    current_passphrase: "hunter2",
                    current_device_factor: Some(&dev),
                },
                Some(&dev),
                KdfParams::floor(),
                true,
            )
            .is_err());

        // Trying to strip device factor while keeping user passphrase MUST fail!
        assert!(v
            .rekey(
                RekeyPassphrase::KeepCurrent {
                    current_passphrase: user_pass,
                    current_device_factor: Some(&dev),
                },
                None,
                KdfParams::floor(),
                true,
            )
            .is_err());

        // Legitimate KeepCurrent preserving device factor succeeds!
        let (rep, out) = v
            .rekey(
                RekeyPassphrase::KeepCurrent {
                    current_passphrase: user_pass,
                    current_device_factor: Some(&dev),
                },
                Some(&dev),
                KdfParams::floor(),
                true,
            )
            .unwrap();
        assert!(out.is_none());
        assert!(!rep.rotated_passphrase);
        assert!(rep.rotated_signing_keys);
        assert!(v.verify_audit().valid);

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&anchor_dir);
    }

    #[test] // N1: Oversized component / recipient lists fail cleanly with Err instead of panicking!
    fn n1_oversized_untrusted_file_fails_cleanly_without_panic() {
        let dir = tmp_dir("n1");
        let (anchor_dir, anchor_path) = tmp_anchor("n1");
        let (v, _pass) =
            UnlockedVault::init_generated(&dir, None, false, Some(anchor_path)).unwrap();
        let mut bad = v.file.clone();
        while bad.recipients[0].components.len() <= MAX_KEM_COMPONENTS {
            bad.recipients[0].components.push(crate::crypto::KemComponent {
                alg: "dummy".into(),
                bytes_b64: "AAAA".into(),
            });
        }
        assert!(matches!(
            verify_vault_file_integrity(&bad, None),
            Err(VaultError::Format(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&anchor_dir);
    }

    #[test] // B5 tamper check: truncating receipts.jsonl to hide a signing rotation MUST fail verify_audit!
    fn b5_truncating_audit_log_before_rotation_fails_verification() {
        let dir = tmp_dir("b5-trunc");
        let (anchor_dir, anchor_path) = tmp_anchor("b5-trunc");
        let (mut v, _pass) =
            UnlockedVault::init_generated(&dir, None, false, Some(anchor_path)).unwrap();
        let pre_rotate_log = std::fs::read_to_string(UnlockedVault::receipts_path(&dir)).unwrap();
        v.rekey(RekeyPassphrase::Generate, None, KdfParams::floor(), true)
            .unwrap();
        assert!(v.verify_audit().valid);
        // Truncate audit log back to before rotation: active_pks != current_pks -> MUST FAIL!
        std::fs::write(UnlockedVault::receipts_path(&dir), pre_rotate_log).unwrap();
        assert!(!v.verify_audit().valid);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&anchor_dir);
    }

    #[cfg(unix)]
    #[test] // N3: Atomic 0600 permissions replace stale 0644 files and NEVER write through a symlink target!
    fn n3_write_private_atomic_enforces_0600_and_replaces_symlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = tmp_dir("n3");
        ensure_private_dir(&dir).unwrap();

        // 1. Stale 0644 file MUST be replaced with a fresh 0600 inode!
        let target = dir.join("secret.dat");
        std::fs::write(&target, b"old-world-readable").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_private_atomic(&target, b"fresh-private").unwrap();
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(std::fs::read(&target).unwrap(), b"fresh-private");

        // 2. Pre-existing symlink MUST NOT be followed into victim file!
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"untouched").unwrap();
        let link = dir.join("link.dat");
        symlink(&victim, &link).unwrap();
        write_private_atomic(&link, b"replaced-link").unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"untouched");
        assert_eq!(std::fs::read(&link).unwrap(), b"replaced-link");
        let link_mode = std::fs::symlink_metadata(&link).unwrap().permissions().mode() & 0o777;
        assert_eq!(link_mode, 0o600);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test] // S2: Tampered manifest with extreme Argon2id params fails instantaneously (<50ms) BEFORE Argon2 runs!
    fn s2_tampered_manifest_with_extreme_kdf_fails_instantaneously_before_argon2() {
        use std::time::{Duration, Instant};
        let dir = tmp_dir("s2");
        let (anchor_dir, anchor_path) = tmp_anchor("s2");
        let (v, pass) =
            UnlockedVault::init_generated(&dir, None, false, Some(anchor_path.clone())).unwrap();
        let orig = v.file.clone();
        drop(v);

        let vpath = UnlockedVault::vault_path(&dir);
        let (apk, ask) = generate_pqc_signing_keypairs().unwrap();

        let cases = [
            ("memory_kib=u32::MAX", KdfParams { memory_kib: u32::MAX, ..KdfParams::floor() }),
            ("iterations=1_000_000", KdfParams { iterations: 1_000_000, ..KdfParams::floor() }),
            ("parallelism=1_000_000", KdfParams { parallelism: 1_000_000, ..KdfParams::floor() }),
        ];

        for (label, bad_kdf) in cases {
            let mut tampered = orig.clone();
            tampered.kdf = bad_kdf;
            // Even if an attacker swaps signing_pks and re-signs the manifest validly, S2 MUST reject
            // BEFORE Argon2id ever executes!
            tampered.signing_pks = apk.clone();
            tampered.manifest_sig =
                sign_dual_pqc(&ask, SigDomain::Manifest, &manifest_signing_bytes(&tampered)).unwrap();
            std::fs::write(&vpath, serde_json::to_vec_pretty(&tampered).unwrap()).unwrap();

            let t0 = Instant::now();
            let res = UnlockedVault::open_with_options(&dir, &pass, None, opts_for(&anchor_path));
            let elapsed = t0.elapsed();
            assert!(
                matches!(res, Err(VaultError::Crypto(CryptoError::Kdf(_)))),
                "S2 case `{label}` expected CryptoError::Kdf, got err={:?}",
                res.err()
            );
            assert!(
                elapsed < Duration::from_millis(50),
                "S2 case `{label}` took {elapsed:?}, expected instantaneous (<50ms) rejection before Argon2"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&anchor_dir);
    }

    #[test] // S3: Crash right after manifest write (staged rotation WAL present) recovers cleanly!
    fn s3_crash_after_manifest_write_with_staged_rotation_recovers_cleanly() {
        let dir = tmp_dir("s3-after");
        let (anchor_dir, anchor_path) = tmp_anchor("s3-after");
        let (mut v, _pass1) =
            UnlockedVault::init_generated(&dir, None, false, Some(anchor_path.clone())).unwrap();
        v.set("app", "key", "secret_value_one", Some("app.internal"), "token", None)
            .unwrap();

        let receipts_path = UnlockedVault::receipts_path(&dir);
        let pending_path = audit::pending_rotation_path(&receipts_path);
        let pre_rekey_receipts = std::fs::read_to_string(&receipts_path).unwrap();
        let genesis_pks = v.genesis_signing_public_keys().clone();

        // Execute real rekey (K1 -> K2), then capture the signed `vault.signing.rotate` receipt.
        let (_rep, pass2_opt) = v
            .rekey(RekeyPassphrase::Generate, None, KdfParams::floor(), true)
            .unwrap();
        let pass2 = pass2_opt.unwrap();
        let k2_pks = v.signing_public_keys().clone();
        assert!(!pending_path.exists(), "clean rekey must unlink pending staging file");

        let full_receipts = std::fs::read_to_string(&receipts_path).unwrap();
        let rotate_line = full_receipts
            .lines()
            .find(|l| l.contains(audit::EVENT_SIGNING_ROTATE))
            .expect("rekey must have emitted vault.signing.rotate")
            .to_string();
        drop(v);

        // SIMULATE CRASH RIGHT AFTER `commit_manifest()` AND BEFORE `finalize_staged_rotation()`:
        // - `vault.pq.json` on disk already has K2 (and no longer has K1 private key!)
        // - `receipts.jsonl` only has pre-rekey lines (signed by K1)
        // - `receipts.jsonl.rotate.pending` holds the staged rotation receipt signed by K1
        std::fs::write(&receipts_path, &pre_rekey_receipts).unwrap();
        write_private_atomic(&pending_path, rotate_line.as_bytes()).unwrap();

        // 1. Even BEFORE `open`, `verify_chain` verifies the staged rotation seamlessly!
        let pre_open_verify = audit::verify_chain(&receipts_path, &genesis_pks, &k2_pks);
        assert!(
            pre_open_verify.valid,
            "verify_chain should verify staged rotation before open: {pre_open_verify:#?}"
        );
        assert_eq!(pre_open_verify.key_rotations, 1);

        // 2. Opening the vault automatically recovers `receipts.jsonl` and deletes the staging file!
        let mut reopened =
            UnlockedVault::open_with_options(&dir, &pass2, None, opts_for(&anchor_path)).unwrap();
        assert!(
            !pending_path.exists(),
            "open_with_options must finalize and remove staged rotation WAL"
        );
        let rep_after_open = reopened.verify_audit();
        assert!(rep_after_open.valid, "recovered audit chain invalid: {rep_after_open:#?}");
        assert_eq!(rep_after_open.key_rotations, 1);

        // 3. Subsequent mutations signed by K2 chain cleanly onto the recovered rotation receipt!
        reopened
            .set("app", "key2", "secret_value_two", Some("app.internal"), "token", None)
            .unwrap();
        let rep_after_set = reopened.verify_audit();
        assert!(rep_after_set.valid, "post-recovery append broke chain: {rep_after_set:#?}");
        assert_eq!(rep_after_set.key_rotations, 1);
        let cp = reopened.checkpoint_audit().unwrap();
        audit::verify_checkpoint(&cp, reopened.signing_public_keys()).unwrap();

        // 4. SIMULATE CRASH AFTER APPEND TO `receipts.jsonl` AND BEFORE UNLINKING PENDING FILE:
        //    Verify idempotent recovery without duplicating the rotation line!
        let lines_before = std::fs::read_to_string(&receipts_path).unwrap().lines().count();
        write_private_atomic(&pending_path, rotate_line.as_bytes()).unwrap();
        drop(reopened);
        let reopened2 =
            UnlockedVault::open_with_options(&dir, &pass2, None, opts_for(&anchor_path)).unwrap();
        assert!(!pending_path.exists());
        let lines_after = std::fs::read_to_string(&receipts_path).unwrap().lines().count();
        assert_eq!(lines_before, lines_after, "recovery must not duplicate an already-appended receipt");
        assert!(reopened2.verify_audit().valid);

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&anchor_dir);
    }

    #[test] // S3: Crash BEFORE manifest write (staged rotation WAL present, manifest still on K1) discards stale WAL!
    fn s3_crash_before_manifest_write_discards_uncommitted_staged_rotation() {
        let dir = tmp_dir("s3-before");
        let (anchor_dir, anchor_path) = tmp_anchor("s3-before");
        let (mut v, pass1) =
            UnlockedVault::init_generated(&dir, None, false, Some(anchor_path.clone())).unwrap();
        v.set("app", "key", "secret_value_one", Some("app.internal"), "token", None)
            .unwrap();

        let receipts_path = UnlockedVault::receipts_path(&dir);
        let pending_path = audit::pending_rotation_path(&receipts_path);
        let k1_pks = v.signing_public_keys().clone();

        // SIMULATE CRASH AFTER `stage_signing_rotation()` AND BEFORE `commit_manifest()`:
        let (aborted_k2_pks, _aborted_k2_sks) = generate_pqc_signing_keypairs().unwrap();
        audit::stage_signing_rotation(&receipts_path, &v.signing_sk, v.vault_id(), &aborted_k2_pks)
            .unwrap();
        assert!(pending_path.exists());
        drop(v);

        // 1. Before open, `verify_chain` still validates cleanly against K1 (uncommitted WAL ignored)!
        let pre_open_verify = audit::verify_chain(&receipts_path, &k1_pks, &k1_pks);
        assert!(pre_open_verify.valid, "uncommitted WAL broke verify_chain: {pre_open_verify:#?}");
        assert_eq!(pre_open_verify.key_rotations, 0);

        // 2. Opening with pass1 discards the stale uncommitted WAL cleanly!
        let mut reopened =
            UnlockedVault::open_with_options(&dir, &pass1, None, opts_for(&anchor_path)).unwrap();
        assert!(!pending_path.exists(), "open must discard stale uncommitted staged rotation");
        assert!(reopened.verify_audit().valid);
        assert_eq!(reopened.verify_audit().key_rotations, 0);

        // 3. Subsequent writes and a real rekey succeed with an unbroken chain!
        reopened
            .set("app", "key2", "secret_value_two", Some("app.internal"), "token", None)
            .unwrap();
        let (_rep, _p2) = reopened
            .rekey(RekeyPassphrase::Generate, None, KdfParams::floor(), true)
            .unwrap();
        let final_rep = reopened.verify_audit();
        assert!(final_rep.valid, "subsequent rekey audit invalid: {final_rep:#?}");
        assert_eq!(final_rep.key_rotations, 1);

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&anchor_dir);
    }

    #[test] // S3 adversarial: forged staged rotation receipt signed by attacker key MUST fail closed!
    fn s3_forged_staged_rotation_receipt_fails_closed() {
        let dir = tmp_dir("s3-forged");
        let (anchor_dir, anchor_path) = tmp_anchor("s3-forged");
        let (mut v, _pass1) =
            UnlockedVault::init_generated(&dir, None, false, Some(anchor_path.clone())).unwrap();
        let receipts_path = UnlockedVault::receipts_path(&dir);
        let pending_path = audit::pending_rotation_path(&receipts_path);
        let pre_rekey_receipts = std::fs::read_to_string(&receipts_path).unwrap();
        let genesis_pks = v.genesis_signing_public_keys().clone();
        let vault_id = v.vault_id().to_string();

        let (_rep, pass2_opt) = v
            .rekey(RekeyPassphrase::Generate, None, KdfParams::floor(), true)
            .unwrap();
        let pass2 = pass2_opt.unwrap();
        let k2_pks = v.signing_public_keys().clone();
        drop(v);

        // Truncate receipts back to K1 and plant a FORGED staged rotation signed by an attacker key!
        std::fs::write(&receipts_path, &pre_rekey_receipts).unwrap();
        let (_atk_pks, atk_sks) = generate_pqc_signing_keypairs().unwrap();
        audit::stage_signing_rotation(&receipts_path, &atk_sks, &vault_id, &k2_pks).unwrap();

        assert!(!audit::verify_chain(&receipts_path, &genesis_pks, &k2_pks).valid);
        assert!(audit::recover_pending_rotation(&receipts_path, &genesis_pks, &k2_pks).is_err());

        let reopened =
            UnlockedVault::open_with_options(&dir, &pass2, None, opts_for(&anchor_path)).unwrap();
        assert!(
            !reopened.verify_audit().valid,
            "forged staged rotation MUST NOT be accepted"
        );
        assert_eq!(
            std::fs::read_to_string(&receipts_path).unwrap(),
            pre_rekey_receipts,
            "forged staged rotation MUST NOT mutate receipts.jsonl"
        );
        assert!(pending_path.exists());

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&anchor_dir);
    }

    #[test] // S4: Default external anchor & box-state resolvers fail closed when XDG_STATE_HOME & HOME are unset!
    fn s4_default_anchor_and_box_state_fail_closed_without_env_vars() {
        let vid = "avq_0123456789abcdef01234567";

        // Neither XDG_STATE_HOME nor HOME set -> MUST fail closed (NO temp_dir fallback!)
        let err = UnlockedVault::resolve_default_counter_anchor_path(vid, None, None)
            .expect_err("must fail closed when XDG_STATE_HOME and HOME are unset");
        let msg = err.to_string();
        assert!(msg.contains("--anchor-file"), "error must be actionable: {msg}");
        assert!(msg.contains("XDG_STATE_HOME") && msg.contains("HOME"), "error must mention env vars: {msg}");

        // Blank/whitespace env vars also fail closed!
        assert!(UnlockedVault::resolve_default_counter_anchor_path(vid, Some("   "), Some("")).is_err());

        // Box state resolver also fails closed without env vars!
        let box_err = UnlockedVault::resolve_default_box_state_path(vid, None, None)
            .expect_err("box state resolver must fail closed without env vars");
        assert!(box_err.to_string().contains("--box-state-file"));

        // Explicit XDG_STATE_HOME takes precedence over HOME
        let p_xdg = UnlockedVault::resolve_default_counter_anchor_path(
            vid,
            Some("/var/lib/alex-state"),
            Some("/home/alice"),
        )
        .unwrap();
        assert_eq!(
            p_xdg,
            PathBuf::from(format!("/var/lib/alex-state/alex-vault-anchors/{vid}.counter"))
        );

        // Falls back to HOME/.local/state when XDG_STATE_HOME is unset
        let p_home =
            UnlockedVault::resolve_default_counter_anchor_path(vid, None, Some("/home/alice"))
                .unwrap();
        assert_eq!(
            p_home,
            PathBuf::from(format!("/home/alice/.local/state/alex-vault-anchors/{vid}.counter"))
        );
    }

    #[test] // S5: Device-key placement guard rejects equal, direct child, nested subdir, and symlinks into vault dir!
    fn s5_device_key_placement_guard_rejects_vault_dir_nested_and_symlinks() {
        let base = tmp_dir("s5");
        let vault_dir = base.join("vault");
        let outside_dir = base.join("outside");
        ensure_private_dir(&vault_dir).unwrap();
        ensure_private_dir(&outside_dir).unwrap();

        let key_bytes = [0xABu8; 32];

        // 1. Equal to vault_dir -> rejected
        assert!(ensure_path_outside_vault_dir(&vault_dir, &vault_dir, "device key").is_err());
        assert!(load_device_key_file(&vault_dir, &vault_dir).is_err());

        // 2. Direct child inside vault_dir -> rejected
        let direct_child = vault_dir.join("device.key");
        std::fs::write(&direct_child, key_bytes).unwrap();
        assert!(load_device_key_file(&vault_dir, &direct_child).is_err());

        // 3. Nested subdir inside vault_dir (existing AND non-existent) -> rejected
        let nested_dir = vault_dir.join("a").join("b");
        std::fs::create_dir_all(&nested_dir).unwrap();
        let nested_key = nested_dir.join("device.key");
        std::fs::write(&nested_key, key_bytes).unwrap();
        assert!(load_device_key_file(&vault_dir, &nested_key).is_err());
        assert!(ensure_path_outside_vault_dir(
            &vault_dir,
            &vault_dir.join("uncreated").join("deep").join("device.key"),
            "device key"
        )
        .is_err());

        // 4. Lexical `..` traversal into vault_dir -> rejected
        let traversal = outside_dir.join("..").join("vault").join("device.key");
        assert!(load_device_key_file(&vault_dir, &traversal).is_err());

        // 5. Symlinks pointing into vault_dir (dir symlink, dir symlink + uncreated subdir, file symlink, dangling file symlink) -> ALL rejected!
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let dir_link = outside_dir.join("link_to_vault");
            symlink(&vault_dir, &dir_link).unwrap();
            assert!(load_device_key_file(&vault_dir, &dir_link.join("device.key")).is_err());
            assert!(ensure_path_outside_vault_dir(
                &vault_dir,
                &dir_link.join("not_yet_created").join("device.key"),
                "device key"
            )
            .is_err());

            let file_link = outside_dir.join("link_to_key");
            symlink(&direct_child, &file_link).unwrap();
            assert!(load_device_key_file(&vault_dir, &file_link).is_err());

            let dangling_link = outside_dir.join("dangling_into_vault");
            symlink(vault_dir.join("future.key"), &dangling_link).unwrap();
            assert!(ensure_path_outside_vault_dir(&vault_dir, &dangling_link, "device key").is_err());
        }

        // 6. Legitimate paths OUTSIDE vault_dir (including sibling with shared prefix!) -> allowed!
        let outside_key = outside_dir.join("device.key");
        std::fs::write(&outside_key, key_bytes).unwrap();
        assert_eq!(load_device_key_file(&vault_dir, &outside_key).unwrap().as_slice(), &key_bytes);

        let prefix_sibling = base.join("vault-device.key");
        std::fs::write(&prefix_sibling, key_bytes).unwrap();
        assert_eq!(load_device_key_file(&vault_dir, &prefix_sibling).unwrap().as_slice(), &key_bytes);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test] // S6: Persistent per-vault_id box counter rejects replayed counter N snapshot even with stale TrustAnchor{min_counter: N}!
    fn s6_box_monotonic_counter_rejects_replayed_snapshot_despite_stale_trust_anchor() {
        let dir_a = tmp_dir("s6-a");
        let (anchor_dir_a, anchor_path_a) = tmp_anchor("s6-a");
        let dir_b = tmp_dir("s6-b");
        let (anchor_dir_b, anchor_path_b) = tmp_anchor("s6-b");
        let state_dir = tmp_dir("s6-state");
        let box_state_file = state_dir.join("box-counters.json");

        let (mut va, _pass_a) =
            UnlockedVault::init_generated(&dir_a, None, false, Some(anchor_path_a)).unwrap();
        va.set("alpha", "api_key", "secret_at_counter_N", Some("alpha.internal"), "api_key", None)
            .unwrap();
        let (box_pk, box_sk) = generate_hybrid_kem_keypair("arca-box-s6", 1, vec![]).unwrap();
        va.add_recipient(box_pk.clone(), vec!["alpha".into()]).unwrap();

        // Snapshot at counter N and stale TrustAnchor{min_counter: N}
        let counter_n = va.counter();
        let stale_anchor = va.trust_anchor();
        assert_eq!(stale_anchor.min_counter, counter_n);
        let snap_n: VaultFile =
            serde_json::from_str(&std::fs::read_to_string(UnlockedVault::vault_path(&dir_a)).unwrap())
                .unwrap();

        // Advance vault to counter N + 1 (same signing keys, updated secret)
        va.set("alpha", "api_key", "secret_at_counter_N_plus_1", Some("alpha.internal"), "api_key", None)
            .unwrap();
        let counter_n1 = va.counter();
        assert_eq!(counter_n1, counter_n + 1);
        let snap_n1: VaultFile =
            serde_json::from_str(&std::fs::read_to_string(UnlockedVault::vault_path(&dir_a)).unwrap())
                .unwrap();

        // 1. Box observes counter N + 1 using the OLDER TrustAnchor{min_counter: N} -> succeeds & latches N + 1!
        let pt_n1 = UnlockedVault::decrypt_as_recipient_with_options(
            &snap_n1,
            "vault:alpha/api_key",
            &box_pk,
            &box_sk,
            &stale_anchor,
            BoxDecryptOptions {
                state_file: Some(box_state_file.clone()),
                vault_dir: Some(dir_a.clone()),
            },
        )
        .unwrap();
        assert_eq!(pt_n1.as_str(), "secret_at_counter_N_plus_1");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&box_state_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "box state file must be persisted mode 0600");
        }
        let persisted = read_box_counter_state(&box_state_file).unwrap();
        assert_eq!(persisted.counters.get(va.vault_id()).copied(), Some(counter_n1));

        // 2. Replaying snapshot at counter N with the SAME stale TrustAnchor{min_counter: N} MUST FAIL CLOSED!
        let replay = UnlockedVault::decrypt_as_recipient_with_options(
            &snap_n,
            "vault:alpha/api_key",
            &box_pk,
            &box_sk,
            &stale_anchor,
            BoxDecryptOptions {
                state_file: Some(box_state_file.clone()),
                vault_dir: Some(dir_a.clone()),
            },
        );
        assert!(
            matches!(
                replay,
                Err(VaultError::RollbackDetected {
                    file_counter,
                    anchored_counter,
                }) if file_counter == counter_n && anchored_counter == counter_n1
            ),
            "S6 CRITICAL: box observing N+1 must reject replayed counter N snapshot even with stale TrustAnchor(N), got {replay:?}"
        );

        // 3. Re-reading current counter N + 1 still succeeds!
        let pt_again = UnlockedVault::decrypt_as_recipient_with_options(
            &snap_n1,
            "vault:alpha/api_key",
            &box_pk,
            &box_sk,
            &stale_anchor,
            BoxDecryptOptions::with_state_file(&box_state_file),
        )
        .unwrap();
        assert_eq!(pt_again.as_str(), "secret_at_counter_N_plus_1");

        // 4. Per-vault_id isolation: a second vault at a lower counter sharing the SAME state file works independently!
        let (mut vb, _pass_b) =
            UnlockedVault::init_generated(&dir_b, None, false, Some(anchor_path_b)).unwrap();
        vb.add_recipient(box_pk.clone(), vec!["alpha".into()]).unwrap();
        vb.set("alpha", "api_key", "vault_b_secret", Some("b.internal"), "api_key", None)
            .unwrap();
        assert!(vb.counter() < counter_n1 || vb.vault_id() != va.vault_id());
        let anchor_b = vb.trust_anchor();
        let snap_b: VaultFile =
            serde_json::from_str(&std::fs::read_to_string(UnlockedVault::vault_path(&dir_b)).unwrap())
                .unwrap();
        let pt_b = UnlockedVault::decrypt_as_recipient_with_options(
            &snap_b,
            "vault:alpha/api_key",
            &box_pk,
            &box_sk,
            &anchor_b,
            BoxDecryptOptions::with_state_file(&box_state_file),
        )
        .unwrap();
        assert_eq!(pt_b.as_str(), "vault_b_secret");

        // 5. Box state file inside vault_dir MUST be rejected!
        assert!(matches!(
            UnlockedVault::decrypt_as_recipient_with_options(
                &snap_n1,
                "vault:alpha/api_key",
                &box_pk,
                &box_sk,
                &stale_anchor,
                BoxDecryptOptions {
                    state_file: Some(dir_a.join("box-state.json")),
                    vault_dir: Some(dir_a.clone()),
                },
            ),
            Err(VaultError::InvalidRef(_))
        ));

        // 6. Corrupted box state file MUST fail closed!
        std::fs::write(&box_state_file, b"{corrupted json").unwrap();
        assert!(matches!(
            UnlockedVault::decrypt_as_recipient_with_options(
                &snap_n1,
                "vault:alpha/api_key",
                &box_pk,
                &box_sk,
                &stale_anchor,
                BoxDecryptOptions::with_state_file(&box_state_file),
            ),
            Err(VaultError::Format(_))
        ));

        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&anchor_dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
        let _ = std::fs::remove_dir_all(&anchor_dir_b);
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[test] // S7: generate_device_key_file writes 32 OsRng bytes atomically (0600), refuses overwrite & vault-dir placement!
    fn s7_generate_device_key_file_enforces_0600_32_bytes_no_overwrite_and_vault_dir_guard() {
        let base = tmp_dir("s7");
        let vault_dir = base.join("vault");
        let out_dir = base.join("keys");
        ensure_private_dir(&vault_dir).unwrap();

        // 1. Rejects placement inside vault_dir (direct child, nested, symlink)
        assert!(generate_device_key_file(&vault_dir.join("dev.key"), Some(&vault_dir), false).is_err());
        assert!(
            generate_device_key_file(&vault_dir.join("sub").join("dev.key"), Some(&vault_dir), false)
                .is_err()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            ensure_private_dir(&out_dir).unwrap();
            let link_in = out_dir.join("link_to_vault");
            symlink(&vault_dir, &link_in).unwrap();
            assert!(
                generate_device_key_file(&link_in.join("dev.key"), Some(&vault_dir), false).is_err()
            );
        }

        // 2. Generates 32-byte mode-0600 key outside vault_dir
        let key_path = out_dir.join("device.key");
        generate_device_key_file(&key_path, Some(&vault_dir), false).unwrap();
        let bytes1 = load_device_key_file(&vault_dir, &key_path).unwrap();
        assert_eq!(bytes1.len(), 32);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // 3. Refuses overwrite unless force == true, leaving bytes untouched!
        assert!(matches!(
            generate_device_key_file(&key_path, Some(&vault_dir), false),
            Err(VaultError::AlreadyExists(_))
        ));
        assert_eq!(std::fs::read(&key_path).unwrap(), bytes1.as_slice());

        // 4. Overwrites cleanly when force == true with fresh 32 bytes & mode 0600
        generate_device_key_file(&key_path, Some(&vault_dir), true).unwrap();
        let bytes2 = load_device_key_file(&vault_dir, &key_path).unwrap();
        assert_eq!(bytes2.len(), 32);
        assert_ne!(bytes1.as_slice(), bytes2.as_slice());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}
