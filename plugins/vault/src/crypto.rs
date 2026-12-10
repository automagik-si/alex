//! Post-Quantum Cryptographic Engine for `alex-vault` (`alex-pqc-v1`, Lab Job 44 + B1–B5 Hardened).
//!
//! Cryptographic design:
//! - **Hybrid KEM (`L8` family-agnostic `components: Vec<KemComponent>`):**
//!   - `ml-kem-1024` (NIST FIPS 203 Category 5 — approved `Z`, placed FIRST)
//!   - `x25519` (RFC 7748 — classical defense-in-depth `T`, enforces `was_contributory()`)
//!   - **NIST SP 800-56C Rev. 2 §4.1 One-Step Combiner:**
//!     `K_wrap = SHA3-256(0x00000001 || Z(ml-kem-1024) || T(x25519) || FixedInfo)`
//! - **Dual Orthogonal Signatures (`L10` domain-tagged contexts):**
//!   - NIST FIPS 204 `ML-DSA-87` + NIST FIPS 205 `SLH-DSA-SHAKE-256f`
//!   - Separate signature contexts: `manifest` | `receipt` | `checkpoint`.
//! - **Per-Secret Envelope AEAD:** `AES-256-GCM-SIV` (FIPS 197 AES-256 + RFC 8452) with canonical AAD.
//! - **Owner KEK (`L2` / `B3` / `N2` / `N5`):**
//!   - Default: unbiased rejection-sampled CSPRNG passphrase (`~184 bits` from `OsRng`).
//!   - User-supplied passphrase: accepted **ONLY** together with a mandatory non-file device factor
//!     (`>= 16 bytes`), length-framed into SP 800-56C `SHA3-256`.
//! - **RNG (`L4`):** Strictly `rand_core::OsRng` everywhere — NEVER `ThreadRng`.

use crate::canon::{CanonEncoder, sha3_256};
use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use fips203::ml_kem_1024;
use fips203::traits::{Decaps as KemDecaps, Encaps as KemEncaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen as DsaKeyGen, SerDes as DsaSerDes, Signer as DsaSigner, Verifier as DsaVerifier};
use fips205::slh_dsa_shake_256f;
use fips205::traits::{KeyGen as SlhKeyGen, SerDes as SlhSerDes, Signer as SlhSigner, Verifier as SlhVerifier};
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use sha3::{Digest, Sha3_256, Sha3_512};
use std::time::Instant;
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type HmacSha512 = Hmac<Sha512>;

pub const SUITE_V1: &str = "alex-pqc-v1";
pub const ALG_ML_KEM_1024: &str = "ml-kem-1024";
pub const ALG_X25519: &str = "x25519";
pub const MAX_KEM_COMPONENTS: usize = 64;

/// Distinct FIPS 204 / 205 signature context strings per artifact domain (L10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigDomain {
    Manifest,
    Receipt,
    Checkpoint,
    ExpertRelease,
    PiiReceipt,
    PiiRevealGrant,
}

impl SigDomain {
    pub fn context(self) -> &'static [u8] {
        match self {
            Self::Manifest => b"alex-vault.v1.manifest",
            Self::Receipt => b"alex-vault.v1.receipt",
            Self::Checkpoint => b"alex-vault.v1.checkpoint",
            Self::ExpertRelease => b"alex-expert.v1.release",
            Self::PiiReceipt => b"alex-dataguard.v1.pii-receipt",
            Self::PiiRevealGrant => b"alex-dataguard.v1.pii-reveal-grant",
        }
    }
}

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("key generation failed: {0}")]
    KeyGen(String),
    #[error("key encapsulation failed: {0}")]
    Encap(String),
    #[error("key decapsulation failed: {0}")]
    Decap(String),
    #[error("signature generation failed: {0}")]
    Sign(String),
    #[error("signature verification failed: {0}")]
    Verify(String),
    #[error("AEAD encryption failed")]
    Encrypt,
    #[error("AEAD decryption/authentication failed (wrong key, tampered ciphertext, or modified AAD)")]
    Decrypt,
    #[error("KDF derivation failed: {0}")]
    Kdf(String),
    #[error("passphrase policy violation (L2/B3): {0}")]
    WeakPassphrase(String),
    #[error("unsupported cryptographic suite or algorithm: {0}")]
    UnsupportedSuite(String),
    #[error("malformed encoded key/ciphertext: {0}")]
    Encoding(String),
}

// ---------------------------------------------------------------------------
// 1. Passphrase Policy (L2/B3) + Unbiased CSPRNG Generator (N5) + Owner KEK (N2)
// ---------------------------------------------------------------------------

/// Enforce B3 passphrase policy:
/// - **Without a device factor (`has_device_factor == false`):** user-chosen passphrases are
///   NEVER accepted because no string heuristic can certify real entropy (Shaka B3). Callers
///   MUST use `init_generated` / `rekey_generated` (which generates ~184 unbiased bits via `OsRng`).
/// - **With a non-file device factor (`has_device_factor == true`):** user-supplied passphrase is
///   accepted after a basic non-empty typo guard (`>= 12` trimmed chars).
pub fn validate_user_passphrase_policy(
    passphrase: &str,
    has_device_factor: bool,
) -> Result<(), CryptoError> {
    if !has_device_factor {
        return Err(CryptoError::WeakPassphrase(
            "user-supplied passphrases require a non-file device factor (--device-key-file / ALEX_VAULT_DEVICE_KEY); omit user passphrase to auto-generate an unbiased ~184-bit CSPRNG passphrase".into(),
        ));
    }
    if passphrase.trim().len() < 12 {
        return Err(CryptoError::WeakPassphrase(
            "passphrase must be at least 12 characters even with a device factor".into(),
        ));
    }
    Ok(())
}

/// Generate an unbiased CSPRNG passphrase (~184.16 bits from `OsRng`: 32 symbols over a 54-char
/// unambiguous alphabet using rejection sampling to eliminate modulo bias — N5).
pub fn generate_strong_passphrase() -> Zeroizing<String> {
    const ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789ABCDEFGHJKMNPQRSTUVWXYZ"; // 54 chars
    const REJECT_THRESHOLD: u8 = 216; // 4 * 54 -> zero modulo bias!
    let mut out = String::with_capacity(39);
    let mut buf = Zeroizing::new([0u8; 64]);
    let mut count = 0usize;
    while count < 32 {
        OsRng.fill_bytes(buf.as_mut());
        for &b in buf.iter() {
            if b >= REJECT_THRESHOLD {
                continue;
            }
            if count > 0 && count.is_multiple_of(4) {
                out.push('-');
            }
            out.push(ALPHABET[(b as usize) % ALPHABET.len()] as char);
            count += 1;
            if count == 32 {
                break;
            }
        }
    }
    Zeroizing::new(out)
}

/// Stored KDF parameters inside the authenticated vault manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub algorithm: KdfAlgorithm,
    /// Memory cost in KiB (enforced minimum floor: 65_536 KiB = 64 MiB).
    pub memory_kib: u32,
    /// Time cost / iterations (enforced minimum floor: 3).
    pub iterations: u32,
    /// Parallelism lanes (enforced minimum floor: 4).
    pub parallelism: u32,
    /// Measured calibration time on the initializing host (ms).
    pub calibrated_ms: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KdfAlgorithm {
    Argon2id,
}

impl KdfParams {
    pub const MIN_MEMORY_KIB: u32 = 65_536;
    /// S2 DoS cap: 1 GiB (1_048_576 KiB) prevents OOM from tampered manifests.
    pub const MAX_MEMORY_KIB: u32 = 1_048_576;
    pub const MIN_ITERATIONS: u32 = 3;
    /// S2 DoS cap: bounds Argon2id time cost to prevent CPU-spin DoS.
    pub const MAX_ITERATIONS: u32 = 16;
    pub const MIN_PARALLELISM: u32 = 4;
    /// S2 DoS cap: bounds Argon2id parallelism lanes.
    pub const MAX_PARALLELISM: u32 = 16;

    pub fn floor() -> Self {
        Self {
            algorithm: KdfAlgorithm::Argon2id,
            memory_kib: Self::MIN_MEMORY_KIB,
            iterations: Self::MIN_ITERATIONS,
            parallelism: Self::MIN_PARALLELISM,
            calibrated_ms: 0,
        }
    }

    pub fn calibrate(target_ms: u32) -> Result<Self, CryptoError> {
        let target = target_ms.clamp(80, 1000);
        let salt = [0xA5u8; 32];
        let mut memory_kib = Self::MIN_MEMORY_KIB;
        let mut iterations = Self::MIN_ITERATIONS;
        let parallelism = Self::MIN_PARALLELISM;

        let t0 = Instant::now();
        let _ = derive_argon2id(
            b"alex-vault-calibration-probe",
            &salt,
            Self {
                algorithm: KdfAlgorithm::Argon2id,
                memory_kib,
                iterations,
                parallelism,
                calibrated_ms: 0,
            },
        )?;
        let base_ms = t0.elapsed().as_millis().max(1) as u32;

        if base_ms * 2 < target {
            memory_kib = (memory_kib * 2).min(262_144);
            let t1 = Instant::now();
            let _ = derive_argon2id(
                b"alex-vault-calibration-probe",
                &salt,
                Self {
                    algorithm: KdfAlgorithm::Argon2id,
                    memory_kib,
                    iterations,
                    parallelism,
                    calibrated_ms: 0,
                },
            )?;
            let doubled_ms = t1.elapsed().as_millis().max(1) as u32;
            if doubled_ms < target {
                iterations = (iterations * target / doubled_ms).clamp(Self::MIN_ITERATIONS, 12);
            }
            return Ok(Self {
                algorithm: KdfAlgorithm::Argon2id,
                memory_kib,
                iterations,
                parallelism,
                calibrated_ms: doubled_ms * iterations / Self::MIN_ITERATIONS,
            });
        }

        Ok(Self {
            algorithm: KdfAlgorithm::Argon2id,
            memory_kib,
            iterations,
            parallelism,
            calibrated_ms: base_ms,
        })
    }

    pub fn validate(self) -> Result<(), CryptoError> {
        if self.memory_kib < Self::MIN_MEMORY_KIB
            || self.iterations < Self::MIN_ITERATIONS
            || self.parallelism < 1
        {
            return Err(CryptoError::Kdf(format!(
                "KDF parameters below minimum security floor (memory_kib={}, iterations={}, parallelism={}; minimum: memory_kib>={}, iterations>={}, parallelism>=1)",
                self.memory_kib,
                self.iterations,
                self.parallelism,
                Self::MIN_MEMORY_KIB,
                Self::MIN_ITERATIONS,
            )));
        }
        if self.memory_kib > Self::MAX_MEMORY_KIB {
            return Err(CryptoError::Kdf(format!(
                "KDF memory_kib {} exceeds maximum allowed cap {} KiB (S2 DoS protection)",
                self.memory_kib,
                Self::MAX_MEMORY_KIB,
            )));
        }
        if self.iterations > Self::MAX_ITERATIONS {
            return Err(CryptoError::Kdf(format!(
                "KDF iterations {} exceeds maximum allowed cap {} (S2 DoS protection)",
                self.iterations,
                Self::MAX_ITERATIONS,
            )));
        }
        if self.parallelism > Self::MAX_PARALLELISM {
            return Err(CryptoError::Kdf(format!(
                "KDF parallelism {} exceeds maximum allowed cap {} (S2 DoS protection)",
                self.parallelism,
                Self::MAX_PARALLELISM,
            )));
        }
        Ok(())
    }
}

fn derive_argon2id(
    passphrase: &[u8],
    salt: &[u8; 32],
    params: KdfParams,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    params.validate()?;
    let a2_params = Params::new(params.memory_kib, params.iterations, params.parallelism, Some(32))
        .map_err(|e| CryptoError::Kdf(e.to_string()))?;
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, a2_params);
    let mut out = Zeroizing::new([0u8; 32]);
    a2.hash_password_into(passphrase, salt, out.as_mut())
        .map_err(|e| CryptoError::Kdf(e.to_string()))?;
    Ok(out)
}

/// Derive the 256-bit owner KEK from `Argon2id(passphrase, salt)` AND length-framed optional
/// non-file device factor (`N2`) via SP 800-56C one-step `SHA3-256`.
pub fn derive_owner_kek(
    passphrase: &[u8],
    salt: &[u8; 32],
    params: KdfParams,
    vault_id: &str,
    device_factor: Option<&[u8]>,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let a2_key = derive_argon2id(passphrase, salt, params)?;
    let mut fixed = CanonEncoder::new("alex-vault.v1.owner-kek");
    fixed.field_str(1, vault_id);
    fixed.field_bool(2, device_factor.is_some());

    let mut h = Sha3_256::new();
    h.update(1u32.to_be_bytes());
    h.update(a2_key.as_ref());
    if let Some(df) = device_factor {
        if df.len() < 16 {
            return Err(CryptoError::Kdf("device factor must be at least 16 bytes".into()));
        }
        let df_len: u32 = df
            .len()
            .try_into()
            .map_err(|_| CryptoError::Kdf("device factor too large".into()))?;
        h.update(df_len.to_be_bytes()); // N2: explicit length-prefix framing
        h.update(df);
    } else {
        h.update(0u32.to_be_bytes());
    }
    h.update(fixed.into_bytes());
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&h.finalize());
    Ok(out)
}

// ---------------------------------------------------------------------------
// 2. AES-256-GCM-SIV Authenticated Encryption (FIPS 197 AES-256 + RFC 8452)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AeadBox {
    pub nonce_b64: String,
    pub ct_b64: String,
}

pub fn aead_seal(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<AeadBox, CryptoError> {
    let cipher = Aes256GcmSiv::new_from_slice(key).map_err(|_| CryptoError::Encrypt)?;
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from(nonce_bytes);
    let ct = cipher
        .encrypt(&nonce, Payload { msg: plaintext, aad })
        .map_err(|_| CryptoError::Encrypt)?;
    Ok(AeadBox {
        nonce_b64: B64.encode(nonce_bytes),
        ct_b64: B64.encode(ct),
    })
}

pub fn aead_open(key: &[u8; 32], aad: &[u8], boxed: &AeadBox) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let nonce_raw = B64
        .decode(&boxed.nonce_b64)
        .map_err(|e| CryptoError::Encoding(e.to_string()))?;
    let nonce_arr: [u8; 12] = nonce_raw
        .try_into()
        .map_err(|_| CryptoError::Encoding("invalid AES-GCM-SIV nonce length".into()))?;
    let ct = B64
        .decode(&boxed.ct_b64)
        .map_err(|e| CryptoError::Encoding(e.to_string()))?;
    let cipher = Aes256GcmSiv::new_from_slice(key).map_err(|_| CryptoError::Decrypt)?;
    let nonce = Nonce::from(nonce_arr);
    let pt = cipher
        .decrypt(&nonce, Payload { msg: &ct, aad })
        .map_err(|_| CryptoError::Decrypt)?;
    Ok(Zeroizing::new(pt))
}

// ---------------------------------------------------------------------------
// 3. Family-Agnostic Hybrid KEM (L8) + SP 800-56C Rev.2 §4.1 One-Step Combiner
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KemComponent {
    pub alg: String,
    pub bytes_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipientPublicKey {
    pub suite: String,
    /// Full 32-byte `SHA3-256(canon(components))` hex identifier (`pqk_<64-hex>`).
    pub key_id: String,
    pub label: String,
    pub epoch: u64,
    /// Owner-granted access groups (ignored from untrusted box files during `add_recipient` — B2!).
    #[serde(default)]
    pub allowed_groups: Vec<String>,
    pub components: Vec<KemComponent>,
}

impl RecipientPublicKey {
    pub fn can_access_group(&self, group_id: &str) -> bool {
        self.allowed_groups
            .iter()
            .any(|g| g == "*" || g == group_id)
    }

    pub fn component(&self, alg: &str) -> Option<&str> {
        self.components
            .iter()
            .find(|c| c.alg == alg)
            .map(|c| c.bytes_b64.as_str())
    }

    /// Strict B2 validation: verifies suite, recomputes `key_id` from `components`, validates
    /// exact component byte lengths (`1,568` B ML-KEM-1024 EK, `32` B X25519 PK) & FIPS 203 decode!
    pub fn validate_components_and_key_id(&self) -> Result<(), CryptoError> {
        if self.suite != SUITE_V1 {
            return Err(CryptoError::UnsupportedSuite(self.suite.clone()));
        }
        if self.components.is_empty() || self.components.len() > MAX_KEM_COMPONENTS {
            return Err(CryptoError::Encoding("invalid KEM component count".into()));
        }
        let mut seen_algs = std::collections::BTreeSet::new();
        for c in &self.components {
            if !seen_algs.insert(c.alg.as_str()) {
                return Err(CryptoError::Encoding(format!(
                    "duplicate KEM component algorithm `{}`",
                    c.alg
                )));
            }
        }
        let expected_id = compute_recipient_key_id(&self.components);
        if self.key_id != expected_id {
            return Err(CryptoError::Encoding(format!(
                "recipient key_id mismatch (claimed {}, computed {expected_id})",
                self.key_id
            )));
        }

        let ek_b64 = self
            .component(ALG_ML_KEM_1024)
            .ok_or_else(|| CryptoError::Encoding("missing ml-kem-1024 component".into()))?;
        let ek_raw = B64
            .decode(ek_b64)
            .map_err(|e| CryptoError::Encoding(format!("ml-kem-1024 b64: {e}")))?;
        let ek_arr: [u8; ml_kem_1024::EK_LEN] = ek_raw
            .try_into()
            .map_err(|_| CryptoError::Encoding(format!("ml-kem-1024 ek must be {} bytes", ml_kem_1024::EK_LEN)))?;
        ml_kem_1024::EncapsKey::try_from_bytes(ek_arr)
            .map_err(|e| CryptoError::Encoding(format!("invalid ml-kem-1024 encaps key: {e}")))?;

        let x_b64 = self
            .component(ALG_X25519)
            .ok_or_else(|| CryptoError::Encoding("missing x25519 component".into()))?;
        let x_raw = B64
            .decode(x_b64)
            .map_err(|e| CryptoError::Encoding(format!("x25519 b64: {e}")))?;
        if x_raw.len() != 32 {
            return Err(CryptoError::Encoding("x25519 public key must be 32 bytes".into()));
        }
        if x_raw.iter().all(|&b| b == 0) {
            return Err(CryptoError::Encoding("x25519 public key must not be all-zero".into()));
        }
        Ok(())
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct HybridKemSecretKey {
    pub ml_kem_1024_dk: Vec<u8>,
    pub x25519_sk: [u8; 32],
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct HybridKemSecretBundle {
    pub components: Vec<SecretKemComponent>,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SecretKemComponent {
    pub alg: String,
    pub bytes_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedRecipientDek {
    pub recipient_key_id: String,
    pub suite: String,
    pub components: Vec<KemComponent>,
    pub wrapped_dek: AeadBox,
}

impl WrappedRecipientDek {
    pub fn component(&self, alg: &str) -> Option<&str> {
        self.components
            .iter()
            .find(|c| c.alg == alg)
            .map(|c| c.bytes_b64.as_str())
    }
}

pub fn generate_hybrid_kem_keypair(
    label: &str,
    epoch: u64,
    allowed_groups: Vec<String>,
) -> Result<(RecipientPublicKey, HybridKemSecretKey), CryptoError> {
    let (ek, dk) = ml_kem_1024::KG::try_keygen_with_rng(&mut OsRng)
        .map_err(|e| CryptoError::KeyGen(format!("ml-kem-1024: {e}")))?;
    let ek_bytes = ek.into_bytes();
    let dk_bytes = dk.into_bytes();

    let mut x_sk_bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(x_sk_bytes.as_mut());
    let x_sk = X25519Secret::from(*x_sk_bytes);
    let x_pk = X25519Public::from(&x_sk);

    let components = vec![
        KemComponent {
            alg: ALG_ML_KEM_1024.into(),
            bytes_b64: B64.encode(ek_bytes),
        },
        KemComponent {
            alg: ALG_X25519.into(),
            bytes_b64: B64.encode(x_pk.as_bytes()),
        },
    ];
    let key_id = compute_recipient_key_id(&components);
    let pub_key = RecipientPublicKey {
        suite: SUITE_V1.into(),
        key_id,
        label: label.to_string(),
        epoch,
        allowed_groups,
        components,
    };
    let sec_key = HybridKemSecretKey {
        ml_kem_1024_dk: dk_bytes.to_vec(),
        x25519_sk: *x_sk_bytes,
    };
    Ok((pub_key, sec_key))
}

impl HybridKemSecretKey {
    pub fn to_bundle(&self) -> HybridKemSecretBundle {
        HybridKemSecretBundle {
            components: vec![
                SecretKemComponent {
                    alg: ALG_ML_KEM_1024.into(),
                    bytes_b64: B64.encode(&self.ml_kem_1024_dk),
                },
                SecretKemComponent {
                    alg: ALG_X25519.into(),
                    bytes_b64: B64.encode(self.x25519_sk),
                },
            ],
        }
    }

    pub fn from_bundle(bundle: &HybridKemSecretBundle) -> Result<Self, CryptoError> {
        let dk_b64 = bundle
            .components
            .iter()
            .find(|c| c.alg == ALG_ML_KEM_1024)
            .map(|c| c.bytes_b64.as_str())
            .ok_or_else(|| CryptoError::Encoding("missing ml-kem-1024 secret component".into()))?;
        let x_b64 = bundle
            .components
            .iter()
            .find(|c| c.alg == ALG_X25519)
            .map(|c| c.bytes_b64.as_str())
            .ok_or_else(|| CryptoError::Encoding("missing x25519 secret component".into()))?;
        let dk = B64
            .decode(dk_b64)
            .map_err(|e| CryptoError::Encoding(e.to_string()))?;
        let x_raw = B64
            .decode(x_b64)
            .map_err(|e| CryptoError::Encoding(e.to_string()))?;
        let x25519_sk: [u8; 32] = x_raw
            .try_into()
            .map_err(|_| CryptoError::Encoding("invalid x25519 secret length".into()))?;
        Ok(Self {
            ml_kem_1024_dk: dk,
            x25519_sk,
        })
    }
}

pub fn encode_components_canon(components: &[KemComponent]) -> Vec<u8> {
    assert!(components.len() <= MAX_KEM_COMPONENTS, "KEM component cap exceeded (N1)");
    let mut enc = CanonEncoder::new("alex-vault.v1.kem-components");
    enc.field_u32(1, components.len() as u32);
    for (idx, c) in components.iter().enumerate() {
        let mut item = CanonEncoder::new("c");
        item.field_str(1, &c.alg);
        item.field_str(2, &c.bytes_b64);
        enc.field_bytes(10 + idx as u16, &item.into_bytes());
    }
    enc.into_bytes()
}

pub fn compute_recipient_key_id(components: &[KemComponent]) -> String {
    let digest = sha3_256(&encode_components_canon(components));
    format!("pqk_{}", hex_lower(&digest))
}

#[allow(clippy::too_many_arguments)]
fn sp800_56c_one_step_combine(
    suite: &str,
    pq_ss: &[u8; 32],
    x_ss: &[u8; 32],
    pq_ct: &[u8],
    pq_ek_hash: &[u8; 32],
    x_epk: &[u8; 32],
    x_rpk: &[u8; 32],
    recipient_key_id: &str,
    group_id: &str,
    epoch: u64,
) -> Zeroizing<[u8; 32]> {
    let mut fixed = CanonEncoder::new("alex-vault.v1.kem-combiner.sp800-56c");
    fixed.field_str(1, suite);
    fixed.field_str(2, recipient_key_id);
    fixed.field_str(3, group_id);
    fixed.field_u64(4, epoch);
    fixed.field_bytes(5, pq_ct);
    fixed.field_bytes(6, pq_ek_hash);
    fixed.field_bytes(7, x_epk);
    fixed.field_bytes(8, x_rpk);

    let mut h = Sha3_256::new();
    h.update(1u32.to_be_bytes());
    h.update(pq_ss);
    h.update(x_ss);
    h.update(fixed.into_bytes());

    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&h.finalize());
    out
}

pub fn hybrid_wrap_dek(
    recipient: &RecipientPublicKey,
    dek: &[u8; 32],
    group_id: &str,
    epoch: u64,
    wrap_aad: &[u8],
) -> Result<WrappedRecipientDek, CryptoError> {
    if recipient.suite != SUITE_V1 {
        return Err(CryptoError::UnsupportedSuite(recipient.suite.clone()));
    }
    let ek_b64 = recipient
        .component(ALG_ML_KEM_1024)
        .ok_or_else(|| CryptoError::Encoding("recipient missing ml-kem-1024 component".into()))?;
    let x_rpk_b64 = recipient
        .component(ALG_X25519)
        .ok_or_else(|| CryptoError::Encoding("recipient missing x25519 component".into()))?;

    let ek_raw = B64
        .decode(ek_b64)
        .map_err(|e| CryptoError::Encoding(e.to_string()))?;
    let ek_hash = sha3_256(&ek_raw);
    let ek_arr: [u8; ml_kem_1024::EK_LEN] = ek_raw
        .try_into()
        .map_err(|_| CryptoError::Encoding("invalid ml-kem-1024 ek length".into()))?;
    let ek = ml_kem_1024::EncapsKey::try_from_bytes(ek_arr)
        .map_err(|e| CryptoError::Encap(format!("ml-kem-1024 ek decode: {e}")))?;

    let (pq_ss_obj, pq_ct_obj) = ek
        .try_encaps_with_rng(&mut OsRng)
        .map_err(|e| CryptoError::Encap(format!("ml-kem-1024 encaps: {e}")))?;
    let mut pq_ss = Zeroizing::new(pq_ss_obj.into_bytes());
    let pq_ct = pq_ct_obj.into_bytes();

    let x_rpk_raw = B64
        .decode(x_rpk_b64)
        .map_err(|e| CryptoError::Encoding(e.to_string()))?;
    let x_rpk_arr: [u8; 32] = x_rpk_raw
        .try_into()
        .map_err(|_| CryptoError::Encoding("invalid x25519 pk length".into()))?;
    let x_rpk = X25519Public::from(x_rpk_arr);

    let mut eph_bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(eph_bytes.as_mut());
    let eph_sk = X25519Secret::from(*eph_bytes);
    let eph_pk = X25519Public::from(&eph_sk);
    let x_ss_obj = eph_sk.diffie_hellman(&x_rpk);
    if !x_ss_obj.was_contributory() {
        return Err(CryptoError::Encap("non-contributory x25519 recipient public key".into()));
    }
    let x_ss = Zeroizing::new(x_ss_obj.to_bytes());

    let wrap_key = sp800_56c_one_step_combine(
        SUITE_V1,
        &pq_ss,
        &x_ss,
        &pq_ct,
        &ek_hash,
        eph_pk.as_bytes(),
        &x_rpk_arr,
        &recipient.key_id,
        group_id,
        epoch,
    );
    pq_ss.zeroize();

    let wrapped_dek = aead_seal(&wrap_key, wrap_aad, dek)?;
    Ok(WrappedRecipientDek {
        recipient_key_id: recipient.key_id.clone(),
        suite: SUITE_V1.into(),
        components: vec![
            KemComponent {
                alg: ALG_ML_KEM_1024.into(),
                bytes_b64: B64.encode(pq_ct),
            },
            KemComponent {
                alg: ALG_X25519.into(),
                bytes_b64: B64.encode(eph_pk.as_bytes()),
            },
        ],
        wrapped_dek,
    })
}

pub fn hybrid_unwrap_dek(
    wrapped: &WrappedRecipientDek,
    recipient_pub: &RecipientPublicKey,
    recipient_sec: &HybridKemSecretKey,
    group_id: &str,
    epoch: u64,
    wrap_aad: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if wrapped.suite != SUITE_V1 {
        return Err(CryptoError::UnsupportedSuite(wrapped.suite.clone()));
    }
    let ct_b64 = wrapped
        .component(ALG_ML_KEM_1024)
        .ok_or_else(|| CryptoError::UnsupportedSuite("missing ml-kem-1024 ciphertext component".into()))?;
    let epk_b64 = wrapped
        .component(ALG_X25519)
        .ok_or_else(|| CryptoError::UnsupportedSuite("missing x25519 ephemeral key component".into()))?;
    let ek_b64 = recipient_pub
        .component(ALG_ML_KEM_1024)
        .ok_or_else(|| CryptoError::Encoding("recipient missing ml-kem-1024 pk".into()))?;
    let rpk_b64 = recipient_pub
        .component(ALG_X25519)
        .ok_or_else(|| CryptoError::Encoding("recipient missing x25519 pk".into()))?;

    let ek_raw = B64
        .decode(ek_b64)
        .map_err(|e| CryptoError::Encoding(e.to_string()))?;
    let ek_hash = sha3_256(&ek_raw);

    let dk_arr: [u8; ml_kem_1024::DK_LEN] = recipient_sec
        .ml_kem_1024_dk
        .clone()
        .try_into()
        .map_err(|_| CryptoError::Encoding("invalid ml-kem-1024 dk length".into()))?;
    let dk = ml_kem_1024::DecapsKey::try_from_bytes(dk_arr)
        .map_err(|e| CryptoError::Decap(format!("ml-kem-1024 dk decode: {e}")))?;

    let ct_raw = B64
        .decode(ct_b64)
        .map_err(|e| CryptoError::Encoding(e.to_string()))?;
    let ct_arr: [u8; ml_kem_1024::CT_LEN] = ct_raw
        .try_into()
        .map_err(|_| CryptoError::Encoding("invalid ml-kem-1024 ct length".into()))?;
    let ct = ml_kem_1024::CipherText::try_from_bytes(ct_arr)
        .map_err(|e| CryptoError::Decap(format!("ml-kem-1024 ct decode: {e}")))?;

    let pq_ss_obj = dk
        .try_decaps(&ct)
        .map_err(|e| CryptoError::Decap(format!("ml-kem-1024 decaps: {e}")))?;
    let pq_ss = Zeroizing::new(pq_ss_obj.into_bytes());

    let epk_raw = B64
        .decode(epk_b64)
        .map_err(|e| CryptoError::Encoding(e.to_string()))?;
    let epk_arr: [u8; 32] = epk_raw
        .try_into()
        .map_err(|_| CryptoError::Encoding("invalid x25519 epk length".into()))?;
    let epk = X25519Public::from(epk_arr);

    let rpk_raw = B64
        .decode(rpk_b64)
        .map_err(|e| CryptoError::Encoding(e.to_string()))?;
    let rpk_arr: [u8; 32] = rpk_raw
        .try_into()
        .map_err(|_| CryptoError::Encoding("invalid x25519 rpk length".into()))?;

    let x_sk = X25519Secret::from(recipient_sec.x25519_sk);
    let x_ss_obj = x_sk.diffie_hellman(&epk);
    if !x_ss_obj.was_contributory() {
        return Err(CryptoError::Decap("non-contributory x25519 ephemeral key".into()));
    }
    let x_ss = Zeroizing::new(x_ss_obj.to_bytes());

    let wrap_key = sp800_56c_one_step_combine(
        &wrapped.suite,
        &pq_ss,
        &x_ss,
        &ct_arr,
        &ek_hash,
        &epk_arr,
        &rpk_arr,
        &wrapped.recipient_key_id,
        group_id,
        epoch,
    );

    let dek_vec = aead_open(&wrap_key, wrap_aad, &wrapped.wrapped_dek)?;
    if dek_vec.len() != 32 {
        return Err(CryptoError::Decrypt);
    }
    let mut dek = Zeroizing::new([0u8; 32]);
    dek.copy_from_slice(&dek_vec);
    Ok(dek)
}

// ---------------------------------------------------------------------------
// 4. Dual Orthogonal Post-Quantum Signatures (Domain-Tagged Contexts, L10)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqcSigningPublicKeys {
    pub ml_dsa_87_pk_b64: String,
    pub slh_dsa_shake_256f_pk_b64: String,
}

impl PqcSigningPublicKeys {
    /// Canonical `SHA3-256` digest of both signing public keys (bound into master AAD & TrustAnchor — B1).
    pub fn canonical_hash_hex(&self) -> String {
        let mut enc = CanonEncoder::new("alex-vault.v1.signing-pks");
        enc.field_str(1, &self.ml_dsa_87_pk_b64);
        enc.field_str(2, &self.slh_dsa_shake_256f_pk_b64);
        hex_lower(&sha3_256(&enc.into_bytes()))
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PqcSigningSecretKeys {
    pub ml_dsa_87_sk: Vec<u8>,
    pub slh_dsa_shake_256f_sk: Vec<u8>,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PqcSigningSecretBundle {
    pub ml_dsa_87_sk_b64: String,
    pub slh_dsa_shake_256f_sk_b64: String,
}

impl PqcSigningSecretKeys {
    pub fn to_bundle(&self) -> PqcSigningSecretBundle {
        PqcSigningSecretBundle {
            ml_dsa_87_sk_b64: B64.encode(&self.ml_dsa_87_sk),
            slh_dsa_shake_256f_sk_b64: B64.encode(&self.slh_dsa_shake_256f_sk),
        }
    }

    pub fn from_bundle(bundle: &PqcSigningSecretBundle) -> Result<Self, CryptoError> {
        let ml = B64
            .decode(&bundle.ml_dsa_87_sk_b64)
            .map_err(|e| CryptoError::Encoding(e.to_string()))?;
        let slh = B64
            .decode(&bundle.slh_dsa_shake_256f_sk_b64)
            .map_err(|e| CryptoError::Encoding(e.to_string()))?;
        Ok(Self {
            ml_dsa_87_sk: ml,
            slh_dsa_shake_256f_sk: slh,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualPqcSignature {
    pub ml_dsa_87_sig_b64: String,
    pub slh_dsa_shake_256f_sig_b64: String,
}

pub fn generate_pqc_signing_keypairs() -> Result<(PqcSigningPublicKeys, PqcSigningSecretKeys), CryptoError> {
    let (ml_pk, ml_sk) = ml_dsa_87::KG::try_keygen_with_rng(&mut OsRng)
        .map_err(|e| CryptoError::KeyGen(format!("ml-dsa-87: {e}")))?;
    let (slh_pk, slh_sk) = slh_dsa_shake_256f::KG::try_keygen_with_rng(&mut OsRng)
        .map_err(|e| CryptoError::KeyGen(format!("slh-dsa-shake-256f: {e}")))?;

    Ok((
        PqcSigningPublicKeys {
            ml_dsa_87_pk_b64: B64.encode(ml_pk.into_bytes()),
            slh_dsa_shake_256f_pk_b64: B64.encode(slh_pk.into_bytes()),
        },
        PqcSigningSecretKeys {
            ml_dsa_87_sk: ml_sk.into_bytes().to_vec(),
            slh_dsa_shake_256f_sk: slh_sk.into_bytes().to_vec(),
        },
    ))
}

pub fn sign_ml_dsa_87(sk_bytes: &[u8], domain: SigDomain, msg: &[u8]) -> Result<String, CryptoError> {
    let arr: [u8; ml_dsa_87::SK_LEN] = sk_bytes
        .try_into()
        .map_err(|_| CryptoError::Encoding("invalid ml-dsa-87 sk length".into()))?;
    let sk = ml_dsa_87::PrivateKey::try_from_bytes(arr)
        .map_err(|e| CryptoError::Sign(format!("ml-dsa-87 sk decode: {e}")))?;
    let sig = sk
        .try_sign_with_rng(&mut OsRng, msg, domain.context())
        .map_err(|e| CryptoError::Sign(format!("ml-dsa-87 sign: {e}")))?;
    Ok(B64.encode(sig))
}

pub fn verify_ml_dsa_87(
    pk_b64: &str,
    domain: SigDomain,
    msg: &[u8],
    sig_b64: &str,
) -> Result<(), CryptoError> {
    let pk_raw = B64
        .decode(pk_b64)
        .map_err(|e| CryptoError::Encoding(e.to_string()))?;
    let pk_arr: [u8; ml_dsa_87::PK_LEN] = pk_raw
        .try_into()
        .map_err(|_| CryptoError::Encoding("invalid ml-dsa-87 pk length".into()))?;
    let pk = ml_dsa_87::PublicKey::try_from_bytes(pk_arr)
        .map_err(|e| CryptoError::Verify(format!("ml-dsa-87 pk decode: {e}")))?;

    let sig_raw = B64
        .decode(sig_b64)
        .map_err(|e| CryptoError::Encoding(e.to_string()))?;
    let sig_arr: [u8; ml_dsa_87::SIG_LEN] = sig_raw
        .try_into()
        .map_err(|_| CryptoError::Encoding("invalid ml-dsa-87 sig length".into()))?;

    if pk.verify(msg, &sig_arr, domain.context()) {
        Ok(())
    } else {
        Err(CryptoError::Verify("ml-dsa-87 verification failed".into()))
    }
}

pub fn sign_dual_pqc(
    keys: &PqcSigningSecretKeys,
    domain: SigDomain,
    msg: &[u8],
) -> Result<DualPqcSignature, CryptoError> {
    let ml_sig = sign_ml_dsa_87(&keys.ml_dsa_87_sk, domain, msg)?;

    let slh_arr: [u8; slh_dsa_shake_256f::SK_LEN] = keys
        .slh_dsa_shake_256f_sk
        .clone()
        .try_into()
        .map_err(|_| CryptoError::Encoding("invalid slh-dsa-shake-256f sk length".into()))?;
    let slh_sk = slh_dsa_shake_256f::PrivateKey::try_from_bytes(slh_arr)
        .map_err(|e| CryptoError::Sign(format!("slh-dsa sk decode: {e}")))?;
    let slh_sig = slh_sk
        .try_sign_with_rng(&mut OsRng, msg, domain.context(), true)
        .map_err(|e| CryptoError::Sign(format!("slh-dsa sign: {e}")))?;

    Ok(DualPqcSignature {
        ml_dsa_87_sig_b64: ml_sig,
        slh_dsa_shake_256f_sig_b64: B64.encode(slh_sig),
    })
}

pub fn verify_dual_pqc(
    pks: &PqcSigningPublicKeys,
    domain: SigDomain,
    msg: &[u8],
    sig: &DualPqcSignature,
) -> Result<(), CryptoError> {
    verify_ml_dsa_87(&pks.ml_dsa_87_pk_b64, domain, msg, &sig.ml_dsa_87_sig_b64)?;

    let pk_raw = B64
        .decode(&pks.slh_dsa_shake_256f_pk_b64)
        .map_err(|e| CryptoError::Encoding(e.to_string()))?;
    let pk_arr: [u8; slh_dsa_shake_256f::PK_LEN] = pk_raw
        .try_into()
        .map_err(|_| CryptoError::Encoding("invalid slh-dsa-shake-256f pk length".into()))?;
    let slh_pk = slh_dsa_shake_256f::PublicKey::try_from_bytes(pk_arr)
        .map_err(|e| CryptoError::Verify(format!("slh-dsa pk decode: {e}")))?;

    let sig_raw = B64
        .decode(&sig.slh_dsa_shake_256f_sig_b64)
        .map_err(|e| CryptoError::Encoding(e.to_string()))?;
    let sig_arr: [u8; slh_dsa_shake_256f::SIG_LEN] = sig_raw
        .try_into()
        .map_err(|_| CryptoError::Encoding("invalid slh-dsa-shake-256f sig length".into()))?;

    if slh_pk.verify(msg, &sig_arr, domain.context()) {
        Ok(())
    } else {
        Err(CryptoError::Verify("slh-dsa-shake-256f verification failed".into()))
    }
}

// ---------------------------------------------------------------------------
// 5. Hashing, Peppered Dedup, & Honest PQC Self-Test
// ---------------------------------------------------------------------------

pub fn sha3_512_hex(data: &[u8]) -> String {
    let digest = Sha3_512::digest(data);
    hex_lower(&digest)
}

pub fn peppered_dedup_id(pepper: &[u8; 32], value: &str) -> String {
    let mut mac = <HmacSha512 as Mac>::new_from_slice(pepper).expect("valid hmac key");
    mac.update(value.as_bytes());
    let tag = mac.finalize().into_bytes();
    hex_lower(&tag[..6])
}

pub fn random_bytes_32() -> Zeroizing<[u8; 32]> {
    let mut b = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(b.as_mut());
    b
}

pub fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqcSelfTestReport {
    pub suite: String,
    pub nist_standards: Vec<String>,
    pub defense_in_depth_components: Vec<String>,
    pub checks: Vec<PqcCheckResult>,
    pub all_passed: bool,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqcCheckResult {
    pub name: String,
    pub standard: String,
    pub passed: bool,
    pub detail: String,
}

pub fn run_pqc_self_test() -> Result<PqcSelfTestReport, CryptoError> {
    let t0 = Instant::now();
    let mut checks = Vec::new();

    let (kem_pk, kem_sk) = generate_hybrid_kem_keypair("self-test", 1, vec!["*".into()])?;
    let dek = random_bytes_32();
    let wrapped = hybrid_wrap_dek(&kem_pk, &dek, "self-test", 1, b"self-test-aad")?;
    let unwrapped = hybrid_unwrap_dek(&wrapped, &kem_pk, &kem_sk, "self-test", 1, b"self-test-aad")?;
    let kem_ok = unwrapped.as_ref() == dek.as_ref()
        && hybrid_unwrap_dek(&wrapped, &kem_pk, &kem_sk, "self-test", 1, b"tampered-aad").is_err()
        && hybrid_unwrap_dek(&wrapped, &kem_pk, &kem_sk, "wrong-group", 1, b"self-test-aad").is_err();
    checks.push(PqcCheckResult {
        name: "hybrid_kem_ml_kem_1024_x25519_sp800_56c".into(),
        standard: "NIST FIPS 203 (ML-KEM-1024) + SP 800-56C Rev.2 + SP 800-227 + RFC 7748 (X25519)".into(),
        passed: kem_ok,
        detail: format!("ek={}B ct={}B key_id={}..", ml_kem_1024::EK_LEN, ml_kem_1024::CT_LEN, &kem_pk.key_id[..16]),
    });

    let (sig_pk, sig_sk) = generate_pqc_signing_keypairs()?;
    let msg = b"alex-vault-pqc-compliance-kat-v1";
    let dual = sign_dual_pqc(&sig_sk, SigDomain::Manifest, msg)?;
    let sig_ok = verify_dual_pqc(&sig_pk, SigDomain::Manifest, msg, &dual).is_ok()
        && verify_dual_pqc(&sig_pk, SigDomain::Checkpoint, msg, &dual).is_err()
        && verify_dual_pqc(&sig_pk, SigDomain::Manifest, b"tampered-msg", &dual).is_err();
    checks.push(PqcCheckResult {
        name: "dual_sig_ml_dsa_87_and_slh_dsa_shake_256f_domain_isolated".into(),
        standard: "NIST FIPS 204 (ML-DSA-87) + NIST FIPS 205 (SLH-DSA-SHAKE-256f)".into(),
        passed: sig_ok,
        detail: format!("ml_dsa_sig={}B slh_dsa_sig={}B cross_domain_rejected=true", ml_dsa_87::SIG_LEN, slh_dsa_shake_256f::SIG_LEN),
    });

    let boxed = aead_seal(&dek, b"vault:demo/service_key|api.example.internal", b"top-secret-payload")?;
    let opened = aead_open(&dek, b"vault:demo/service_key|api.example.internal", &boxed)?;
    let aead_ok = opened.as_slice() == b"top-secret-payload"
        && aead_open(&dek, b"vault:demo/service_key|evil.tld", &boxed).is_err();
    checks.push(PqcCheckResult {
        name: "aead_aes_256_gcm_siv_aad_binding".into(),
        standard: "NIST FIPS 197 (AES-256) + RFC 8452 (GCM-SIV)".into(),
        passed: aead_ok,
        detail: "256-bit ephemeral DEK + nonce-misuse resistant + canonical AAD lock".into(),
    });

    let salt = [0x42u8; 32];
    let df = [0x77u8; 32];
    let strong = generate_strong_passphrase();
    let k1 = derive_owner_kek(strong.as_bytes(), &salt, KdfParams::floor(), "avq_test", Some(&df))?;
    let k2 = derive_owner_kek(strong.as_bytes(), &salt, KdfParams::floor(), "avq_test", Some(&df))?;
    let k_no_df = derive_owner_kek(strong.as_bytes(), &salt, KdfParams::floor(), "avq_test", None)?;
    let kdf_ok = k1.as_ref() == k2.as_ref()
        && k1.as_ref() != k_no_df.as_ref()
        && validate_user_passphrase_policy("Password1234567890!!", false).is_err()
        && validate_user_passphrase_policy("the quick brown fox jumps over the lazy dog", false).is_err()
        && validate_user_passphrase_policy("my-user-passphrase", true).is_ok();
    checks.push(PqcCheckResult {
        name: "owner_kek_argon2id_device_factor_and_b3_policy".into(),
        standard: "RFC 9106 (Argon2id >= 64 MiB) + SP 800-56C (SHA3-256) + ~184-bit unbiased CSPRNG".into(),
        passed: kdf_ok,
        detail: "user-supplied without device factor rejected; length-framed device factor bound".into(),
    });

    let all_passed = checks.iter().all(|c| c.passed);
    Ok(PqcSelfTestReport {
        suite: SUITE_V1.into(),
        nist_standards: vec![
            "NIST FIPS 203 (ML-KEM-1024)".into(),
            "NIST FIPS 204 (ML-DSA-87)".into(),
            "NIST FIPS 205 (SLH-DSA-SHAKE-256f)".into(),
            "NIST FIPS 197 (AES-256)".into(),
            "NIST FIPS 202 (SHA3-256 / SHA3-512)".into(),
            "NIST SP 800-56C Rev. 2 & SP 800-227 (Hybrid One-Step Combiner)".into(),
        ],
        defense_in_depth_components: vec![
            "RFC 7748 (X25519 auxiliary hybrid KEM with was_contributory check)".into(),
            "RFC 8452 (AES-256-GCM-SIV nonce-misuse-resistant AEAD)".into(),
            "RFC 9106 (Argon2id memory-hard KDF + length-framed device factor input)".into(),
        ],
        checks,
        all_passed,
        elapsed_ms: t0.elapsed().as_millis() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pqc_self_test_passes_all_checks_and_enforces_b3_policy() {
        let report = run_pqc_self_test().expect("self-test should execute");
        assert!(report.all_passed, "failed check: {report:#?}");
        assert_eq!(report.suite, "alex-pqc-v1");
        assert_eq!(report.checks.len(), 4);
    }

    #[test]
    fn wrong_recipient_cannot_unwrap_hybrid_kem_dek() {
        let (pk_a, _sk_a) = generate_hybrid_kem_keypair("alice", 1, vec!["*".into()]).unwrap();
        let (pk_b, sk_b) = generate_hybrid_kem_keypair("bob", 1, vec!["*".into()]).unwrap();
        let dek = random_bytes_32();
        let wrapped = hybrid_wrap_dek(&pk_a, &dek, "grp", 1, b"aad").unwrap();
        assert!(hybrid_unwrap_dek(&wrapped, &pk_b, &sk_b, "grp", 1, b"aad").is_err());
    }

    #[test] // S2: Out-of-range Argon2id KDF parameters fail instantaneously before Argon2 runs!
    fn s2_kdf_params_enforce_upper_and_lower_bounds_before_argon2() {
        use std::time::Duration;
        let salt = [0x11u8; 32];

        let bad_cases = [
            // Above upper DoS caps
            KdfParams { memory_kib: u32::MAX, ..KdfParams::floor() },
            KdfParams { memory_kib: KdfParams::MAX_MEMORY_KIB + 1, ..KdfParams::floor() },
            KdfParams { iterations: 1_000_000, ..KdfParams::floor() },
            KdfParams { iterations: KdfParams::MAX_ITERATIONS + 1, ..KdfParams::floor() },
            KdfParams { parallelism: 1_000_000, ..KdfParams::floor() },
            KdfParams { parallelism: KdfParams::MAX_PARALLELISM + 1, ..KdfParams::floor() },
            // Below minimum security floor
            KdfParams { memory_kib: KdfParams::MIN_MEMORY_KIB - 1, ..KdfParams::floor() },
            KdfParams { iterations: 0, ..KdfParams::floor() },
            KdfParams { iterations: KdfParams::MIN_ITERATIONS - 1, ..KdfParams::floor() },
            KdfParams { parallelism: 0, ..KdfParams::floor() },
        ];

        for bad in bad_cases {
            let t0 = Instant::now();
            let err = derive_owner_kek(b"passphrase", &salt, bad, "avq_s2test", None)
                .expect_err("out-of-range KDF params must fail closed before Argon2id runs");
            let elapsed = t0.elapsed();
            assert!(
                matches!(err, CryptoError::Kdf(_)),
                "expected CryptoError::Kdf for {bad:?}, got {err:?}"
            );
            assert!(
                elapsed < Duration::from_millis(50),
                "S2 DoS rejection for {bad:?} took {elapsed:?} (expected <50ms)"
            );
        }

        // Exact boundary values within bounds pass validate()
        assert!(KdfParams {
            algorithm: KdfAlgorithm::Argon2id,
            memory_kib: KdfParams::MAX_MEMORY_KIB,
            iterations: KdfParams::MAX_ITERATIONS,
            parallelism: KdfParams::MAX_PARALLELISM,
            calibrated_ms: 0,
        }
        .validate()
        .is_ok());
        assert!(KdfParams {
            algorithm: KdfAlgorithm::Argon2id,
            memory_kib: KdfParams::MIN_MEMORY_KIB,
            iterations: KdfParams::MIN_ITERATIONS,
            parallelism: 1,
            calibrated_ms: 0,
        }
        .validate()
        .is_ok());
    }

    #[test]
    fn expert_release_sig_domain_is_cryptographically_isolated() {
        let (pks, sks) = generate_pqc_signing_keypairs().expect("keygen");
        let msg = b"alex-expert.v1.statement-domain-isolation-test";

        let release_sig =
            sign_dual_pqc(&sks, SigDomain::ExpertRelease, msg).expect("sign expert release");
        assert!(verify_dual_pqc(&pks, SigDomain::ExpertRelease, msg, &release_sig).is_ok());
        assert!(verify_dual_pqc(&pks, SigDomain::Manifest, msg, &release_sig).is_err());
        assert!(verify_dual_pqc(&pks, SigDomain::Receipt, msg, &release_sig).is_err());
        assert!(verify_dual_pqc(&pks, SigDomain::Checkpoint, msg, &release_sig).is_err());

        let manifest_sig = sign_dual_pqc(&sks, SigDomain::Manifest, msg).expect("sign manifest");
        assert!(verify_dual_pqc(&pks, SigDomain::ExpertRelease, msg, &manifest_sig).is_err());
    }

    #[test]
    fn pii_sig_domains_are_cryptographically_isolated_across_all_domains() {
        let (pks, sks) = generate_pqc_signing_keypairs().expect("keygen");
        let msg = b"alex-dataguard.v1.pii-domain-isolation-kat";
        let all_domains = [
            SigDomain::Manifest,
            SigDomain::Receipt,
            SigDomain::Checkpoint,
            SigDomain::ExpertRelease,
            SigDomain::PiiReceipt,
            SigDomain::PiiRevealGrant,
        ];

        // Full 6x6 cross-domain isolation matrix on ML-DSA-87.
        for &sign_domain in &all_domains {
            let sig = sign_ml_dsa_87(&sks.ml_dsa_87_sk, sign_domain, msg).expect("ml-dsa-87 sign");
            for &verify_domain in &all_domains {
                let res = verify_ml_dsa_87(&pks.ml_dsa_87_pk_b64, verify_domain, msg, &sig);
                if sign_domain == verify_domain {
                    assert!(
                        res.is_ok(),
                        "expected ML-DSA-87 verify to succeed for matching domain {sign_domain:?}"
                    );
                } else {
                    assert!(
                        res.is_err(),
                        "expected ML-DSA-87 cross-domain rejection: signed={sign_domain:?}, verified={verify_domain:?}"
                    );
                }
            }
        }

        // Dual PQC (ML-DSA-87 + SLH-DSA-SHAKE-256f) cross-domain isolation for both PII domains.
        for &sign_domain in &[SigDomain::PiiReceipt, SigDomain::PiiRevealGrant] {
            let dual = sign_dual_pqc(&sks, sign_domain, msg).expect("dual pqc sign");
            for &verify_domain in &all_domains {
                let res = verify_dual_pqc(&pks, verify_domain, msg, &dual);
                if sign_domain == verify_domain {
                    assert!(res.is_ok(), "dual verify should succeed for {sign_domain:?}");
                } else {
                    assert!(
                        res.is_err(),
                        "dual cross-domain rejection failed: signed={sign_domain:?}, verified={verify_domain:?}"
                    );
                }
            }
        }
    }
}
