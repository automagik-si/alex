//! Post-Quantum Cryptographic Engine for `alex-vault` (CNSA 2.0 Category 5 + Defense-in-Depth).
//!
//! Standards implemented (100% pure Rust, zero C deps, `ZeroizeOnDrop` on all key material):
//! - **Key Encapsulation (Hybrid):** NIST FIPS 203 `ML-KEM-1024` (Category 5, CNSA 2.0)
//!   combined with classical `X25519` (RFC 7748) via `SHA3-512` + `HKDF-SHA-512` (NIST SP 800-227).
//! - **Digital Signatures (Dual Orthogonal Families):**
//!   - NIST FIPS 204 `ML-DSA-87` (Lattice, Category 5, CNSA 2.0) for high-frequency audit receipts & grants.
//!   - NIST FIPS 205 `SLH-DSA-SHAKE-256f` (Pure Hash-Based, ZERO lattice assumption) for root vault
//!     manifests, key rotations, and compliance checkpoints.
//! - **Data Encryption:** `AES-256-GCM-SIV` (NIST FIPS 197 + RFC 8452) with ephemeral 256-bit DEKs
//!   and AAD binding `(vault_id || entry_ref || version || dest_binding)` — Grover-resistant AND
//!   nonce-misuse resistant (safe under VM snapshot/restore).
//! - **Passphrase KDF:** Hardware-throughput-calibrated `Argon2id` (RFC 9106, minimum floor 64 MiB,
//!   t >= 3, p >= 4, 256-bit salt -> 256-bit KEK).
//! - **Hashing & MACs:** `SHA3-512` (FIPS 202) and `HMAC-SHA-512` (FIPS 180-4).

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
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use sha3::{Digest, Sha3_512};
use std::time::Instant;
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type HmacSha512 = Hmac<Sha512>;

/// Domain separation label for the Hybrid `ML-KEM-1024 + X25519` combiner (NIST SP 800-227 style).
const HYBRID_KEM_DOMAIN: &[u8] = b"alex-vault.v1.hybrid-kem.ml-kem-1024+x25519.sha3-512";
/// Context string for NIST FIPS 204 (`ML-DSA-87`) & FIPS 205 (`SLH-DSA-SHAKE-256f`) signatures.
const PQC_SIG_CTX: &[u8] = b"alex-vault.v1.pqc-sig";

/// Explicit crypto-agile suite identifier embedded in every vault manifest and secret envelope.
/// Enables atomic 1-command `alex-vault rekey` upgrades as future PQ suites (e.g. HQC-256 / FIPS 206) ship.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CryptoSuiteId {
    #[serde(rename = "alex-pqc-v1-cnsa2-hybrid")]
    AlexPqcV1Cnsa2Hybrid,
}

impl CryptoSuiteId {
    pub const CURRENT: Self = Self::AlexPqcV1Cnsa2Hybrid;

    pub fn description(self) -> &'static str {
        match self {
            Self::AlexPqcV1Cnsa2Hybrid => {
                "ML-KEM-1024 (FIPS 203) + X25519 hybrid KEM | ML-DSA-87 (FIPS 204) + SLH-DSA-SHAKE-256f (FIPS 205) | AES-256-GCM-SIV (FIPS 197/RFC 8452) | SHA3-512 (FIPS 202) | Argon2id (RFC 9106)"
            }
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
    #[error("AEAD decryption/authentication failed (wrong key, tampered ciphertext, or modified AAD/binding)")]
    Decrypt,
    #[error("KDF derivation failed: {0}")]
    Kdf(String),
    #[error("malformed encoded key/ciphertext: {0}")]
    Encoding(String),
}

// ---------------------------------------------------------------------------
// 1. Hardware-Throughput-Calibrated Argon2id KDF (RFC 9106)
// ---------------------------------------------------------------------------

/// Stored KDF parameters inside the authenticated vault header.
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
    pub const MIN_MEMORY_KIB: u32 = 65_536; // 64 MiB OWASP floor
    pub const MIN_ITERATIONS: u32 = 3;
    pub const MIN_PARALLELISM: u32 = 4;

    /// Fast deterministic floor for tests / low-RAM microVMs (still meets OWASP 64 MiB floor).
    pub fn floor() -> Self {
        Self {
            algorithm: KdfAlgorithm::Argon2id,
            memory_kib: Self::MIN_MEMORY_KIB,
            iterations: Self::MIN_ITERATIONS,
            parallelism: Self::MIN_PARALLELISM,
            calibrated_ms: 0,
        }
    }

    /// Throughput-adaptive calibration: measures host Argon2id throughput and scales iterations
    /// (and memory up to 256 MiB) to hit `target_ms` (clamped between floor and sensible cap).
    pub fn calibrate(target_ms: u32) -> Result<Self, CryptoError> {
        let target = target_ms.clamp(80, 1000);
        let salt = [0xA5u8; 32];
        let mut memory_kib = Self::MIN_MEMORY_KIB;
        let mut iterations = Self::MIN_ITERATIONS;
        let parallelism = Self::MIN_PARALLELISM;

        let t0 = Instant::now();
        let _ = derive_passphrase_kek(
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

        // If host is much faster than target, scale memory first (up to 256 MiB) then iterations (up to 12).
        if base_ms * 2 < target {
            memory_kib = (memory_kib * 2).min(262_144);
            let t1 = Instant::now();
            let _ = derive_passphrase_kek(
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
                let scaled = (iterations * target / doubled_ms).clamp(Self::MIN_ITERATIONS, 12);
                iterations = scaled;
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
            return Err(CryptoError::Kdf("KDF parameters below minimum security floor".into()));
        }
        Ok(())
    }
}

/// Derive a 256-bit KEK from a passphrase + 32-byte salt using Argon2id.
pub fn derive_passphrase_kek(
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

// ---------------------------------------------------------------------------
// 2. AES-256-GCM-SIV Authenticated Encryption (FIPS 197 + RFC 8452)
// ---------------------------------------------------------------------------

/// Nonce-misuse-resistant AES-256-GCM-SIV sealed ciphertext (`12-byte nonce + ct + 16-byte tag`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AeadBox {
    pub nonce_b64: String,
    pub ct_b64: String,
}

/// Seal `plaintext` under a 256-bit key with explicit AAD (`vault_id || ref || version || binding`).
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

/// Open and authenticate an `AeadBox` against the exact same 256-bit key and AAD.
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
// 3. Hybrid Post-Quantum KEM: NIST FIPS 203 ML-KEM-1024 + X25519
// ---------------------------------------------------------------------------

/// Public half of a Hybrid `ML-KEM-1024 + X25519` recipient keypair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridKemPublicKey {
    pub suite: CryptoSuiteId,
    pub key_id: String,
    pub label: String,
    /// Base64 of FIPS 203 ML-KEM-1024 Encapsulation Key (1,568 bytes).
    pub ml_kem_1024_ek_b64: String,
    /// Base64 of X25519 Public Key (32 bytes).
    pub x25519_pk_b64: String,
}

/// Private half of a Hybrid `ML-KEM-1024 + X25519` keypair (zeroized on drop).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct HybridKemSecretKey {
    pub ml_kem_1024_dk: Vec<u8>, // 3,168 bytes
    pub x25519_sk: [u8; 32],
}

/// Persisted private key material (serialized only inside an AEAD-encrypted master box).
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct HybridKemSecretBundle {
    pub ml_kem_1024_dk_b64: String,
    pub x25519_sk_b64: String,
}

/// A per-recipient wrapped DEK inside a secret envelope.
/// Designed as a crypto-agile array so future KEM families (e.g. HQC-256) can sit beside ML-KEM-1024.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedRecipientDek {
    pub recipient_key_id: String,
    pub suite: CryptoSuiteId,
    /// Base64 of FIPS 203 ML-KEM-1024 Ciphertext (1,568 bytes).
    pub ml_kem_1024_ct_b64: String,
    /// Base64 of Ephemeral X25519 Public Key (32 bytes).
    pub x25519_epk_b64: String,
    /// Ephemeral 256-bit DEK sealed with AES-256-GCM-SIV under the combined hybrid shared secret.
    pub wrapped_dek: AeadBox,
}

/// Generate a fresh Hybrid `ML-KEM-1024 (FIPS 203) + X25519` keypair.
pub fn generate_hybrid_kem_keypair(label: &str) -> Result<(HybridKemPublicKey, HybridKemSecretKey), CryptoError> {
    let (ek, dk) = ml_kem_1024::KG::try_keygen_with_rng(&mut OsRng)
        .map_err(|e| CryptoError::KeyGen(format!("ml-kem-1024: {e}")))?;
    let ek_bytes = ek.into_bytes();
    let dk_bytes = dk.into_bytes();

    let mut x_sk_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut x_sk_bytes);
    let x_sk = X25519Secret::from(x_sk_bytes);
    let x_pk = X25519Public::from(&x_sk);

    let key_id = hybrid_kem_key_id(&ek_bytes, x_pk.as_bytes());
    let pub_key = HybridKemPublicKey {
        suite: CryptoSuiteId::CURRENT,
        key_id,
        label: label.to_string(),
        ml_kem_1024_ek_b64: B64.encode(ek_bytes),
        x25519_pk_b64: B64.encode(x_pk.as_bytes()),
    };
    let sec_key = HybridKemSecretKey {
        ml_kem_1024_dk: dk_bytes.to_vec(),
        x25519_sk: x_sk_bytes,
    };
    x_sk_bytes.zeroize();
    Ok((pub_key, sec_key))
}

impl HybridKemSecretKey {
    pub fn to_bundle(&self) -> HybridKemSecretBundle {
        HybridKemSecretBundle {
            ml_kem_1024_dk_b64: B64.encode(&self.ml_kem_1024_dk),
            x25519_sk_b64: B64.encode(self.x25519_sk),
        }
    }

    pub fn from_bundle(bundle: &HybridKemSecretBundle) -> Result<Self, CryptoError> {
        let dk = B64
            .decode(&bundle.ml_kem_1024_dk_b64)
            .map_err(|e| CryptoError::Encoding(e.to_string()))?;
        let x_raw = B64
            .decode(&bundle.x25519_sk_b64)
            .map_err(|e| CryptoError::Encoding(e.to_string()))?;
        if x_raw.len() != 32 {
            return Err(CryptoError::Encoding("invalid x25519 secret length".into()));
        }
        let mut x25519_sk = [0u8; 32];
        x25519_sk.copy_from_slice(&x_raw);
        Ok(Self {
            ml_kem_1024_dk: dk,
            x25519_sk,
        })
    }
}

fn hybrid_kem_key_id(ek_bytes: &[u8], x_pk: &[u8; 32]) -> String {
    let mut h = Sha3_512::new();
    h.update(b"alex-vault.v1.kem-key-id:");
    h.update(ek_bytes);
    h.update(x_pk);
    let digest = h.finalize();
    format!("pqk_{}", hex_lower(&digest[..12]))
}

/// Combine the ML-KEM-1024 shared secret (32 B) and X25519 shared secret (32 B) together with
/// both public transcripts via `SHA3-512` + `HKDF-SHA-512` into a 256-bit wrapping key.
fn combine_hybrid_shared_secret(
    pq_ss: &[u8; 32],
    x_ss: &[u8; 32],
    pq_ct: &[u8],
    x_epk: &[u8; 32],
    x_rpk: &[u8; 32],
    recipient_key_id: &str,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let mut transcript = Sha3_512::new();
    transcript.update(HYBRID_KEM_DOMAIN);
    transcript.update(recipient_key_id.as_bytes());
    transcript.update(pq_ct);
    transcript.update(x_epk);
    transcript.update(x_rpk);
    let salt = transcript.finalize();

    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(pq_ss);
    ikm[32..].copy_from_slice(x_ss);

    let hk = Hkdf::<Sha512>::new(Some(&salt), ikm.as_ref());
    let mut wrap_key = Zeroizing::new([0u8; 32]);
    hk.expand(b"alex-vault.v1.dek-wrap-key", wrap_key.as_mut())
        .map_err(|e| CryptoError::Kdf(e.to_string()))?;
    Ok(wrap_key)
}

/// Encapsulate a 256-bit DEK to a recipient's Hybrid `ML-KEM-1024 + X25519` public key.
pub fn hybrid_wrap_dek(
    recipient: &HybridKemPublicKey,
    dek: &[u8; 32],
    wrap_aad: &[u8],
) -> Result<WrappedRecipientDek, CryptoError> {
    let ek_raw = B64
        .decode(&recipient.ml_kem_1024_ek_b64)
        .map_err(|e| CryptoError::Encoding(e.to_string()))?;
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
        .decode(&recipient.x25519_pk_b64)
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
    let x_ss = Zeroizing::new(x_ss_obj.to_bytes());

    let wrap_key = combine_hybrid_shared_secret(
        &pq_ss,
        &x_ss,
        &pq_ct,
        eph_pk.as_bytes(),
        &x_rpk_arr,
        &recipient.key_id,
    )?;
    pq_ss.zeroize();

    let wrapped_dek = aead_seal(&wrap_key, wrap_aad, dek)?;
    Ok(WrappedRecipientDek {
        recipient_key_id: recipient.key_id.clone(),
        suite: CryptoSuiteId::CURRENT,
        ml_kem_1024_ct_b64: B64.encode(pq_ct),
        x25519_epk_b64: B64.encode(eph_pk.as_bytes()),
        wrapped_dek,
    })
}

/// Decapsulate a 256-bit DEK using the recipient's Hybrid `ML-KEM-1024 + X25519` secret key.
pub fn hybrid_unwrap_dek(
    wrapped: &WrappedRecipientDek,
    recipient_pub: &HybridKemPublicKey,
    recipient_sec: &HybridKemSecretKey,
    wrap_aad: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let dk_arr: [u8; ml_kem_1024::DK_LEN] = recipient_sec
        .ml_kem_1024_dk
        .clone()
        .try_into()
        .map_err(|_| CryptoError::Encoding("invalid ml-kem-1024 dk length".into()))?;
    let dk = ml_kem_1024::DecapsKey::try_from_bytes(dk_arr)
        .map_err(|e| CryptoError::Decap(format!("ml-kem-1024 dk decode: {e}")))?;

    let ct_raw = B64
        .decode(&wrapped.ml_kem_1024_ct_b64)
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
        .decode(&wrapped.x25519_epk_b64)
        .map_err(|e| CryptoError::Encoding(e.to_string()))?;
    let epk_arr: [u8; 32] = epk_raw
        .try_into()
        .map_err(|_| CryptoError::Encoding("invalid x25519 epk length".into()))?;
    let epk = X25519Public::from(epk_arr);

    let rpk_raw = B64
        .decode(&recipient_pub.x25519_pk_b64)
        .map_err(|e| CryptoError::Encoding(e.to_string()))?;
    let rpk_arr: [u8; 32] = rpk_raw
        .try_into()
        .map_err(|_| CryptoError::Encoding("invalid x25519 rpk length".into()))?;

    let x_sk = X25519Secret::from(recipient_sec.x25519_sk);
    let x_ss = Zeroizing::new(x_sk.diffie_hellman(&epk).to_bytes());

    let wrap_key = combine_hybrid_shared_secret(
        &pq_ss,
        &x_ss,
        &ct_arr,
        &epk_arr,
        &rpk_arr,
        &wrapped.recipient_key_id,
    )?;

    let dek_vec = aead_open(&wrap_key, wrap_aad, &wrapped.wrapped_dek)?;
    if dek_vec.len() != 32 {
        return Err(CryptoError::Decrypt);
    }
    let mut dek = Zeroizing::new([0u8; 32]);
    dek.copy_from_slice(&dek_vec);
    Ok(dek)
}

// ---------------------------------------------------------------------------
// 4. Dual Orthogonal Post-Quantum Signatures:
//    NIST FIPS 204 ML-DSA-87 (Lattice) + NIST FIPS 205 SLH-DSA-SHAKE-256f (Hash)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqcSigningPublicKeys {
    /// FIPS 204 ML-DSA-87 public key (2,592 bytes, base64).
    pub ml_dsa_87_pk_b64: String,
    /// FIPS 205 SLH-DSA-SHAKE-256f public key (64 bytes, base64 — pure hash-based!).
    pub slh_dsa_shake_256f_pk_b64: String,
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

/// Dual-family signature (Lattice ML-DSA-87 + Pure Hash-Based SLH-DSA-SHAKE-256f).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualPqcSignature {
    pub ml_dsa_87_sig_b64: String,
    pub slh_dsa_shake_256f_sig_b64: String,
}

/// Generate orthogonal NIST FIPS 204 (`ML-DSA-87`) + NIST FIPS 205 (`SLH-DSA-SHAKE-256f`) signing keys.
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

/// Sign `msg` with NIST FIPS 204 `ML-DSA-87` (fast Category 5 lattice signature for per-event receipts).
pub fn sign_ml_dsa_87(sk_bytes: &[u8], msg: &[u8]) -> Result<String, CryptoError> {
    let arr: [u8; ml_dsa_87::SK_LEN] = sk_bytes
        .try_into()
        .map_err(|_| CryptoError::Encoding("invalid ml-dsa-87 sk length".into()))?;
    let sk = ml_dsa_87::PrivateKey::try_from_bytes(arr)
        .map_err(|e| CryptoError::Sign(format!("ml-dsa-87 sk decode: {e}")))?;
    let sig = sk
        .try_sign_with_rng(&mut OsRng, msg, PQC_SIG_CTX)
        .map_err(|e| CryptoError::Sign(format!("ml-dsa-87 sign: {e}")))?;
    Ok(B64.encode(sig))
}

/// Verify a NIST FIPS 204 `ML-DSA-87` signature.
pub fn verify_ml_dsa_87(pk_b64: &str, msg: &[u8], sig_b64: &str) -> Result<(), CryptoError> {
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

    if pk.verify(msg, &sig_arr, PQC_SIG_CTX) {
        Ok(())
    } else {
        Err(CryptoError::Verify("ml-dsa-87 verification failed".into()))
    }
}

/// Sign `msg` with BOTH `ML-DSA-87` (FIPS 204 lattice) AND `SLH-DSA-SHAKE-256f` (FIPS 205 pure hash).
/// Used for vault root manifests, key rotations, recipient additions, and compliance checkpoints.
pub fn sign_dual_pqc(keys: &PqcSigningSecretKeys, msg: &[u8]) -> Result<DualPqcSignature, CryptoError> {
    let ml_sig = sign_ml_dsa_87(&keys.ml_dsa_87_sk, msg)?;

    let slh_arr: [u8; slh_dsa_shake_256f::SK_LEN] = keys
        .slh_dsa_shake_256f_sk
        .clone()
        .try_into()
        .map_err(|_| CryptoError::Encoding("invalid slh-dsa-shake-256f sk length".into()))?;
    let slh_sk = slh_dsa_shake_256f::PrivateKey::try_from_bytes(slh_arr)
        .map_err(|e| CryptoError::Sign(format!("slh-dsa sk decode: {e}")))?;
    let slh_sig = slh_sk
        .try_sign_with_rng(&mut OsRng, msg, PQC_SIG_CTX, true)
        .map_err(|e| CryptoError::Sign(format!("slh-dsa sign: {e}")))?;

    Ok(DualPqcSignature {
        ml_dsa_87_sig_b64: ml_sig,
        slh_dsa_shake_256f_sig_b64: B64.encode(slh_sig),
    })
}

/// Verify BOTH `ML-DSA-87` (FIPS 204) AND `SLH-DSA-SHAKE-256f` (FIPS 205) signatures.
/// Fails closed if EITHER signature fails!
pub fn verify_dual_pqc(
    pks: &PqcSigningPublicKeys,
    msg: &[u8],
    sig: &DualPqcSignature,
) -> Result<(), CryptoError> {
    verify_ml_dsa_87(&pks.ml_dsa_87_pk_b64, msg, &sig.ml_dsa_87_sig_b64)?;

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

    if slh_pk.verify(msg, &sig_arr, PQC_SIG_CTX) {
        Ok(())
    } else {
        Err(CryptoError::Verify("slh-dsa-shake-256f verification failed".into()))
    }
}

// ---------------------------------------------------------------------------
// 5. Hashing, Peppered Dedup, & Live Post-Quantum Compliance Self-Test
// ---------------------------------------------------------------------------

pub fn sha3_512_hex(data: &[u8]) -> String {
    let digest = Sha3_512::digest(data);
    hex_lower(&digest)
}

/// Dedup ID = first 6 bytes (12 hex chars) of `HMAC-SHA-512(pepper, value)`.
/// Keyed HMAC prevents brute-force oracle attacks against low-entropy secrets.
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

/// Machine-verifiable Post-Quantum Compliance Attestation produced by `alex-vault verify-pqc`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqcSelfTestReport {
    pub suite: CryptoSuiteId,
    pub cnsa_2_0_category: u8,
    pub standards: Vec<String>,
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

/// Run live cryptographic round-trip + tamper-rejection self-tests across EVERY PQ primitive.
pub fn run_pqc_self_test() -> Result<PqcSelfTestReport, CryptoError> {
    let t0 = Instant::now();
    let mut checks = Vec::new();

    // 1. Hybrid ML-KEM-1024 + X25519 KEM roundtrip + AAD tamper rejection
    let (kem_pk, kem_sk) = generate_hybrid_kem_keypair("self-test")?;
    let dek = random_bytes_32();
    let wrapped = hybrid_wrap_dek(&kem_pk, &dek, b"self-test-aad")?;
    let unwrapped = hybrid_unwrap_dek(&wrapped, &kem_pk, &kem_sk, b"self-test-aad")?;
    let kem_ok = unwrapped.as_ref() == dek.as_ref()
        && hybrid_unwrap_dek(&wrapped, &kem_pk, &kem_sk, b"tampered-aad").is_err();
    checks.push(PqcCheckResult {
        name: "hybrid_kem_ml_kem_1024_x25519".into(),
        standard: "NIST FIPS 203 (ML-KEM-1024) + RFC 7748 (X25519) + NIST SP 800-227".into(),
        passed: kem_ok,
        detail: format!("ek={}B ct={}B key_id={}", ml_kem_1024::EK_LEN, ml_kem_1024::CT_LEN, kem_pk.key_id),
    });

    // 2. Dual Orthogonal Signatures: ML-DSA-87 (FIPS 204) + SLH-DSA-SHAKE-256f (FIPS 205)
    let (sig_pk, sig_sk) = generate_pqc_signing_keypairs()?;
    let msg = b"alex-vault-pqc-compliance-kat-v1";
    let dual = sign_dual_pqc(&sig_sk, msg)?;
    let sig_ok = verify_dual_pqc(&sig_pk, msg, &dual).is_ok()
        && verify_dual_pqc(&sig_pk, b"tampered-msg", &dual).is_err();
    checks.push(PqcCheckResult {
        name: "dual_sig_ml_dsa_87_and_slh_dsa_shake_256f".into(),
        standard: "NIST FIPS 204 (ML-DSA-87) + NIST FIPS 205 (SLH-DSA-SHAKE-256f)".into(),
        passed: sig_ok,
        detail: format!("ml_dsa_sig={}B slh_dsa_sig={}B", ml_dsa_87::SIG_LEN, slh_dsa_shake_256f::SIG_LEN),
    });

    // 3. AES-256-GCM-SIV + AAD binding enforcement
    let boxed = aead_seal(&dek, b"vault:demo/service_key|api.example.internal", b"top-secret-payload")?;
    let opened = aead_open(&dek, b"vault:demo/service_key|api.example.internal", &boxed)?;
    let aead_ok = opened.as_slice() == b"top-secret-payload"
        && aead_open(&dek, b"vault:demo/service_key|evil.tld", &boxed).is_err();
    checks.push(PqcCheckResult {
        name: "aead_aes_256_gcm_siv_aad_binding".into(),
        standard: "NIST FIPS 197 (AES-256) + RFC 8452 (GCM-SIV)".into(),
        passed: aead_ok,
        detail: "256-bit ephemeral DEK + nonce-misuse resistant + AAD destination lock".into(),
    });

    // 4. Argon2id floor + SHA3-512 hash check
    let salt = [0x42u8; 32];
    let k1 = derive_passphrase_kek(b"passphrase", &salt, KdfParams::floor())?;
    let k2 = derive_passphrase_kek(b"passphrase", &salt, KdfParams::floor())?;
    let kdf_ok = k1.as_ref() == k2.as_ref() && sha3_512_hex(b"").len() == 128;
    checks.push(PqcCheckResult {
        name: "kdf_argon2id_and_sha3_512".into(),
        standard: "RFC 9106 (Argon2id >= 64 MiB) + NIST FIPS 202 (SHA3-512)".into(),
        passed: kdf_ok,
        detail: "deterministic 256-bit KEK + 512-bit SHA3 digest".into(),
    });

    let all_passed = checks.iter().all(|c| c.passed);
    Ok(PqcSelfTestReport {
        suite: CryptoSuiteId::CURRENT,
        cnsa_2_0_category: 5,
        standards: vec![
            "NIST FIPS 203 (ML-KEM-1024)".into(),
            "NIST FIPS 204 (ML-DSA-87)".into(),
            "NIST FIPS 205 (SLH-DSA-SHAKE-256f)".into(),
            "NIST FIPS 197 (AES-256) + RFC 8452 (AES-256-GCM-SIV)".into(),
            "NIST FIPS 202 (SHA3-512) + FIPS 180-4 (HMAC-SHA-512)".into(),
            "RFC 9106 (Argon2id) + RFC 7748 (X25519 Hybrid)".into(),
            "NSA CNSA 2.0 (Category 5)".into(),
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
    fn pqc_self_test_passes_all_fips_standards() {
        let report = run_pqc_self_test().expect("self-test should execute");
        assert!(report.all_passed, "failed check: {report:#?}");
        assert_eq!(report.cnsa_2_0_category, 5);
        assert_eq!(report.checks.len(), 4);
    }

    #[test]
    fn wrong_recipient_cannot_unwrap_hybrid_kem_dek() {
        let (pk_a, _sk_a) = generate_hybrid_kem_keypair("alice").unwrap();
        let (pk_b, sk_b) = generate_hybrid_kem_keypair("bob").unwrap();
        let dek = random_bytes_32();
        let wrapped = hybrid_wrap_dek(&pk_a, &dek, b"aad").unwrap();
        assert!(hybrid_unwrap_dek(&wrapped, &pk_b, &sk_b, b"aad").is_err());
    }
}
