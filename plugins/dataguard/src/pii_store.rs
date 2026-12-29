//! Platform-Wide Governed PII Pseudonymization Store & Automagik ID Temporary Reveal (RFC 0005).
//!
//! 100% clean-room Apache-2.0 Rust implementation built on `alex-vault` (`alex-pqc-v1`) and
//! `aws-lc-rs`, adding zero third-party dependencies and zero Core bloat (`RING_ZERO=OK`).
//!
//! Security invariants enforced at the cryptographic boundary:
//! 1. **Per-tenant key custody (`ZeroizeOnDrop`):** Each tenant owns freshly minted 256-bit
//!    `aes_key` + `pepper`, sealed under the store's master custody key with canonical AAD
//!    (`CanonEncoder("alex-dataguard.v1.tenant-keys")`). No raw tenant key or signing secret key
//!    is ever persisted on disk in plaintext.
//! 2. **AAD-bound mapping entries (`AES-256-GCM-SIV`):** Every mapping seals plaintext under the
//!    tenant's `aes_key` with canonical AAD (`CanonEncoder("alex-dataguard.v1.pii-entry")`)
//!    binding `(tenant_id, conversation_hmac, tag, category, expires_at_unix)`. Any cross-tenant
//!    swap, cross-conversation transplant, tag/category substitution, or on-disk TTL extension
//!    fails AEAD authentication immediately.
//! 3. **Collision-safe deterministic tagging & TTL expiry:** Base `[PII_<CAT>_<12HEX>]` tags
//!    never overwrite a live incumbent holding a different normalized plaintext; collisions extend
//!    deterministically (`+2` hex chars per hop up to 64 attempts) and record plaintext-free
//!    `CollisionFlag` metadata. Expired entries resolve strictly as `unmatched`.
//! 4. **Automagik ID cryptographic viewer identity:** Registered viewers bind `(automagik_sub,
//!    key_alg, public_key_b64)` into a canonical `aid1:<32-hex>` fingerprint, with explicit
//!    non-empty tenant allowlists, optional category allowlists, and a hard 300s TTL ceiling.
//! 5. **Blind calibration hard veto:** Both `context_mode == "blind_calibration"` and conversations
//!    marked `blind = true` at scrub time are hard-refused before decryption.
//! 6. **Fail-closed audit-before-decrypt:** Every reveal verifies the existing `SHA3-512` +
//!    `ML-DSA-87` (`SigDomain::PiiReceipt`) ledger chain, persists the anti-replay nonce, and
//!    atomically appends + `fsync`s the signed `pii.reveal` receipt **BEFORE** calling `aead_open`.
//!    If the ledger cannot be written or its existing chain is broken, decryption is aborted and
//!    zero plaintext is released.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use alex_vault::canon::{CanonEncoder, sha3_256};
use alex_vault::crypto::{
    AeadBox, KdfParams, PqcSigningPublicKeys, PqcSigningSecretBundle, PqcSigningSecretKeys,
    SigDomain, aead_open, aead_seal, derive_owner_kek, generate_pqc_signing_keypairs, hex_lower,
    random_bytes_32, sha3_512_hex, sign_ml_dsa_87, verify_ml_dsa_87,
};
use alex_vault::store::write_private_atomic;
use aws_lc_rs::constant_time;
use aws_lc_rs::hmac;
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, UnparsedPublicKey};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use regex::Regex;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::belt::{
    CAT_API_KEY, CAT_CARD, CAT_CEP, CAT_CNPJ, CAT_CNS, CAT_CPF, CAT_CUSTOM, CAT_EMAIL, CAT_PERSON,
    CAT_PHONE, CAT_PIX, Detection, canonical_category, detect_filtered,
};
use crate::detect::{Confidence, scan as scan_secrets};
use crate::tag::{canon, normalize};

pub const STORE_SCHEMA: &str = "alex.dataguard.pii-store.v1";
pub const MAX_REVEAL_TTL_SECS: u64 = 300;
pub const DEFAULT_REVEAL_TTL_SECS: u64 = 60;
pub const DEFAULT_MAPPING_TTL_SECS: u64 = 86_400 * 30;
pub const MAX_TAGS_PER_REVEAL: usize = 32;
pub const MAX_CLOCK_SKEW_SECS: u64 = 60;
pub const MIN_REASON_LEN: usize = 8;
pub const MAX_REASON_LEN: usize = 240;
pub const MIN_NONCE_LEN: usize = 16;
pub const MAX_NONCE_LEN: usize = 256;
pub const MAX_COLLISION_ATTEMPTS: u32 = 64;
pub const ML_DSA_87_PK_LEN: usize = 2592;
pub const ED25519_PK_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;

pub const GENESIS_HASH: &str = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

pub const EVENT_SCRUB: &str = "pii.scrub";
pub const EVENT_REVEAL: &str = "pii.reveal";
pub const EVENT_REVEAL_DENIED: &str = "pii.reveal_denied";
pub const EVENT_PURGE: &str = "pii.purge";
pub const EVENT_VIEWER_REGISTER: &str = "pii.viewer_register";
pub const EVENT_VIEWER_REVOKE: &str = "pii.viewer_revoke";
pub const EVENT_HWM_BIND: &str = "pii.hwm_bind";
pub const EVENT_HWM_REBASELINE: &str = "pii.hwm_rebaseline";

const META_FILE: &str = "store.meta.json";
const MAPPINGS_FILE: &str = "mappings.json";
const REVIEWERS_FILE: &str = "reviewers.json";
const NONCES_FILE: &str = "nonces.json";
const RECEIPTS_FILE: &str = "pii_receipts.jsonl";
const HEAD_FILE: &str = "ledger.head.json";
const HEAD_PENDING_FILE: &str = "ledger.head.pending.json";
const PURGE_INTENT_FILE: &str = "purge.intent.json";
const LOCK_FILE: &str = "store.lock";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PiiStoreError {
    StoreAlreadyExists(String),
    StoreNotFound(String),
    InvalidMasterKey(String),
    TenantNotFound(String),
    TenantAlreadyExists(String),
    InvalidInput(String),
    CollisionExhausted { category: String, base_tag: String },
    BlindCalibrationForbidden,
    InvalidTagScope(String),
    InvalidReason(String),
    PiiInReason { categories: Vec<String> },
    InvalidTtl(String),
    ExpiredOrFutureRequest { now: u64, issued_at: u64 },
    ViewerNotFound(String),
    FingerprintMismatch,
    TenantForbidden { tenant_id: String },
    CategoryForbidden { category: String },
    InvalidNonce(String),
    ReplayDetected,
    InvalidSignature(String),
    MappingExpiredBeforeDecrypt { expired_tags: Vec<String> },
    RollbackDetected(String),
    AuditWriteFailed(String),
    Crypto(String),
    Io(String),
    Format(String),
}

impl PiiStoreError {
    /// Stable machine-readable denial code recorded in `pii.reveal_denied` receipts.
    pub fn denial_code(&self) -> Option<&'static str> {
        match self {
            Self::BlindCalibrationForbidden => Some("BLIND_CALIBRATION_FORBIDDEN"),
            Self::InvalidTagScope(_) => Some("INVALID_TAG_SCOPE"),
            Self::InvalidReason(_) => Some("INVALID_REASON"),
            Self::PiiInReason { .. } => Some("PII_IN_REASON"),
            Self::InvalidTtl(_) => Some("INVALID_TTL"),
            Self::ExpiredOrFutureRequest { .. } => Some("EXPIRED_OR_FUTURE_REQUEST"),
            Self::ViewerNotFound(_) => Some("VIEWER_NOT_FOUND"),
            Self::FingerprintMismatch => Some("FINGERPRINT_MISMATCH"),
            Self::TenantForbidden { .. } => Some("TENANT_FORBIDDEN"),
            Self::CategoryForbidden { .. } => Some("CATEGORY_FORBIDDEN"),
            Self::InvalidNonce(_) => Some("INVALID_NONCE"),
            Self::ReplayDetected => Some("REPLAY_DETECTED"),
            Self::InvalidSignature(_) => Some("INVALID_SIGNATURE"),
            Self::TenantNotFound(_) => Some("TENANT_NOT_FOUND"),
            Self::MappingExpiredBeforeDecrypt { .. } => Some("MAPPING_EXPIRED_BEFORE_DECRYPT"),
            _ => None,
        }
    }
}

impl fmt::Display for PiiStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StoreAlreadyExists(p) => write!(f, "PII store already exists at {p}"),
            Self::StoreNotFound(p) => write!(f, "PII store not found at {p}"),
            Self::InvalidMasterKey(m) => write!(f, "invalid master custody key: {m}"),
            Self::TenantNotFound(t) => write!(f, "tenant `{t}` is not provisioned in this store"),
            Self::TenantAlreadyExists(t) => write!(f, "tenant `{t}` already exists in this store"),
            Self::InvalidInput(m) => write!(f, "invalid input: {m}"),
            Self::CollisionExhausted { category, base_tag } => write!(
                f,
                "collision resolution exhausted after {MAX_COLLISION_ATTEMPTS} attempts for category `{category}` base `{base_tag}`"
            ),
            Self::BlindCalibrationForbidden => {
                write!(f, "reveal hard-refused: blind calibration context is strictly blind")
            }
            Self::InvalidTagScope(m) => write!(f, "invalid reveal tag scope: {m}"),
            Self::InvalidReason(m) => write!(f, "invalid reveal reason: {m}"),
            Self::PiiInReason { categories } => write!(
                f,
                "reveal refused: reason field triggered deterministic PII detection ({})",
                categories.join(", ")
            ),
            Self::InvalidTtl(m) => write!(f, "invalid reveal TTL: {m}"),
            Self::ExpiredOrFutureRequest { now, issued_at } => write!(
                f,
                "reveal request timestamp outside allowed ±{MAX_CLOCK_SKEW_SECS}s skew (now={now}, issued_at={issued_at})"
            ),
            Self::ViewerNotFound(fp) => write!(f, "unregistered Automagik ID viewer `{fp}`"),
            Self::FingerprintMismatch => write!(f, "viewer Automagik ID fingerprint verification failed"),
            Self::TenantForbidden { tenant_id } => {
                write!(f, "viewer is not authorized for tenant `{tenant_id}`")
            }
            Self::CategoryForbidden { category } => {
                write!(f, "viewer is not authorized to reveal category `{category}`")
            }
            Self::InvalidNonce(m) => write!(f, "invalid anti-replay nonce: {m}"),
            Self::ReplayDetected => write!(f, "reveal request rejected: anti-replay nonce already consumed"),
            Self::InvalidSignature(m) => write!(f, "reveal request signature invalid: {m}"),
            Self::MappingExpiredBeforeDecrypt { expired_tags } => write!(
                f,
                "reveal aborted before decrypt: mapping(s) expired during audit wait ({})",
                expired_tags.join(", ")
            ),
            Self::RollbackDetected(m) => {
                write!(f, "store rollback detected against out-of-store high-water mark: {m}")
            }
            Self::AuditWriteFailed(m) => {
                write!(f, "fail-closed audit-before-decrypt aborted reveal: {m}")
            }
            Self::Crypto(m) => write!(f, "cryptographic failure: {m}"),
            Self::Io(m) => write!(f, "storage I/O failure: {m}"),
            Self::Format(m) => write!(f, "store format error: {m}"),
        }
    }
}

impl std::error::Error for PiiStoreError {}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Key Material, Metadata & AAD Framing
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum MasterKeyMode {
    KeyFile,
    PassphraseKdf {
        salt_b64: String,
        kdf_params: KdfParams,
        #[serde(default)]
        uses_device_factor: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreMeta {
    pub schema: String,
    pub store_id: String,
    pub created_at_unix: u64,
    pub key_mode: MasterKeyMode,
    pub signing_pks: PqcSigningPublicKeys,
    pub sealed_signing_sk: AeadBox,
    #[serde(default)]
    pub sealed_tenants: BTreeMap<String, AeadBox>,
}

/// Per-tenant cryptographic custody keys, always wiped in RAM on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct TenantKeyMaterial {
    pub aes_key: [u8; 32],
    pub pepper: [u8; 32],
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct TenantKeyBundle {
    aes_key_b64: String,
    pepper_b64: String,
}

impl TenantKeyMaterial {
    pub fn generate() -> Self {
        let aes = random_bytes_32();
        let pep = random_bytes_32();
        Self {
            aes_key: *aes,
            pepper: *pep,
        }
    }

    fn to_bundle(&self) -> TenantKeyBundle {
        TenantKeyBundle {
            aes_key_b64: B64.encode(self.aes_key),
            pepper_b64: B64.encode(self.pepper),
        }
    }

    fn from_bundle(bundle: &TenantKeyBundle) -> Result<Self, PiiStoreError> {
        let aes_raw = Zeroizing::new(
            B64.decode(&bundle.aes_key_b64)
                .map_err(|e| PiiStoreError::Crypto(format!("tenant aes_key decode: {e}")))?,
        );
        let aes_key: [u8; 32] = aes_raw
            .as_slice()
            .try_into()
            .map_err(|_| PiiStoreError::Crypto("invalid tenant aes_key length".into()))?;
        let pep_raw = Zeroizing::new(
            B64.decode(&bundle.pepper_b64)
                .map_err(|e| PiiStoreError::Crypto(format!("tenant pepper decode: {e}")))?,
        );
        let pepper: [u8; 32] = pep_raw
            .as_slice()
            .try_into()
            .map_err(|_| PiiStoreError::Crypto("invalid tenant pepper length".into()))?;
        Ok(Self { aes_key, pepper })
    }
}

pub fn tenant_key_aad(store_id: &str, tenant_id: &str) -> Vec<u8> {
    let mut enc = CanonEncoder::new("alex-dataguard.v1.tenant-keys");
    enc.field_str(1, store_id);
    enc.field_str(2, tenant_id);
    enc.into_bytes()
}

pub fn ledger_signer_aad(store_id: &str, signing_pks: &PqcSigningPublicKeys) -> Vec<u8> {
    let mut enc = CanonEncoder::new("alex-dataguard.v1.ledger-signer");
    enc.field_str(1, store_id);
    enc.field_str(2, &signing_pks.canonical_hash_hex());
    enc.into_bytes()
}

pub fn mapping_entry_aad(
    tenant_id: &str,
    conversation_hmac: &str,
    tag: &str,
    category: &str,
    expires_at_unix: u64,
    covered_categories: &[String],
    blind: bool,
) -> Vec<u8> {
    let mut enc = CanonEncoder::new("alex-dataguard.v1.pii-entry");
    enc.field_str(1, tenant_id);
    enc.field_str(2, conversation_hmac);
    enc.field_str(3, tag);
    enc.field_str(4, category);
    enc.field_u64(5, expires_at_unix);
    if !covered_categories.is_empty() {
        enc.field_str_list(6, covered_categories);
    }
    if blind {
        enc.field_u64(7, 1);
    }
    enc.into_bytes()
}

// ---------------------------------------------------------------------------
// Mapping Database, Collisions & Scrubbing Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MappingDatabase {
    /// tenant_id -> conversation_hmac -> canonical_tag -> StoredMapping
    #[serde(default)]
    pub tenants: BTreeMap<String, BTreeMap<String, BTreeMap<String, StoredMapping>>>,
    /// tenant_id -> set of blind calibration conversation_hmacs (hard-refused on reveal)
    #[serde(default)]
    pub blind_conversations: BTreeMap<String, BTreeSet<String>>,
    /// Monotonic generation counter bound into both `blind_set_mac_hex` and signed `ledger.head.json`
    /// so rolling back `mappings.json` to an older validly-MACed blind set fails closed (R1).
    #[serde(default)]
    pub blind_generation: u64,
    /// Master-key-derived HMAC-SHA256 authenticating `(blind_generation, blind_conversations)`.
    #[serde(default)]
    pub blind_set_mac_hex: String,
}

impl MappingDatabase {
    pub fn is_blind(&self, tenant_id: &str, conversation_hmac: &str) -> bool {
        self.blind_conversations
            .get(tenant_id)
            .is_some_and(|convs| convs.contains(conversation_hmac))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredMapping {
    pub tenant_id: String,
    pub conversation_hmac: String,
    pub tag: String,
    pub category: String,
    /// Additional overlapping PII categories covered by this span (all must be authorized on reveal).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub covered_categories: Vec<String>,
    /// True when scrubbed inside a blind-calibration conversation; cryptographically bound in AEAD AAD.
    #[serde(default, skip_serializing_if = "is_false")]
    pub blind: bool,
    pub created_at_unix: u64,
    /// `0` = no expiry; otherwise expired when `now >= expires_at_unix`.
    pub expires_at_unix: u64,
    /// Salted constant-time comparison MAC: `HMAC-SHA256(pepper, "cmp:" || category || "\0" || norm)`.
    pub value_mac_hex: String,
    /// AES-256-GCM-SIV ciphertext binding `(tenant_id, conversation_hmac, tag, category, expires_at_unix, covered_categories, blind)`.
    pub sealed_value: AeadBox,
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl StoredMapping {
    pub fn is_expired_at(&self, now: u64) -> bool {
        self.expires_at_unix > 0 && now >= self.expires_at_unix
    }

    /// All categories that a viewer must be authorized to reveal for this mapping entry.
    pub fn effective_categories(&self) -> Vec<&str> {
        let mut cats = Vec::with_capacity(1 + self.covered_categories.len());
        cats.push(self.category.as_str());
        for c in &self.covered_categories {
            if !cats.contains(&c.as_str()) {
                cats.push(c.as_str());
            }
        }
        cats
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollisionFlag {
    pub base_tag: String,
    pub resolved_tag: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutResult {
    pub tag: String,
    pub category: String,
    pub reused: bool,
    pub collision: Option<CollisionFlag>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrubRedaction {
    pub tag: String,
    pub category: String,
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScrubSummary {
    pub scrubbed_text: String,
    pub tenant_id: String,
    pub conversation_hmac: String,
    pub blind: bool,
    pub tag_count: usize,
    pub category_counts: BTreeMap<String, u64>,
    pub tags: Vec<String>,
    pub collision_flags: Vec<CollisionFlag>,
    pub redactions: Vec<ScrubRedaction>,
    pub receipt_seq: u64,
    pub receipt_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PurgeReport {
    pub tenant_id: String,
    pub purged_count: u64,
    pub category_counts: BTreeMap<String, u64>,
    pub receipt_seq: u64,
    pub receipt_hash: String,
}

// ---------------------------------------------------------------------------
// Automagik ID Viewer Registry & Signed Reveal Grant
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ViewerKeyAlg {
    #[serde(rename = "ed25519")]
    Ed25519,
    #[serde(rename = "ml-dsa-87")]
    MlDsa87,
}

impl ViewerKeyAlg {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::MlDsa87 => "ml-dsa-87",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, PiiStoreError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ed25519" => Ok(Self::Ed25519),
            "ml-dsa-87" | "ml_dsa_87" | "mldsa87" => Ok(Self::MlDsa87),
            other => Err(PiiStoreError::InvalidInput(format!(
                "unsupported viewer key algorithm `{other}` (expected `ed25519` or `ml-dsa-87`)"
            ))),
        }
    }

    pub fn expected_pk_len(self) -> usize {
        match self {
            Self::Ed25519 => ED25519_PK_LEN,
            Self::MlDsa87 => ML_DSA_87_PK_LEN,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewerRecord {
    pub automagik_sub: String,
    pub key_alg: ViewerKeyAlg,
    pub public_key_b64: String,
    pub viewer_fingerprint: String,
    pub allowed_tenants: Vec<String>,
    #[serde(default)]
    pub allowed_categories: Vec<String>,
    pub max_ttl_secs: u64,
    pub registered_at_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ViewerRevokeReport {
    pub viewer_fingerprint: String,
    pub automagik_sub: String,
    pub receipt_seq: u64,
    pub receipt_hash: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ReviewerRegistry {
    #[serde(default)]
    viewers: BTreeMap<String, ViewerRecord>,
    /// Monotonic generation counter bound into both `mac_hex` and signed `ledger.head.json`
    /// so restoring an older validly-MACed `reviewers.json` cannot undo a revoke (R1).
    #[serde(default)]
    generation: u64,
    /// Master-key-derived HMAC-SHA256 authenticating `(generation, viewers)` against tampering.
    #[serde(default)]
    mac_hex: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ConsumedNonces {
    #[serde(default)]
    nonces: BTreeMap<String, u64>,
    /// Nonces for which a `REPLAY_DETECTED` denial receipt has already been recorded so repeated
    /// replays of the same captured request within ±60s emit at most one denial receipt (E3).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    replay_denied_nonces: BTreeSet<String>,
    /// Master-key-derived HMAC-SHA256 authenticating consumed anti-replay nonces against tampering.
    #[serde(default)]
    mac_hex: String,
}

/// Out-of-store monotonic high-water mark (Gate B Option A) held outside `store_dir` in a separate
/// trust domain. Refuses service if a coherent snapshot rollback, history fork, or wrong-HWM swap
/// moves `(hwm_id, seq, head_hash, reviewers_gen, blind_gen)` backwards or diverges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HighWaterMark {
    pub store_id: String,
    /// Immutable 128-bit lowercase hex identity bound into both `mac_hex` and signed
    /// `ledger.head.json` so a store can only advance against its single bound HWM (A7).
    #[serde(default)]
    pub hwm_id: String,
    pub seq: u64,
    pub head_hash: String,
    pub reviewers_gen: u64,
    pub blind_gen: u64,
    pub mac_hex: String,
}

fn generate_hwm_id() -> String {
    let bytes = random_bytes_32();
    hex_lower(&bytes[..16])
}

fn is_valid_hwm_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn compute_hwm_mac_hex(
    master_key: &[u8; 32],
    store_id: &str,
    hwm_id: &str,
    seq: u64,
    head_hash: &str,
    reviewers_gen: u64,
    blind_gen: u64,
) -> String {
    let mac_key = derive_state_mac_key(master_key, store_id, "high_water_mark");
    let mut enc = CanonEncoder::new("alex-dataguard.v1.high-water-mark-mac");
    enc.field_str(1, store_id);
    enc.field_u64(2, seq);
    enc.field_str(3, head_hash);
    enc.field_u64(4, reviewers_gen);
    enc.field_u64(5, blind_gen);
    enc.field_str(6, hwm_id);
    hmac_sha256_hex(&mac_key, &enc.into_bytes())
}

fn compute_purge_intent_mac_hex(
    master_key: &[u8; 32],
    store_id: &str,
    intent: &PurgeIntent,
) -> String {
    let mac_key = derive_state_mac_key(master_key, store_id, "purge_intent");
    let mut enc = CanonEncoder::new("alex-dataguard.v1.purge-intent-mac");
    enc.field_str(1, store_id);
    enc.field_str(2, &intent.tenant_id);
    enc.field_u64(3, intent.ts);
    enc.field_u64(4, if intent.mappings_deleted { 1 } else { 0 });

    let mut targets_buf = Vec::new();
    let targets_len: u32 = intent
        .targets
        .len()
        .try_into()
        .expect("purge targets exceeds u32::MAX");
    targets_buf.extend_from_slice(&targets_len.to_be_bytes());
    for (conv, key) in &intent.targets {
        let cb = conv.as_bytes();
        let clen: u32 = cb.len().try_into().expect("conv len exceeds u32::MAX");
        targets_buf.extend_from_slice(&clen.to_be_bytes());
        targets_buf.extend_from_slice(cb);
        let kb = key.as_bytes();
        let klen: u32 = kb.len().try_into().expect("key len exceeds u32::MAX");
        targets_buf.extend_from_slice(&klen.to_be_bytes());
        targets_buf.extend_from_slice(kb);
    }
    enc.field_bytes(5, &targets_buf);

    let mut details_buf = Vec::new();
    let details_len: u32 = intent
        .target_details
        .len()
        .try_into()
        .expect("purge target_details exceeds u32::MAX");
    details_buf.extend_from_slice(&details_len.to_be_bytes());
    for d in &intent.target_details {
        for part in [&d.conv_hmac, &d.key, &d.category, &d.tag] {
            let pb = part.as_bytes();
            let plen: u32 = pb.len().try_into().expect("detail part len exceeds u32::MAX");
            details_buf.extend_from_slice(&plen.to_be_bytes());
            details_buf.extend_from_slice(pb);
        }
    }
    enc.field_bytes(6, &details_buf);
    encode_category_counts(&mut enc, 7, &intent.category_counts);
    enc.field_str_list(8, &intent.purged_tags);
    hmac_sha256_hex(&mac_key, &enc.into_bytes())
}

fn derive_state_mac_key(
    master_key: &[u8; 32],
    store_id: &str,
    purpose: &str,
) -> Zeroizing<[u8; 32]> {
    let mut enc = CanonEncoder::new("alex-dataguard.v1.state-mac-key");
    enc.field_bytes(1, master_key);
    enc.field_str(2, store_id);
    enc.field_str(3, purpose);
    Zeroizing::new(sha3_256(&enc.into_bytes()))
}

fn hmac_sha256_hex(key_bytes: &[u8; 32], payload: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key_bytes);
    hex_lower(hmac::sign(&key, payload).as_ref())
}

fn compute_reviewers_mac_hex(
    master_key: &[u8; 32],
    store_id: &str,
    generation: u64,
    viewers: &BTreeMap<String, ViewerRecord>,
) -> String {
    let mac_key = derive_state_mac_key(master_key, store_id, "reviewers");
    let mut enc = CanonEncoder::new("alex-dataguard.v1.reviewers-mac");
    enc.field_str(1, store_id);
    enc.field_u64(2, viewers.len() as u64);
    enc.field_u64(3, generation);
    let mut idx = 10u16;
    for (fp, rec) in viewers {
        let mut inner = CanonEncoder::new("alex-dataguard.v1.viewer-entry");
        inner.field_str(1, fp);
        inner.field_str(2, &rec.automagik_sub);
        inner.field_str(3, rec.key_alg.as_str());
        inner.field_str(4, &rec.public_key_b64);
        inner.field_str(5, &rec.viewer_fingerprint);
        inner.field_str_list(6, &rec.allowed_tenants);
        inner.field_str_list(7, &rec.allowed_categories);
        inner.field_u64(8, rec.max_ttl_secs);
        inner.field_u64(9, rec.registered_at_unix);
        enc.field_bytes(idx, &inner.into_bytes());
        idx = idx.wrapping_add(1);
    }
    hmac_sha256_hex(&mac_key, &enc.into_bytes())
}

fn compute_blind_set_mac_hex(
    master_key: &[u8; 32],
    store_id: &str,
    blind_generation: u64,
    blind_conversations: &BTreeMap<String, BTreeSet<String>>,
) -> String {
    let mac_key = derive_state_mac_key(master_key, store_id, "blind_conversations");
    let mut enc = CanonEncoder::new("alex-dataguard.v1.blind-set-mac");
    enc.field_str(1, store_id);
    enc.field_u64(2, blind_conversations.len() as u64);
    enc.field_u64(3, blind_generation);
    let mut idx = 10u16;
    for (tenant, convs) in blind_conversations {
        let mut inner = CanonEncoder::new("alex-dataguard.v1.blind-tenant");
        inner.field_str(1, tenant);
        let conv_vec: Vec<String> = convs.iter().cloned().collect();
        inner.field_str_list(2, &conv_vec);
        enc.field_bytes(idx, &inner.into_bytes());
        idx = idx.wrapping_add(1);
    }
    hmac_sha256_hex(&mac_key, &enc.into_bytes())
}

fn compute_nonces_mac_hex(
    master_key: &[u8; 32],
    store_id: &str,
    nonces: &BTreeMap<String, u64>,
    replay_denied_nonces: &BTreeSet<String>,
) -> String {
    let mac_key = derive_state_mac_key(master_key, store_id, "nonces");
    let mut enc = CanonEncoder::new("alex-dataguard.v1.nonces-mac");
    enc.field_str(1, store_id);
    enc.field_u64(2, nonces.len() as u64);
    let mut inner = Vec::new();
    for (nonce, ts) in nonces {
        let nb = nonce.as_bytes();
        let nlen: u32 = nb.len().try_into().expect("nonce length exceeds u32::MAX");
        inner.extend_from_slice(&nlen.to_be_bytes());
        inner.extend_from_slice(nb);
        inner.extend_from_slice(&ts.to_be_bytes());
    }
    enc.field_bytes(3, &inner);
    if !replay_denied_nonces.is_empty() {
        let denied_vec: Vec<String> = replay_denied_nonces.iter().cloned().collect();
        enc.field_str_list(4, &denied_vec);
    }
    hmac_sha256_hex(&mac_key, &enc.into_bytes())
}

fn verify_mac_hex(expected: &str, actual: &str, label: &str) -> Result<(), PiiStoreError> {
    if actual.is_empty()
        || constant_time::verify_slices_are_equal(expected.as_bytes(), actual.as_bytes()).is_err()
    {
        return Err(PiiStoreError::Crypto(format!(
            "{label} MAC verification failed (possible unauthorized on-disk tampering)"
        )));
    }
    Ok(())
}

/// Deterministic canonical Automagik ID viewer fingerprint:
/// `aid1:<first 32 lowercase hex chars of SHA3-256(CanonEncoder("alex-automagik-id.v1.fingerprint", sub, alg, pk_b64))>`.
pub fn compute_automagik_fingerprint(
    automagik_sub: &str,
    alg: ViewerKeyAlg,
    public_key_b64: &str,
) -> String {
    let mut enc = CanonEncoder::new("alex-automagik-id.v1.fingerprint");
    enc.field_str(1, automagik_sub);
    enc.field_str(2, alg.as_str());
    enc.field_str(3, public_key_b64);
    let digest = sha3_256(&enc.into_bytes());
    format!("aid1:{}", hex_lower(&digest[..16]))
}

/// Validate a base64-encoded viewer public key against its declared algorithm.
pub fn validate_viewer_public_key(alg: ViewerKeyAlg, public_key_b64: &str) -> Result<Vec<u8>, PiiStoreError> {
    let raw = B64
        .decode(public_key_b64.trim())
        .map_err(|e| PiiStoreError::InvalidInput(format!("invalid public key base64: {e}")))?;
    let expected = alg.expected_pk_len();
    if raw.len() != expected {
        return Err(PiiStoreError::InvalidInput(format!(
            "{} public key must be exactly {} bytes (got {})",
            alg.as_str(),
            expected,
            raw.len()
        )));
    }
    if raw.iter().all(|&b| b == 0) {
        return Err(PiiStoreError::InvalidInput(
            "viewer public key must not be all-zero".into(),
        ));
    }
    Ok(raw)
}

/// Load a viewer public key from `path`, accepting either raw key bytes or base64 text.
pub fn load_viewer_pubkey_b64(path: &Path, alg: ViewerKeyAlg) -> Result<String, PiiStoreError> {
    let bytes = fs::read(path)
        .map_err(|e| PiiStoreError::Io(format!("read viewer pubkey {}: {e}", path.display())))?;
    if bytes.len() == alg.expected_pk_len() {
        let b64 = B64.encode(&bytes);
        validate_viewer_public_key(alg, &b64)?;
        return Ok(b64);
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| {
            PiiStoreError::InvalidInput(format!(
                "viewer pubkey {} is neither raw {}-byte {} key nor valid UTF-8 base64",
                path.display(),
                alg.expected_pk_len(),
                alg.as_str()
            ))
        })?
        .trim();
    validate_viewer_public_key(alg, text)?;
    Ok(text.to_string())
}

fn default_context_mode() -> String {
    "operator_inspection".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedRevealRequest {
    pub viewer_fingerprint: String,
    pub tenant_id: String,
    pub conversation_hmac: String,
    pub tags: Vec<String>,
    pub reason: String,
    pub ttl_secs: u64,
    #[serde(default = "default_context_mode")]
    pub context_mode: String,
    pub nonce: String,
    pub issued_at_unix: u64,
    pub signature_b64: String,
}

/// Canonical binary grant bytes signed by the viewer.
pub fn canonical_reveal_grant_bytes(req: &SignedRevealRequest) -> Vec<u8> {
    let mut enc = CanonEncoder::new("alex-dataguard.v1.pii-reveal-grant");
    enc.field_str(1, &req.viewer_fingerprint);
    enc.field_str(2, &req.tenant_id);
    enc.field_str(3, &req.conversation_hmac);
    enc.field_str_list(4, &req.tags);
    enc.field_str(5, &req.reason);
    enc.field_u64(6, req.ttl_secs);
    enc.field_str(7, &req.context_mode);
    enc.field_str(8, &req.nonce);
    enc.field_u64(9, req.issued_at_unix);
    enc.into_bytes()
}

fn ed25519_reveal_grant_message(req: &SignedRevealRequest) -> Vec<u8> {
    let payload = canonical_reveal_grant_bytes(req);
    let ctx = SigDomain::PiiRevealGrant.context();
    let mut msg = Vec::with_capacity(ctx.len() + 1 + payload.len());
    msg.extend_from_slice(ctx);
    msg.push(0x00);
    msg.extend_from_slice(&payload);
    msg
}

/// Sign `req` in-place with an Ed25519 viewer keypair using domain-separated `PiiRevealGrant`.
#[allow(dead_code)]
pub fn sign_reveal_request_ed25519(key_pair: &Ed25519KeyPair, req: &mut SignedRevealRequest) {
    let msg = ed25519_reveal_grant_message(req);
    let sig = key_pair.sign(&msg);
    req.signature_b64 = B64.encode(sig.as_ref());
}

/// Sign `req` in-place with an ML-DSA-87 viewer secret key using `SigDomain::PiiRevealGrant`.
#[allow(dead_code)]
pub fn sign_reveal_request_ml_dsa_87(
    sk_bytes: &[u8],
    req: &mut SignedRevealRequest,
) -> Result<(), PiiStoreError> {
    let payload = canonical_reveal_grant_bytes(req);
    let sig = sign_ml_dsa_87(sk_bytes, SigDomain::PiiRevealGrant, &payload)
        .map_err(|e| PiiStoreError::Crypto(e.to_string()))?;
    req.signature_b64 = sig;
    Ok(())
}

/// One ephemeral decrypted PII span. Zeroized in RAM automatically on drop; `Debug` redacts `value`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct RevealedSpan {
    pub tag: String,
    pub category: String,
    pub value: String,
}

impl fmt::Debug for RevealedSpan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevealedSpan")
            .field("tag", &self.tag)
            .field("category", &self.category)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevealSessionResponse {
    pub reveal_id: String,
    pub tenant_id: String,
    pub conversation_hmac: String,
    pub viewer_fingerprint: String,
    pub receipt_seq: u64,
    pub receipt_hash: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub ttl_secs: u64,
    pub spans: Vec<RevealedSpan>,
    pub unmatched_tags: Vec<String>,
}

// ---------------------------------------------------------------------------
// Tamper-Evident Post-Quantum Audit Ledger (`pii_receipts.jsonl`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PiiReceiptRecord {
    pub seq: u64,
    pub ts: u64,
    pub event_type: String,
    pub tenant_id: String,
    pub conversation_hmac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewer_automagik_sub: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewer_automagik_id_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewer_key_alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewer_public_key_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_tenants: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_categories: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blind: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hwm_id: Option<String>,
    #[serde(default)]
    pub category_counts: BTreeMap<String, u64>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub unmatched_tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub collision_flags: Vec<CollisionFlag>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_ticket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_sha3_256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denial_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purged_count: Option<u64>,
    pub prev_hash: String,
    pub event_hash: String,
    pub ml_dsa_87_sig_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PiiAuditVerifyReport {
    pub valid: bool,
    pub entries: usize,
    pub scrub_events: usize,
    pub reveal_events: usize,
    /// Reveal authorizations recorded before decryption that were aborted before releasing any
    /// plaintext (e.g. `MAPPING_EXPIRED_BEFORE_DECRYPT`).
    #[serde(default)]
    pub aborted_reveal_events: usize,
    pub denied_events: usize,
    pub purge_events: usize,
    #[serde(default)]
    pub viewer_register_events: usize,
    #[serde(default)]
    pub viewer_revoke_events: usize,
    #[serde(default)]
    pub hwm_bind_events: usize,
    #[serde(default)]
    pub hwm_rebaseline_events: usize,
    pub pii_leak_findings: usize,
    pub head_hash: String,
    #[serde(default)]
    pub head_anchor_verified: bool,
    /// Trust provenance of the verification key (e.g. `pinned_pubkey_file`, `pinned_pks_hash`,
    /// or `self_attested_not_independent`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_trust: Option<String>,
    pub error: Option<String>,
}

/// Signed monotonic ledger tail anchor (`ledger.head.json`, mode `0600`) preventing silent
/// tail truncation, full-ledger deletion, or rollback of authenticated state files (`reviewers.json`
/// and `blind_conversations` in `mappings.json` via `reviewers_gen` and `blind_gen`, R1), and
/// binding the store to one immutable out-of-store HWM identity (`hwm_bound` + `hwm_id`, A6/A7).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct LedgerHeadAnchor {
    seq: u64,
    head_hash: String,
    #[serde(default)]
    reviewers_gen: u64,
    #[serde(default)]
    blind_gen: u64,
    #[serde(default)]
    hwm_bound: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hwm_id: Option<String>,
    ml_dsa_87_sig_b64: String,
}

fn canonical_ledger_head_bytes(
    seq: u64,
    head_hash: &str,
    reviewers_gen: u64,
    blind_gen: u64,
    hwm_bound: bool,
    hwm_id: Option<&str>,
) -> Vec<u8> {
    let mut enc = CanonEncoder::new("alex-dataguard.v1.pii-ledger-head");
    enc.field_u64(1, seq);
    enc.field_str(2, head_hash);
    if reviewers_gen > 0 || blind_gen > 0 || hwm_bound || hwm_id.is_some() {
        enc.field_u64(3, reviewers_gen);
        enc.field_u64(4, blind_gen);
    }
    if hwm_bound {
        enc.field_u64(5, 1);
    }
    if let Some(id) = hwm_id {
        enc.field_str(6, id);
    }
    enc.into_bytes()
}

fn sign_ledger_head(
    signing_sk: &PqcSigningSecretKeys,
    seq: u64,
    head_hash: &str,
    reviewers_gen: u64,
    blind_gen: u64,
    hwm_bound: bool,
    hwm_id: Option<&str>,
) -> Result<LedgerHeadAnchor, PiiStoreError> {
    if hwm_bound && !hwm_id.is_some_and(is_valid_hwm_id) {
        return Err(PiiStoreError::AuditWriteFailed(
            "cannot sign ledger head anchor with hwm_bound=true without a valid hwm_id".into(),
        ));
    }
    if !hwm_bound && hwm_id.is_some() {
        return Err(PiiStoreError::AuditWriteFailed(
            "cannot sign ledger head anchor with hwm_id set while hwm_bound=false".into(),
        ));
    }
    let payload = canonical_ledger_head_bytes(
        seq,
        head_hash,
        reviewers_gen,
        blind_gen,
        hwm_bound,
        hwm_id,
    );
    let sig = sign_ml_dsa_87(&signing_sk.ml_dsa_87_sk, SigDomain::PiiReceipt, &payload)
        .map_err(|e| PiiStoreError::AuditWriteFailed(format!("sign ledger head anchor: {e}")))?;
    Ok(LedgerHeadAnchor {
        seq,
        head_hash: head_hash.to_string(),
        reviewers_gen,
        blind_gen,
        hwm_bound,
        hwm_id: hwm_id.map(str::to_string),
        ml_dsa_87_sig_b64: sig,
    })
}

fn verify_ledger_head(
    anchor: &LedgerHeadAnchor,
    ml_dsa_87_pk_b64: &str,
) -> Result<(), String> {
    if anchor.hwm_bound && !anchor.hwm_id.as_deref().is_some_and(is_valid_hwm_id) {
        return Err("ledger head anchor has hwm_bound=true without a valid hwm_id".into());
    }
    if !anchor.hwm_bound && anchor.hwm_id.is_some() {
        return Err("ledger head anchor has hwm_id set while hwm_bound=false".into());
    }
    let payload = canonical_ledger_head_bytes(
        anchor.seq,
        &anchor.head_hash,
        anchor.reviewers_gen,
        anchor.blind_gen,
        anchor.hwm_bound,
        anchor.hwm_id.as_deref(),
    );
    verify_ml_dsa_87(
        ml_dsa_87_pk_b64,
        SigDomain::PiiReceipt,
        &payload,
        &anchor.ml_dsa_87_sig_b64,
    )
    .map_err(|e| format!("ledger head anchor ML-DSA-87 signature invalid ({e})"))
}

fn head_anchor_path_for(receipts_path: &Path) -> PathBuf {
    receipts_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(HEAD_FILE)
}

fn head_pending_path_for(receipts_path: &Path) -> PathBuf {
    receipts_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(HEAD_PENDING_FILE)
}

/// Durable intent written before mutating `mappings.json` during `purge-expired` so a crash or
/// transient ledger failure can be resumed cleanly without double-counting or losing the count.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PurgeTargetDetail {
    conv_hmac: String,
    key: String,
    category: String,
    tag: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PurgeIntent {
    tenant_id: String,
    ts: u64,
    targets: Vec<(String, String)>,
    /// Per-target verified metadata snapshotted when the intent was created so a crash between
    /// `save_mappings()` and flipping `mappings_deleted = true` still reports exact counts (R2).
    #[serde(default)]
    target_details: Vec<PurgeTargetDetail>,
    category_counts: BTreeMap<String, u64>,
    purged_tags: Vec<String>,
    /// True once `mappings.json` deletions for this intent have been durably committed to disk.
    #[serde(default)]
    mappings_deleted: bool,
    /// Master-key-derived HMAC-SHA256 authenticating this purge intent against tampering or
    /// unauthorized planting (`derive_state_mac_key(master_key, store_id, "purge_intent")`, R2a).
    #[serde(default)]
    mac_hex: String,
}

/// Cross-process advisory file lock (`store.lock`) serializing nonce checks,
/// mapping updates, ledger tail verification/append, and live audit snapshots.
struct StoreLockGuard {
    #[cfg(unix)]
    file: File,
}

impl StoreLockGuard {
    fn acquire(store_dir: &Path) -> Result<Self, PiiStoreError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            use std::os::unix::io::AsRawFd;

            let lock_path = store_dir.join(LOCK_FILE);
            let mut opts = OpenOptions::new();
            opts.create(true).read(true).write(true);
            opts.mode(0o600);
            opts.custom_flags(libc::O_NOFOLLOW);
            let file = opts.open(&lock_path).map_err(|e| {
                PiiStoreError::Io(format!("open lock {}: {e}", lock_path.display()))
            })?;
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                return Err(PiiStoreError::Io(format!(
                    "flock {}: {err}",
                    lock_path.display()
                )));
            }
            Ok(Self { file })
        }
        #[cfg(not(unix))]
        {
            let _ = store_dir;
            Ok(Self {})
        }
    }

    /// Best-effort shared snapshot lock for live-store `audit-verify` reads so `ledger.head.json`
    /// and `pii_receipts.jsonl` are read from the same committed state without blocking offline or
    /// read-only directories where `store.lock` cannot be opened.
    fn try_acquire_shared(store_dir: &Path) -> Option<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            use std::os::unix::io::AsRawFd;

            let lock_path = store_dir.join(LOCK_FILE);
            let mut opts = OpenOptions::new();
            opts.read(true);
            opts.custom_flags(libc::O_NOFOLLOW);
            let file = opts.open(&lock_path).ok()?;
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH) };
            if rc != 0 {
                return None;
            }
            Some(Self { file })
        }
        #[cfg(not(unix))]
        {
            let _ = store_dir;
            Some(Self {})
        }
    }
}

#[cfg(unix)]
impl Drop for StoreLockGuard {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        unsafe {
            let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

struct ReceiptDraft {
    ts: u64,
    event_type: String,
    tenant_id: String,
    conversation_hmac: String,
    policy_version: Option<String>,
    viewer_automagik_sub: Option<String>,
    viewer_automagik_id_fingerprint: Option<String>,
    viewer_key_alg: Option<String>,
    viewer_public_key_b64: Option<String>,
    allowed_tenants: Vec<String>,
    allowed_categories: Vec<String>,
    blind: Option<bool>,
    hwm_id: Option<String>,
    category_counts: BTreeMap<String, u64>,
    tags: Vec<String>,
    unmatched_tags: Vec<String>,
    collision_flags: Vec<CollisionFlag>,
    reason: Option<String>,
    reason_code: Option<String>,
    reason_ticket: Option<String>,
    reason_sha3_256: Option<String>,
    ttl_secs: Option<u64>,
    expires_at: Option<u64>,
    request_nonce: Option<String>,
    denial_code: Option<String>,
    purged_count: Option<u64>,
}

fn encode_opt_u64(enc: &mut CanonEncoder, tag: u16, opt: Option<u64>) {
    match opt {
        Some(v) => {
            let mut buf = [0u8; 9];
            buf[0] = 1;
            buf[1..].copy_from_slice(&v.to_be_bytes());
            enc.field_bytes(tag, &buf);
        }
        None => enc.field_bytes(tag, &[0]),
    }
}

fn encode_category_counts(enc: &mut CanonEncoder, tag: u16, counts: &BTreeMap<String, u64>) {
    let mut inner = Vec::new();
    let len: u32 = counts.len().try_into().expect("category_counts exceeds u32::MAX");
    inner.extend_from_slice(&len.to_be_bytes());
    for (k, v) in counts {
        let kb = k.as_bytes();
        let klen: u32 = kb.len().try_into().expect("category key exceeds u32::MAX");
        inner.extend_from_slice(&klen.to_be_bytes());
        inner.extend_from_slice(kb);
        inner.extend_from_slice(&v.to_be_bytes());
    }
    enc.field_bytes(tag, &inner);
}

fn encode_collision_flags(enc: &mut CanonEncoder, tag: u16, flags: &[CollisionFlag]) {
    let mut inner = Vec::new();
    let len: u32 = flags.len().try_into().expect("collision_flags exceeds u32::MAX");
    inner.extend_from_slice(&len.to_be_bytes());
    for f in flags {
        let bb = f.base_tag.as_bytes();
        let blen: u32 = bb.len().try_into().expect("base_tag exceeds u32::MAX");
        inner.extend_from_slice(&blen.to_be_bytes());
        inner.extend_from_slice(bb);
        let rb = f.resolved_tag.as_bytes();
        let rlen: u32 = rb.len().try_into().expect("resolved_tag exceeds u32::MAX");
        inner.extend_from_slice(&rlen.to_be_bytes());
        inner.extend_from_slice(rb);
    }
    enc.field_bytes(tag, &inner);
}

#[allow(clippy::too_many_arguments)]
fn canonical_pii_receipt_bytes(
    seq: u64,
    ts: u64,
    event_type: &str,
    tenant_id: &str,
    conversation_hmac: &str,
    policy_version: Option<&str>,
    viewer_automagik_sub: Option<&str>,
    viewer_automagik_id_fingerprint: Option<&str>,
    viewer_key_alg: Option<&str>,
    viewer_public_key_b64: Option<&str>,
    allowed_tenants: &[String],
    allowed_categories: &[String],
    blind: Option<bool>,
    hwm_id: Option<&str>,
    category_counts: &BTreeMap<String, u64>,
    tags: &[String],
    unmatched_tags: &[String],
    collision_flags: &[CollisionFlag],
    reason: Option<&str>,
    reason_code: Option<&str>,
    reason_ticket: Option<&str>,
    reason_sha3_256: Option<&str>,
    ttl_secs: Option<u64>,
    expires_at: Option<u64>,
    request_nonce: Option<&str>,
    denial_code: Option<&str>,
    purged_count: Option<u64>,
    prev_hash: &str,
) -> Vec<u8> {
    let mut enc = CanonEncoder::new("alex-dataguard.v1.pii-receipt-event");
    enc.field_u64(1, seq);
    enc.field_u64(2, ts);
    enc.field_str(3, event_type);
    enc.field_str(4, tenant_id);
    enc.field_str(5, conversation_hmac);
    enc.field_opt_str(6, policy_version);
    enc.field_opt_str(7, viewer_automagik_sub);
    enc.field_opt_str(8, viewer_automagik_id_fingerprint);
    encode_category_counts(&mut enc, 9, category_counts);
    enc.field_str_list(10, tags);
    enc.field_str_list(11, unmatched_tags);
    encode_collision_flags(&mut enc, 12, collision_flags);
    enc.field_opt_str(13, reason);
    encode_opt_u64(&mut enc, 14, ttl_secs);
    encode_opt_u64(&mut enc, 15, expires_at);
    enc.field_opt_str(16, request_nonce);
    enc.field_opt_str(17, denial_code);
    encode_opt_u64(&mut enc, 18, purged_count);
    enc.field_str(19, prev_hash);
    if viewer_key_alg.is_some() || !allowed_tenants.is_empty() || !allowed_categories.is_empty() {
        enc.field_opt_str(20, viewer_key_alg);
        enc.field_str_list(21, allowed_tenants);
        enc.field_str_list(22, allowed_categories);
    }
    if reason_code.is_some() || reason_ticket.is_some() || reason_sha3_256.is_some() {
        enc.field_opt_str(23, reason_code);
        enc.field_opt_str(24, reason_ticket);
        enc.field_opt_str(25, reason_sha3_256);
    }
    if let Some(pk_b64) = viewer_public_key_b64 {
        enc.field_str(26, pk_b64);
    }
    if let Some(is_blind) = blind {
        enc.field_u64(27, if is_blind { 1 } else { 0 });
    }
    if let Some(id) = hwm_id {
        enc.field_str(28, id);
    }
    enc.into_bytes()
}

struct VerifiedLedgerTail {
    head_hash: String,
    next_seq: u64,
    reviewers_gen: u64,
    blind_gen: u64,
    hwm_bound: bool,
    hwm_id: Option<String>,
    tail_receipt: Option<PiiReceiptRecord>,
}

pub struct PiiAuditLedger {
    path: PathBuf,
    head_path: PathBuf,
    pending_head_path: PathBuf,
}

impl PiiAuditLedger {
    pub fn new(path: PathBuf) -> Self {
        let head_path = head_anchor_path_for(&path);
        let pending_head_path = head_pending_path_for(&path);
        Self {
            path,
            head_path,
            pending_head_path,
        }
    }

    #[allow(dead_code)]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn init_head_anchor(
        &self,
        signing_sk: &PqcSigningSecretKeys,
    ) -> Result<(), PiiStoreError> {
        let anchor = sign_ledger_head(signing_sk, 0, GENESIS_HASH, 0, 0, false, None)?;
        write_json_private(&self.head_path, &anchor)
    }

    /// Append a dedicated ML-DSA-87 signed `pii.hwm_bind` receipt advancing `seq` by 1 and
    /// atomically binding `(hwm_bound = true, hwm_id = Some(hwm_id))` in the signed
    /// `ledger.head.json` anchor so a retained pre-bind head anchor at the earlier `seq` can
    /// never be replayed to strip `hwm_bound` (A6 + A7). Caller must hold `StoreLockGuard`.
    fn append_hwm_bind_receipt(
        &self,
        signing_pks: &PqcSigningPublicKeys,
        signing_sk: &PqcSigningSecretKeys,
        ts: u64,
        hwm_id: &str,
    ) -> Result<(PiiReceiptRecord, u64, u64), PiiStoreError> {
        if !is_valid_hwm_id(hwm_id) {
            return Err(PiiStoreError::InvalidInput(
                "hwm_id must be 32 lowercase hex chars".into(),
            ));
        }
        self.append_signed_with_anchor_updates(
            signing_pks,
            signing_sk,
            ReceiptDraft {
                ts,
                event_type: EVENT_HWM_BIND.to_string(),
                tenant_id: "store_governance".to_string(),
                conversation_hmac: "store_governance".to_string(),
                policy_version: None,
                viewer_automagik_sub: None,
                viewer_automagik_id_fingerprint: None,
                viewer_key_alg: None,
                viewer_public_key_b64: None,
                allowed_tenants: Vec::new(),
                allowed_categories: Vec::new(),
                blind: None,
                hwm_id: Some(hwm_id.to_string()),
                category_counts: BTreeMap::new(),
                tags: Vec::new(),
                unmatched_tags: Vec::new(),
                collision_flags: Vec::new(),
                reason: None,
                reason_code: None,
                reason_ticket: None,
                reason_sha3_256: None,
                ttl_secs: None,
                expires_at: None,
                request_nonce: None,
                denial_code: None,
                purged_count: None,
            },
            false,
            false,
            Some(hwm_id),
        )
    }

    /// Fail-closed O(1) append preserving the current signed `reviewers_gen`, `blind_gen`, and
    /// `hwm_bound`/`hwm_id`.
    fn append_signed(
        &self,
        signing_pks: &PqcSigningPublicKeys,
        signing_sk: &PqcSigningSecretKeys,
        draft: ReceiptDraft,
    ) -> Result<PiiReceiptRecord, PiiStoreError> {
        let (rec, _, _) =
            self.append_signed_with_gens(signing_pks, signing_sk, draft, false, false)?;
        Ok(rec)
    }

    /// Fail-closed O(1) append preserving `hwm_bound`/`hwm_id` while optionally advancing
    /// `reviewers_gen` / `blind_gen`.
    fn append_signed_with_gens(
        &self,
        signing_pks: &PqcSigningPublicKeys,
        signing_sk: &PqcSigningSecretKeys,
        draft: ReceiptDraft,
        bump_reviewers_gen: bool,
        bump_blind_gen: bool,
    ) -> Result<(PiiReceiptRecord, u64, u64), PiiStoreError> {
        self.append_signed_with_anchor_updates(
            signing_pks,
            signing_sk,
            draft,
            bump_reviewers_gen,
            bump_blind_gen,
            None,
        )
    }

    /// Fail-closed O(1) append (caller must hold `StoreLockGuard`): validates metadata for raw PII,
    /// verifies the signed `ledger.head.json` anchor (recovering any interrupted `ledger.head.pending.json`
    /// commit cleanly), verifies trailing ledger line + newline delimiter, stages a signed
    /// `ledger.head.pending.json` intent (optionally advancing `reviewers_gen` / `blind_gen` for R1
    /// state-file freshness binding and/or binding/rotating `hwm_id` for A6/A7), durably appends +
    /// `fsync`s `pii_receipts.jsonl`, promotes `ledger.head.json`, and removes the pending intent.
    fn append_signed_with_anchor_updates(
        &self,
        signing_pks: &PqcSigningPublicKeys,
        signing_sk: &PqcSigningSecretKeys,
        draft: ReceiptDraft,
        bump_reviewers_gen: bool,
        bump_blind_gen: bool,
        set_hwm_id: Option<&str>,
    ) -> Result<(PiiReceiptRecord, u64, u64), PiiStoreError> {
        validate_receipt_draft_metadata(&draft)?;
        let tail = self.verified_tail(&signing_pks.ml_dsa_87_pk_b64)?;
        let prev_hash = tail.head_hash;
        let next_seq = tail.next_seq;
        let next_rev_gen = if bump_reviewers_gen {
            tail.reviewers_gen.saturating_add(1)
        } else {
            tail.reviewers_gen
        };
        let next_blind_gen = if bump_blind_gen {
            tail.blind_gen.saturating_add(1)
        } else {
            tail.blind_gen
        };
        let next_hwm_bound = tail.hwm_bound || set_hwm_id.is_some();
        let next_hwm_id = set_hwm_id
            .map(str::to_string)
            .or(tail.hwm_id);

        let canonical = canonical_pii_receipt_bytes(
            next_seq,
            draft.ts,
            &draft.event_type,
            &draft.tenant_id,
            &draft.conversation_hmac,
            draft.policy_version.as_deref(),
            draft.viewer_automagik_sub.as_deref(),
            draft.viewer_automagik_id_fingerprint.as_deref(),
            draft.viewer_key_alg.as_deref(),
            draft.viewer_public_key_b64.as_deref(),
            &draft.allowed_tenants,
            &draft.allowed_categories,
            draft.blind,
            draft.hwm_id.as_deref(),
            &draft.category_counts,
            &draft.tags,
            &draft.unmatched_tags,
            &draft.collision_flags,
            draft.reason.as_deref(),
            draft.reason_code.as_deref(),
            draft.reason_ticket.as_deref(),
            draft.reason_sha3_256.as_deref(),
            draft.ttl_secs,
            draft.expires_at,
            draft.request_nonce.as_deref(),
            draft.denial_code.as_deref(),
            draft.purged_count,
            &prev_hash,
        );
        let event_hash = sha3_512_hex(&canonical);
        let ml_dsa_87_sig_b64 = sign_ml_dsa_87(
            &signing_sk.ml_dsa_87_sk,
            SigDomain::PiiReceipt,
            event_hash.as_bytes(),
        )
        .map_err(|e| PiiStoreError::AuditWriteFailed(format!("sign receipt: {e}")))?;

        let record = PiiReceiptRecord {
            seq: next_seq,
            ts: draft.ts,
            event_type: draft.event_type,
            tenant_id: draft.tenant_id,
            conversation_hmac: draft.conversation_hmac,
            policy_version: draft.policy_version,
            viewer_automagik_sub: draft.viewer_automagik_sub,
            viewer_automagik_id_fingerprint: draft.viewer_automagik_id_fingerprint,
            viewer_key_alg: draft.viewer_key_alg,
            viewer_public_key_b64: draft.viewer_public_key_b64,
            allowed_tenants: draft.allowed_tenants,
            allowed_categories: draft.allowed_categories,
            blind: draft.blind,
            hwm_id: draft.hwm_id,
            category_counts: draft.category_counts,
            tags: draft.tags,
            unmatched_tags: draft.unmatched_tags,
            collision_flags: draft.collision_flags,
            reason: draft.reason,
            reason_code: draft.reason_code,
            reason_ticket: draft.reason_ticket,
            reason_sha3_256: draft.reason_sha3_256,
            ttl_secs: draft.ttl_secs,
            expires_at: draft.expires_at,
            request_nonce: draft.request_nonce,
            denial_code: draft.denial_code,
            purged_count: draft.purged_count,
            prev_hash,
            event_hash: event_hash.clone(),
            ml_dsa_87_sig_b64,
        };

        // Final defense-in-depth PII canary check on the exact serialized JSON line BEFORE writing.
        let serialized_check = serde_json::to_string(&record)
            .map_err(|e| PiiStoreError::AuditWriteFailed(format!("serialize receipt: {e}")))?;
        let leak_hits = scan_receipt_line_for_pii(&serialized_check, &record);
        if leak_hits > 0 {
            return Err(PiiStoreError::InvalidInput(format!(
                "refusing to write receipt containing {leak_hits} raw PII finding(s)"
            )));
        }

        // Write authenticated commit intent BEFORE appending the receipt so a crash between
        // receipt fsync and head promotion is unambiguously recoverable on the next operation.
        let next_anchor = sign_ledger_head(
            signing_sk,
            next_seq,
            &event_hash,
            next_rev_gen,
            next_blind_gen,
            next_hwm_bound,
            next_hwm_id.as_deref(),
        )?;
        write_json_private(&self.pending_head_path, &next_anchor).map_err(|e| {
            PiiStoreError::AuditWriteFailed(format!("stage pending ledger head anchor: {e}"))
        })?;

        if let Err(e) = append_private_line(&self.path, &record) {
            let _ = fs::remove_file(&self.pending_head_path);
            return Err(e);
        }

        write_json_private(&self.head_path, &next_anchor)
            .map_err(|e| PiiStoreError::AuditWriteFailed(format!("update ledger head anchor: {e}")))?;
        let _ = fs::remove_file(&self.pending_head_path);
        let _ = sync_parent_dir(&self.pending_head_path);
        Ok((record, next_rev_gen, next_blind_gen))
    }

    fn read_verified_head_anchor_at(
        path: &Path,
        ml_dsa_87_pk_b64: &str,
    ) -> Result<Option<LedgerHeadAnchor>, PiiStoreError> {
        match fs::read_to_string(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(PiiStoreError::AuditWriteFailed(format!(
                "read ledger head anchor {}: {e}",
                path.display()
            ))),
            Ok(raw) => {
                let anchor: LedgerHeadAnchor = serde_json::from_str(&raw).map_err(|e| {
                    PiiStoreError::AuditWriteFailed(format!("parse ledger head anchor: {e}"))
                })?;
                verify_ledger_head(&anchor, ml_dsa_87_pk_b64)
                    .map_err(PiiStoreError::AuditWriteFailed)?;
                Ok(Some(anchor))
            }
        }
    }

    fn read_verified_head_anchor(
        &self,
        ml_dsa_87_pk_b64: &str,
    ) -> Result<Option<LedgerHeadAnchor>, PiiStoreError> {
        let anchor = Self::read_verified_head_anchor_at(&self.head_path, ml_dsa_87_pk_b64)?;
        if anchor.is_none()
            && self
                .path
                .parent()
                .is_some_and(|p| p.join(META_FILE).exists())
        {
            return Err(PiiStoreError::AuditWriteFailed(
                "signed ledger head anchor (ledger.head.json) missing for initialized store; refusing to append"
                    .into(),
            ));
        }
        Ok(anchor)
    }

    fn verified_tail(
        &self,
        ml_dsa_87_pk_b64: &str,
    ) -> Result<VerifiedLedgerTail, PiiStoreError> {
        let anchor = self.read_verified_head_anchor(ml_dsa_87_pk_b64)?;
        let pending = Self::read_verified_head_anchor_at(&self.pending_head_path, ml_dsa_87_pk_b64)?;
        let base_rev_gen = anchor.as_ref().map_or(0, |a| a.reviewers_gen);
        let base_blind_gen = anchor.as_ref().map_or(0, |a| a.blind_gen);
        let base_hwm_bound = anchor.as_ref().is_some_and(|a| a.hwm_bound);
        let base_hwm_id = anchor.as_ref().and_then(|a| a.hwm_id.clone());

        let meta = match fs::symlink_metadata(&self.path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(ref a) = anchor
                    && a.seq > 0
                {
                    return Err(PiiStoreError::AuditWriteFailed(format!(
                        "ledger file missing while signed head anchor records seq={}",
                        a.seq
                    )));
                }
                if pending.is_some() {
                    let _ = fs::remove_file(&self.pending_head_path);
                }
                return Ok(VerifiedLedgerTail {
                    head_hash: GENESIS_HASH.to_string(),
                    next_seq: 1,
                    reviewers_gen: base_rev_gen,
                    blind_gen: base_blind_gen,
                    hwm_bound: base_hwm_bound,
                    hwm_id: base_hwm_id,
                    tail_receipt: None,
                });
            }
            Err(e) => {
                return Err(PiiStoreError::AuditWriteFailed(format!(
                    "cannot inspect ledger {}: {e}",
                    self.path.display()
                )));
            }
            Ok(meta) => meta,
        };

        if meta.file_type().is_symlink() {
            return Err(PiiStoreError::AuditWriteFailed(format!(
                "refusing symlinked ledger {}",
                self.path.display()
            )));
        }
        if !meta.is_file() {
            return Err(PiiStoreError::AuditWriteFailed(format!(
                "ledger path {} is not a regular file",
                self.path.display()
            )));
        }

        if meta.len() == 0 {
            if let Some(ref a) = anchor
                && a.seq > 0
            {
                return Err(PiiStoreError::AuditWriteFailed(format!(
                    "ledger file empty while signed head anchor records seq={}",
                    a.seq
                )));
            }
            if pending.is_some() {
                let _ = fs::remove_file(&self.pending_head_path);
            }
            return Ok(VerifiedLedgerTail {
                head_hash: GENESIS_HASH.to_string(),
                next_seq: 1,
                reviewers_gen: base_rev_gen,
                blind_gen: base_blind_gen,
                hwm_bound: base_hwm_bound,
                hwm_id: base_hwm_id,
                tail_receipt: None,
            });
        }

        // O(1) tail inspection: verify trailing newline delimiter & last receipt signature/hash.
        let (last_line, ends_with_newline) = read_last_non_empty_line_o1(&self.path)?;
        if !ends_with_newline {
            return Err(PiiStoreError::AuditWriteFailed(
                "existing ledger is missing a trailing newline delimiter; refusing to append"
                    .into(),
            ));
        }
        let Some(last_line) = last_line else {
            if let Some(ref a) = anchor
                && a.seq > 0
            {
                return Err(PiiStoreError::AuditWriteFailed(format!(
                    "ledger has no records while signed head anchor records seq={}",
                    a.seq
                )));
            }
            if pending.is_some() {
                let _ = fs::remove_file(&self.pending_head_path);
            }
            return Ok(VerifiedLedgerTail {
                head_hash: GENESIS_HASH.to_string(),
                next_seq: 1,
                reviewers_gen: base_rev_gen,
                blind_gen: base_blind_gen,
                hwm_bound: base_hwm_bound,
                hwm_id: base_hwm_id,
                tail_receipt: None,
            });
        };

        let rec: PiiReceiptRecord = serde_json::from_str(&last_line).map_err(|e| {
            PiiStoreError::AuditWriteFailed(format!("tail receipt JSON malformed ({e})"))
        })?;
        verify_single_receipt_integrity(&rec, ml_dsa_87_pk_b64)
            .map_err(|e| PiiStoreError::AuditWriteFailed(format!("tail receipt invalid: {e}")))?;

        let mut rev_gen = base_rev_gen;
        let mut blind_gen = base_blind_gen;
        let mut hwm_bound = base_hwm_bound;
        let mut hwm_id = base_hwm_id;
        if let Some(ref a) = anchor {
            if rec.seq == a.seq && rec.event_hash == a.head_hash {
                // Ledger is at committed head; any leftover pending intent was interrupted before append.
                if pending.is_some() {
                    let _ = fs::remove_file(&self.pending_head_path);
                }
            } else if let Some(ref p) = pending
                && rec.seq == a.seq + 1
                && rec.prev_hash == a.head_hash
                && p.seq == rec.seq
                && p.head_hash == rec.event_hash
            {
                // Interrupted between receipt fsync and head promotion: finish promoting the
                // verified signed pending head anchor cleanly when holding `LOCK_EX`.
                write_json_private(&self.head_path, p).map_err(|e| {
                    PiiStoreError::AuditWriteFailed(format!(
                        "recover pending ledger head anchor: {e}"
                    ))
                })?;
                let _ = fs::remove_file(&self.pending_head_path);
                let _ = sync_parent_dir(&self.pending_head_path);
                rev_gen = p.reviewers_gen;
                blind_gen = p.blind_gen;
                hwm_bound = base_hwm_bound || p.hwm_bound;
                hwm_id = p.hwm_id.clone().or(hwm_id);
            } else {
                return Err(PiiStoreError::AuditWriteFailed(format!(
                    "ledger tail (seq={}) diverged from signed head anchor (seq={})",
                    rec.seq, a.seq
                )));
            }
        }

        Ok(VerifiedLedgerTail {
            head_hash: rec.event_hash.clone(),
            next_seq: rec.seq + 1,
            reviewers_gen: rev_gen,
            blind_gen,
            hwm_bound,
            hwm_id,
            tail_receipt: Some(rec),
        })
    }

    /// Verify that `(ancestor_seq, ancestor_hash)` is a true hash-chained, ML-DSA-87-signed
    /// ancestor of `(expected_tail_seq, expected_tail_hash)` in `pii_receipts.jsonl` (Gate B
    /// Option A fork defense: blocks rolling back to an earlier seq and advancing past `hwm.seq`
    /// on a forked branch).
    fn verify_ancestor_chain(
        &self,
        ml_dsa_87_pk_b64: &str,
        ancestor_seq: u64,
        ancestor_hash: &str,
        expected_tail_seq: u64,
        expected_tail_hash: &str,
    ) -> Result<(), PiiStoreError> {
        if ancestor_seq == 0 || ancestor_seq > expected_tail_seq {
            return Err(PiiStoreError::RollbackDetected(format!(
                "invalid ancestor check (ancestor_seq={ancestor_seq}, tail_seq={expected_tail_seq})"
            )));
        }
        let body = fs::read_to_string(&self.path).map_err(|e| {
            PiiStoreError::RollbackDetected(format!(
                "cannot read ledger {} for ancestor verification: {e}",
                self.path.display()
            ))
        })?;
        let lines: Vec<&str> = body.lines().filter(|l| !l.trim().is_empty()).collect();
        if lines.len() as u64 != expected_tail_seq {
            return Err(PiiStoreError::RollbackDetected(format!(
                "ledger line count {} does not match expected tail seq {expected_tail_seq}",
                lines.len()
            )));
        }
        let start_idx = (ancestor_seq - 1) as usize;
        let mut prev_hash = String::new();
        for (offset, line) in lines[start_idx..].iter().enumerate() {
            let expected_seq = ancestor_seq + offset as u64;
            let rec: PiiReceiptRecord = serde_json::from_str(line).map_err(|e| {
                PiiStoreError::RollbackDetected(format!(
                    "malformed receipt JSON at seq {expected_seq} during ancestor verification: {e}"
                ))
            })?;
            if rec.seq != expected_seq {
                return Err(PiiStoreError::RollbackDetected(format!(
                    "receipt seq mismatch at line {} (found {}, expected {expected_seq})",
                    start_idx + offset + 1,
                    rec.seq
                )));
            }
            verify_single_receipt_integrity(&rec, ml_dsa_87_pk_b64).map_err(|e| {
                PiiStoreError::RollbackDetected(format!(
                    "receipt integrity failed at seq {expected_seq} during ancestor verification: {e}"
                ))
            })?;
            if offset == 0 {
                if rec.event_hash != ancestor_hash {
                    return Err(PiiStoreError::RollbackDetected(format!(
                        "ledger history fork detected at seq {ancestor_seq}: \
                         on-disk hash `{}` does not match out-of-store high-water mark `{ancestor_hash}`",
                        rec.event_hash
                    )));
                }
            } else if rec.prev_hash != prev_hash {
                return Err(PiiStoreError::RollbackDetected(format!(
                    "broken hash chain at seq {expected_seq} during ancestor verification"
                )));
            }
            prev_hash = rec.event_hash;
        }
        if prev_hash != expected_tail_hash {
            return Err(PiiStoreError::RollbackDetected(
                "ancestor chain tail hash diverged from verified ledger tail".into(),
            ));
        }
        Ok(())
    }
}

fn validate_receipt_draft_metadata(draft: &ReceiptDraft) -> Result<(), PiiStoreError> {
    if draft.tenant_id.trim().is_empty()
        || draft.tenant_id.chars().any(char::is_control)
        || draft.tenant_id.chars().count() > 128
    {
        return Err(PiiStoreError::InvalidInput(
            "tenant_id must be a short opaque identifier without control characters".into(),
        ));
    }
    if !detect_pii_categories(&draft.tenant_id).is_empty() {
        return Err(PiiStoreError::InvalidInput(
            "tenant_id must not contain raw PII".into(),
        ));
    }
    if draft.conversation_hmac.trim().is_empty()
        || draft.conversation_hmac.chars().any(char::is_control)
        || draft.conversation_hmac.chars().count() > 128
    {
        return Err(PiiStoreError::InvalidInput(
            "conversation_hmac must be a short opaque identifier without control characters".into(),
        ));
    }
    if !pure_hex_or_prefixed_hmac_regex().is_match(&draft.conversation_hmac)
        && !detect_pii_categories(&draft.conversation_hmac).is_empty()
    {
        return Err(PiiStoreError::InvalidInput(
            "conversation_hmac must not contain raw PII".into(),
        ));
    }
    if let Some(pv) = draft.policy_version.as_deref() {
        let trimmed = pv.trim();
        if trimmed.is_empty()
            || trimmed.chars().any(char::is_control)
            || trimmed.chars().count() > 128
        {
            return Err(PiiStoreError::InvalidInput(
                "policy_version must be 1..=128 non-control characters".into(),
            ));
        }
        let has_secret = scan_secrets(trimmed)
            .into_iter()
            .any(|d| matches!(d.confidence, Confidence::High | Confidence::Medium));
        if !detect_pii_categories(trimmed).is_empty() || has_secret {
            return Err(PiiStoreError::InvalidInput(
                "policy_version must not contain raw PII or secrets".into(),
            ));
        }
    }
    if let Some(hwm_id) = draft.hwm_id.as_deref()
        && !is_valid_hwm_id(hwm_id)
    {
        return Err(PiiStoreError::InvalidInput(
            "hwm_id must be 32 lowercase hex chars".into(),
        ));
    }
    if let Some(pk_b64) = draft.viewer_public_key_b64.as_deref() {
        let alg_str = draft.viewer_key_alg.as_deref().ok_or_else(|| {
            PiiStoreError::InvalidInput(
                "viewer_public_key_b64 requires viewer_key_alg".into(),
            )
        })?;
        let alg = ViewerKeyAlg::parse(alg_str)?;
        validate_viewer_public_key(alg, pk_b64)?;
    }
    Ok(())
}

/// O(1) tail reader: checks the final byte is `b'\n'` and reads backwards in bounded chunks to
/// extract the last non-empty JSONL line without loading the entire ledger into memory.
fn read_last_non_empty_line_o1(path: &Path) -> Result<(Option<String>, bool), PiiStoreError> {
    let mut file = File::open(path)
        .map_err(|e| PiiStoreError::AuditWriteFailed(format!("open {}: {e}", path.display())))?;
    let file_len = file
        .metadata()
        .map_err(|e| PiiStoreError::AuditWriteFailed(format!("stat {}: {e}", path.display())))?
        .len();
    if file_len == 0 {
        return Ok((None, true));
    }

    let mut last_byte = [0u8; 1];
    file.seek(SeekFrom::End(-1))
        .map_err(|e| PiiStoreError::AuditWriteFailed(format!("seek {}: {e}", path.display())))?;
    file.read_exact(&mut last_byte)
        .map_err(|e| PiiStoreError::AuditWriteFailed(format!("read {}: {e}", path.display())))?;
    let ends_with_newline = last_byte[0] == b'\n';

    // Read backwards in 16 KiB chunks (ML-DSA-87 receipts are ~4–5 KiB) without quadratic copying.
    const CHUNK: u64 = 16 * 1024;
    let mut end_pos = file_len;
    let mut chunks_rev: Vec<Vec<u8>> = Vec::new();
    let mut found_non_ws = false;

    while end_pos > 0 {
        let start_pos = end_pos.saturating_sub(CHUNK);
        let to_read = (end_pos - start_pos) as usize;
        let mut buf = vec![0u8; to_read];
        file.seek(SeekFrom::Start(start_pos))
            .map_err(|e| PiiStoreError::AuditWriteFailed(format!("seek {}: {e}", path.display())))?;
        file.read_exact(&mut buf)
            .map_err(|e| PiiStoreError::AuditWriteFailed(format!("read {}: {e}", path.display())))?;
        end_pos = start_pos;

        let scan_end = if !found_non_ws {
            let mut trim_end = buf.len();
            while trim_end > 0 && matches!(buf[trim_end - 1], b'\n' | b'\r' | b' ' | b'\t') {
                trim_end -= 1;
            }
            if trim_end == 0 {
                continue;
            }
            buf.truncate(trim_end);
            found_non_ws = true;
            trim_end
        } else {
            buf.len()
        };

        if let Some(nl_idx) = buf[..scan_end].iter().rposition(|&b| b == b'\n') {
            let tail_part = buf[nl_idx + 1..scan_end].to_vec();
            let total_len: usize =
                tail_part.len() + chunks_rev.iter().map(Vec::len).sum::<usize>();
            let mut line_bytes = Vec::with_capacity(total_len);
            line_bytes.extend_from_slice(&tail_part);
            for chunk in chunks_rev.into_iter().rev() {
                line_bytes.extend_from_slice(&chunk);
            }
            let line = String::from_utf8(line_bytes).map_err(|e| {
                PiiStoreError::AuditWriteFailed(format!("tail receipt invalid UTF-8 ({e})"))
            })?;
            return Ok((Some(line), ends_with_newline));
        }
        chunks_rev.push(buf);
    }

    if !found_non_ws {
        return Ok((None, ends_with_newline));
    }
    let total_len: usize = chunks_rev.iter().map(Vec::len).sum();
    let mut line_bytes = Vec::with_capacity(total_len);
    for chunk in chunks_rev.into_iter().rev() {
        line_bytes.extend_from_slice(&chunk);
    }
    let line = String::from_utf8(line_bytes)
        .map_err(|e| PiiStoreError::AuditWriteFailed(format!("tail receipt invalid UTF-8 ({e})")))?;
    Ok((Some(line), ends_with_newline))
}

fn verify_single_receipt_integrity(
    rec: &PiiReceiptRecord,
    ml_dsa_87_pk_b64: &str,
) -> Result<(), String> {
    let canonical = canonical_pii_receipt_bytes(
        rec.seq,
        rec.ts,
        &rec.event_type,
        &rec.tenant_id,
        &rec.conversation_hmac,
        rec.policy_version.as_deref(),
        rec.viewer_automagik_sub.as_deref(),
        rec.viewer_automagik_id_fingerprint.as_deref(),
        rec.viewer_key_alg.as_deref(),
        rec.viewer_public_key_b64.as_deref(),
        &rec.allowed_tenants,
        &rec.allowed_categories,
        rec.blind,
        rec.hwm_id.as_deref(),
        &rec.category_counts,
        &rec.tags,
        &rec.unmatched_tags,
        &rec.collision_flags,
        rec.reason.as_deref(),
        rec.reason_code.as_deref(),
        rec.reason_ticket.as_deref(),
        rec.reason_sha3_256.as_deref(),
        rec.ttl_secs,
        rec.expires_at,
        rec.request_nonce.as_deref(),
        rec.denial_code.as_deref(),
        rec.purged_count,
        &rec.prev_hash,
    );
    let computed = sha3_512_hex(&canonical);
    if computed != rec.event_hash {
        return Err("SHA3-512 event_hash mismatch".into());
    }
    verify_ml_dsa_87(
        ml_dsa_87_pk_b64,
        SigDomain::PiiReceipt,
        rec.event_hash.as_bytes(),
        &rec.ml_dsa_87_sig_b64,
    )
    .map_err(|e| format!("ML-DSA-87 signature invalid ({e})"))
}

fn append_private_line(path: &Path, record: &PiiReceiptRecord) -> Result<(), PiiStoreError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let existed = parent.exists();
        fs::create_dir_all(parent)
            .map_err(|e| PiiStoreError::AuditWriteFailed(format!("create ledger dir: {e}")))?;
        if !existed {
            set_dir_mode_0700(parent);
        }
    }

    let created_new = !path.exists();
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }

    let mut file = opts
        .open(path)
        .map_err(|e| PiiStoreError::AuditWriteFailed(format!("open {}: {e}", path.display())))?;

    let mut line = serde_json::to_string(record)
        .map_err(|e| PiiStoreError::AuditWriteFailed(format!("serialize receipt: {e}")))?;
    line.push('\n');
    file.write_all(line.as_bytes())
        .map_err(|e| PiiStoreError::AuditWriteFailed(format!("write {}: {e}", path.display())))?;
    file.sync_all()
        .map_err(|e| PiiStoreError::AuditWriteFailed(format!("fsync {}: {e}", path.display())))?;
    if created_new {
        sync_parent_dir(path)
            .map_err(|e| PiiStoreError::AuditWriteFailed(format!("fsync ledger dir: {e}")))?;
    }
    Ok(())
}

/// Independently verify the entire `pii_receipts.jsonl` hash chain, every `ML-DSA-87`
/// (`SigDomain::PiiReceipt`) signature, schema invariants, signed `ledger.head.json` completeness
/// (detecting tail truncation or deleted ledger), and run a deterministic PII canary scan over
/// every serialized receipt row.
pub fn audit_verify(receipts_path: &Path, ml_dsa_87_pk_b64: &str) -> PiiAuditVerifyReport {
    audit_verify_with_expected_head(receipts_path, ml_dsa_87_pk_b64, None)
}

/// Same as [`audit_verify`], additionally enforcing an optional out-of-band trusted
/// `(expected_seq, expected_head_hash)` anchor to defeat full-disk truncation/rollback attacks.
pub fn audit_verify_with_expected_head(
    receipts_path: &Path,
    ml_dsa_87_pk_b64: &str,
    expected_head: Option<(u64, &str)>,
) -> PiiAuditVerifyReport {
    audit_verify_with_expected_anchors(receipts_path, ml_dsa_87_pk_b64, expected_head, None)
}

/// Same as [`audit_verify_with_expected_head`], additionally verifying an optional trusted
/// `(expected_ancestor_seq, expected_ancestor_head)` chain anchor (proving the ledger contains
/// that exact verified receipt at `expected_ancestor_seq` as a hash-chained ancestor of the head).
pub fn audit_verify_with_expected_anchors(
    receipts_path: &Path,
    ml_dsa_87_pk_b64: &str,
    expected_head: Option<(u64, &str)>,
    expected_ancestor: Option<(u64, &str)>,
) -> PiiAuditVerifyReport {
    let mut report = PiiAuditVerifyReport {
        valid: false,
        entries: 0,
        scrub_events: 0,
        reveal_events: 0,
        aborted_reveal_events: 0,
        denied_events: 0,
        purge_events: 0,
        viewer_register_events: 0,
        viewer_revoke_events: 0,
        hwm_bind_events: 0,
        hwm_rebaseline_events: 0,
        pii_leak_findings: 0,
        head_hash: GENESIS_HASH.to_string(),
        head_anchor_verified: false,
        key_trust: None,
        error: None,
    };

    if let Some((anc_seq, anc_hash)) = expected_ancestor
        && (anc_seq == 0 || anc_hash.trim().is_empty())
    {
        report.error = Some(format!(
            "invalid expected ancestor anchor (seq={anc_seq}, hash empty={})",
            anc_hash.trim().is_empty()
        ));
        return report;
    }

    // Take a lock-consistent snapshot of `ledger.head.json`, `ledger.head.pending.json`, and
    // `pii_receipts.jsonl` when inspecting a live store directory.
    let parent_dir = receipts_path.parent().unwrap_or_else(|| Path::new("."));
    let head_path = head_anchor_path_for(receipts_path);
    let pending_head_path = head_pending_path_for(receipts_path);
    let (head_raw, pending_raw, body_res) = {
        let _shared_lock = if parent_dir.join(META_FILE).exists() {
            StoreLockGuard::try_acquire_shared(parent_dir)
        } else {
            None
        };
        (
            fs::read_to_string(&head_path),
            fs::read_to_string(&pending_head_path),
            fs::read_to_string(receipts_path),
        )
    };

    let head_anchor: Option<LedgerHeadAnchor> = match head_raw {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // If this is an initialized store directory (store.meta.json exists), a missing
            // `ledger.head.json` must fail closed instead of silently trusting a prefix/empty dir.
            if parent_dir.join(META_FILE).exists() {
                report.error = Some(
                    "signed ledger head anchor (ledger.head.json) missing for initialized store"
                        .into(),
                );
                return report;
            }
            None
        }
        Err(e) => {
            report.error = Some(format!("failed reading ledger head anchor: {e}"));
            return report;
        }
        Ok(raw) => match serde_json::from_str::<LedgerHeadAnchor>(&raw) {
            Err(e) => {
                report.error = Some(format!("malformed ledger head anchor JSON ({e})"));
                return report;
            }
            Ok(anchor) => {
                if let Err(e) = verify_ledger_head(&anchor, ml_dsa_87_pk_b64) {
                    report.error = Some(e);
                    return report;
                }
                Some(anchor)
            }
        },
    };
    let pending_anchor: Option<LedgerHeadAnchor> = match pending_raw {
        Ok(raw) => serde_json::from_str::<LedgerHeadAnchor>(&raw)
            .ok()
            .filter(|a| verify_ledger_head(a, ml_dsa_87_pk_b64).is_ok()),
        Err(_) => None,
    };

    let body = match body_res {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some((anc_seq, _)) = expected_ancestor {
                report.error = Some(format!(
                    "ledger file missing while expected ancestor requires seq={anc_seq}"
                ));
                return report;
            }
            if let Some((exp_seq, exp_hash)) = expected_head
                && (exp_seq > 0 || exp_hash != GENESIS_HASH)
            {
                report.error = Some(format!(
                    "ledger file missing while expected head requires seq={exp_seq}"
                ));
                return report;
            }
            if let Some(ref anchor) = head_anchor {
                if anchor.seq > 0 || anchor.head_hash != GENESIS_HASH {
                    report.error = Some(format!(
                        "ledger file missing while signed head anchor records seq={}",
                        anchor.seq
                    ));
                    return report;
                }
                report.head_anchor_verified = true;
                report.valid = true;
                return report;
            }
            if expected_head.is_some() {
                report.head_anchor_verified = true;
                report.valid = true;
                return report;
            }
            report.error = Some(
                "ledger file missing and no signed genesis head anchor present".into(),
            );
            return report;
        }
        Err(e) => {
            report.error = Some(format!("failed reading receipts log: {e}"));
            return report;
        }
    };

    let mut expected_prev = GENESIS_HASH.to_string();
    let mut expected_seq = 1u64;
    let mut ancestor_matched = expected_ancestor.is_none();

    for (idx, line) in body.lines().enumerate() {
        let line_no = idx + 1;
        if line.trim().is_empty() {
            continue;
        }

        let rec: PiiReceiptRecord = match serde_json::from_str(line) {
            Ok(r) => r,
            Err(e) => {
                report.head_hash = expected_prev;
                report.error = Some(format!("line {line_no}: malformed receipt JSON ({e})"));
                return report;
            }
        };

        // 1. Sequence & hash chain link check
        if rec.seq != expected_seq || rec.prev_hash != expected_prev {
            report.head_hash = expected_prev;
            report.error = Some(format!(
                "line {line_no}: broken hash chain or seq mismatch (expected seq={expected_seq})"
            ));
            return report;
        }

        // 2. Event type and field hygiene
        match rec.event_type.as_str() {
            EVENT_SCRUB => report.scrub_events += 1,
            EVENT_REVEAL => report.reveal_events += 1,
            EVENT_REVEAL_DENIED => {
                report.denied_events += 1;
                if rec.denial_code.as_deref() == Some("MAPPING_EXPIRED_BEFORE_DECRYPT") {
                    report.aborted_reveal_events += 1;
                }
            }
            EVENT_PURGE => report.purge_events += 1,
            EVENT_VIEWER_REGISTER => report.viewer_register_events += 1,
            EVENT_VIEWER_REVOKE => report.viewer_revoke_events += 1,
            EVENT_HWM_BIND => report.hwm_bind_events += 1,
            EVENT_HWM_REBASELINE => report.hwm_rebaseline_events += 1,
            other => {
                report.head_hash = expected_prev;
                report.error = Some(format!("line {line_no}: unknown event_type `{other}`"));
                return report;
            }
        }
        if (rec.reason.is_some()
            || rec.reason_code.is_some()
            || rec.reason_ticket.is_some()
            || rec.reason_sha3_256.is_some())
            && rec.event_type != EVENT_REVEAL
            && rec.event_type != EVENT_HWM_REBASELINE
        {
            report.head_hash = expected_prev;
            report.error = Some(format!(
                "line {line_no}: reason fields are only permitted on `{EVENT_REVEAL}` or `{EVENT_HWM_REBASELINE}` receipts"
            ));
            return report;
        }

        // 3 & 4. Recompute canonical SHA3-512 event_hash and verify ML-DSA-87 signature
        if let Err(e) = verify_single_receipt_integrity(&rec, ml_dsa_87_pk_b64) {
            report.head_hash = expected_prev;
            report.error = Some(format!("line {line_no}: {e}"));
            return report;
        }

        // 5. Deterministic PII canary scan over every non-cryptographic field & any extra JSON fields
        let leak_hits = scan_receipt_line_for_pii(line, &rec);
        if leak_hits > 0 {
            report.pii_leak_findings += leak_hits;
            report.head_hash = rec.event_hash;
            report.entries += 1;
            report.error = Some(format!(
                "line {line_no}: deterministic PII canary detected {leak_hits} raw PII finding(s) in receipt"
            ));
            return report;
        }

        if let Some((anc_seq, anc_hash)) = expected_ancestor
            && rec.seq == anc_seq
        {
            if rec.event_hash != anc_hash {
                report.head_hash = rec.event_hash;
                report.entries += 1;
                report.error = Some(format!(
                    "expected ancestor mismatch at seq {anc_seq} (found hash={}, expected hash={anc_hash})",
                    report.head_hash
                ));
                return report;
            }
            ancestor_matched = true;
        }

        expected_prev = rec.event_hash;
        expected_seq += 1;
        report.entries += 1;
    }

    report.head_hash = expected_prev;

    if !ancestor_matched
        && let Some((anc_seq, _)) = expected_ancestor
    {
        report.error = Some(format!(
            "ledger has only {} entries; expected ancestor seq {anc_seq} not found",
            report.entries
        ));
        return report;
    }

    // 6. Completeness check against signed `ledger.head.json` (or an interrupted
    //    `ledger.head.pending.json` exactly one validly signed step ahead) and optional out-of-band
    //    expected head.
    if let Some(ref anchor) = head_anchor {
        let matches_committed =
            report.entries as u64 == anchor.seq && report.head_hash == anchor.head_hash;
        let matches_pending = pending_anchor.as_ref().is_some_and(|p| {
            p.seq == anchor.seq + 1
                && report.entries as u64 == p.seq
                && report.head_hash == p.head_hash
        });
        if !matches_committed && !matches_pending {
            report.error = Some(format!(
                "ledger truncated or diverged from signed head anchor (found seq={}, expected seq={})",
                report.entries, anchor.seq
            ));
            return report;
        }
        report.head_anchor_verified = true;
    }
    if let Some((exp_seq, exp_hash)) = expected_head {
        if report.entries as u64 != exp_seq || report.head_hash != exp_hash {
            report.error = Some(format!(
                "ledger diverged from expected head (found seq={} hash={}, expected seq={} hash={})",
                report.entries, report.head_hash, exp_seq, exp_hash
            ));
            return report;
        }
        report.head_anchor_verified = true;
    }

    report.valid = true;
    report
}

// ---------------------------------------------------------------------------
// Deterministic PII Canary & Syntax Validators
// ---------------------------------------------------------------------------

fn strict_tag_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\[PII_[A-Z0-9_]+_[0-9A-F]{12,140}\]$").unwrap())
}

fn strict_fingerprint_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^aid1:[0-9a-f]{32}$").unwrap())
}

fn pure_hex_or_prefixed_hmac_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(?:[a-z]+_)?[0-9a-fA-F]{16,128}$").unwrap())
}

fn strict_opaque_nonce_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[A-Za-z0-9_-]{16,256})$")
            .unwrap()
    })
}

pub fn is_valid_pii_tag(tag: &str) -> bool {
    if tag.contains('*') || tag.contains('?') || tag.chars().any(char::is_whitespace) {
        return false;
    }
    strict_tag_regex().is_match(&canon(tag))
}

/// Closed set of structured reveal reason codes written to the immutable audit ledger (P2-2).
/// Raw free-text reasons are NEVER persisted verbatim in the ledger; only the closed code,
/// optional structured ticket ID (`^[A-Z]{2,12}-[0-9]{1,10}$`), and domain-separated SHA3-256
/// commitment (`reason_sha3_256`) are recorded.
pub const ALLOWED_REASON_CODES: &[&str] = &[
    "INCIDENT",
    "DISPUTE",
    "DSAR",
    "FRAUD",
    "LEGAL",
    "QA_AUDIT",
    "OPS_SUPPORT",
    "HASHED_FREEFORM",
];

fn strict_reason_ticket_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Z]{2,12}-[0-9]{1,10}$").unwrap())
}

fn embedded_reason_ticket_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b([A-Z]{2,12}-[0-9]{1,10})\b").unwrap())
}

fn strict_sha3_256_hex_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9a-f]{64}$").unwrap())
}

fn classify_and_hash_reason(trimmed_reason: &str) -> (String, Option<String>, String) {
    let mut preimage = Vec::with_capacity(19 + trimmed_reason.len());
    preimage.extend_from_slice(b"alex:pii:reason:v1\0");
    preimage.extend_from_slice(trimmed_reason.as_bytes());
    let reason_sha3_256 = hex_lower(&sha3_256(&preimage));

    let prefix_token = trimmed_reason
        .split(|c: char| c == ':' || c == '-' || c.is_whitespace())
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();
    let reason_code = if ALLOWED_REASON_CODES
        .iter()
        .any(|c| *c != "HASHED_FREEFORM" && *c == prefix_token)
    {
        prefix_token
    } else {
        "HASHED_FREEFORM".to_string()
    };

    let reason_ticket = embedded_reason_ticket_regex()
        .captures(trimmed_reason)
        .and_then(|caps| caps.get(1).map(|m| m.as_str().to_string()))
        .filter(|t| strict_reason_ticket_regex().is_match(t));

    (reason_code, reason_ticket, reason_sha3_256)
}

/// Detect Tier-1 PII inside `text` (all categories).
fn detect_pii_categories(text: &str) -> Vec<String> {
    let empty_guard = HashSet::new();
    let dets = detect_filtered(text, &empty_guard, &[], false);
    let mut cats: BTreeSet<String> = BTreeSet::new();
    for d in dets {
        cats.insert(d.label);
    }
    cats.into_iter().collect()
}

/// Detect Tier-1 PII AND heuristic person names inside reveal `reason` text (P2-2).
fn detect_pii_categories_for_reason(text: &str) -> Vec<String> {
    let empty_guard = HashSet::new();
    let dets = detect_filtered(text, &empty_guard, &[], true);
    let mut cats: BTreeSet<String> = BTreeSet::new();
    for d in dets {
        cats.insert(d.label);
    }
    cats.into_iter().collect()
}

/// Verify an out-of-band `signing_pks_hash` against `store.meta.json` in constant time (P2-4).
pub fn verify_signing_pks_hash(meta: &StoreMeta, expected_hex: &str) -> Result<(), PiiStoreError> {
    let actual = meta.signing_pks.canonical_hash_hex();
    let expected = expected_hex.trim().to_ascii_lowercase();
    if expected.is_empty()
        || constant_time::verify_slices_are_equal(actual.as_bytes(), expected.as_bytes()).is_err()
    {
        return Err(PiiStoreError::InvalidInput(format!(
            "signing_pks_hash mismatch (store meta has `{actual}`, expected `{expected}`)"
        )));
    }
    Ok(())
}

/// Deterministic PII canary over a serialized receipt JSONL line.
///
/// Cryptographically verified fixed-format fields (`prev_hash`, `event_hash`, `ml_dsa_87_sig_b64`,
/// integer timestamps/counters) and schema-validated opaque tokens (`[PII_...]`, `aid1:<32hex>`,
/// hex `conversation_hmac`, opaque `request_nonce`) are excluded from false-positive 10-digit
/// phone/UUID/generic-entropy heuristics, while every human-readable field AND any unexpected
/// extra JSON keys are scanned with `belt::detect_filtered`.
fn scan_receipt_line_for_pii(raw_line: &str, rec: &PiiReceiptRecord) -> usize {
    let mut hits = 0usize;
    let all_cats = HashSet::new();
    let structured_no_phone_uuid_cats: HashSet<String> = [
        CAT_CPF,
        CAT_CNPJ,
        CAT_CNS,
        CAT_CEP,
        CAT_EMAIL,
        CAT_CARD,
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let structured_with_phone_cats: HashSet<String> = [
        CAT_CPF,
        CAT_CNPJ,
        CAT_CNS,
        CAT_CEP,
        CAT_EMAIL,
        CAT_CARD,
        CAT_PHONE,
    ]
    .into_iter()
    .map(String::from)
    .collect();

    let known_secret_hits = |s: &str| -> usize {
        scan_secrets(s)
            .into_iter()
            .filter(|d| matches!(d.confidence, Confidence::High | Confidence::Medium))
            .count()
    };

    // Full scan on free-text / descriptive fields (including heuristic names on legacy `reason`).
    if let Some(reason) = &rec.reason {
        hits += detect_filtered(reason, &all_cats, &[], true).len();
    }
    if let Some(code) = &rec.reason_code
        && !ALLOWED_REASON_CODES.contains(&code.as_str())
    {
        hits += detect_filtered(code, &all_cats, &[], true).len().max(1);
    }
    if let Some(ticket) = &rec.reason_ticket
        && !strict_reason_ticket_regex().is_match(ticket)
    {
        hits += detect_filtered(ticket, &all_cats, &[], true).len().max(1);
    }
    if let Some(h) = &rec.reason_sha3_256
        && !strict_sha3_256_hex_regex().is_match(h)
    {
        hits += detect_filtered(h, &all_cats, &[], false).len().max(1);
    }
    hits += detect_filtered(&rec.tenant_id, &all_cats, &[], false).len();
    if let Some(pv) = &rec.policy_version {
        hits += detect_filtered(pv, &all_cats, &[], false).len();
    }
    if let Some(sub) = &rec.viewer_automagik_sub {
        // OIDC `sub` may be a UUID or random opaque ID; forbid all structured PII + known secrets.
        hits += detect_filtered(sub, &structured_with_phone_cats, &[], false).len();
        hits += known_secret_hits(sub);
    }
    if let Some(dc) = &rec.denial_code {
        hits += detect_filtered(dc, &all_cats, &[], false).len();
    }
    if let Some(alg) = &rec.viewer_key_alg {
        hits += detect_filtered(alg, &all_cats, &[], false).len();
    }
    if let Some(pk_b64) = &rec.viewer_public_key_b64 {
        let valid_pk = rec
            .viewer_key_alg
            .as_deref()
            .and_then(|a| ViewerKeyAlg::parse(a).ok())
            .is_some_and(|alg| validate_viewer_public_key(alg, pk_b64).is_ok());
        if !valid_pk {
            hits += detect_filtered(pk_b64, &all_cats, &[], false).len().max(1);
        }
    }
    if let Some(hwm_id) = &rec.hwm_id
        && !is_valid_hwm_id(hwm_id)
    {
        hits += detect_filtered(hwm_id, &all_cats, &[], false).len().max(1);
    }
    for t in &rec.allowed_tenants {
        hits += detect_filtered(t, &all_cats, &[], false).len();
    }
    for c in &rec.allowed_categories {
        hits += detect_filtered(c, &all_cats, &[], false).len();
    }
    for cat_key in rec.category_counts.keys() {
        hits += detect_filtered(cat_key, &all_cats, &[], false).len();
    }

    // Protocol-formatted token fields: validate strict syntax; full scan if non-conforming.
    if !pure_hex_or_prefixed_hmac_regex().is_match(&rec.conversation_hmac)
        && rec.conversation_hmac != "tenant_purge"
        && rec.conversation_hmac != "store_governance"
    {
        hits += detect_filtered(&rec.conversation_hmac, &all_cats, &[], false).len();
    }
    if let Some(fp) = &rec.viewer_automagik_id_fingerprint
        && !strict_fingerprint_regex().is_match(fp)
    {
        hits += detect_filtered(fp, &all_cats, &[], false).len();
    }
    if let Some(nonce) = &rec.request_nonce {
        if strict_opaque_nonce_regex().is_match(nonce) {
            // High-entropy anti-replay nonces legitimately have high Shannon entropy and may be UUIDs;
            // still catch structured PII (CPF/CNPJ/CNS/CEP/email/card) and known vendor secrets.
            hits += detect_filtered(nonce, &structured_no_phone_uuid_cats, &[], false).len();
            hits += known_secret_hits(nonce);
        } else {
            hits += detect_filtered(nonce, &all_cats, &[], false).len();
        }
    }
    for t in rec.tags.iter().chain(rec.unmatched_tags.iter()) {
        if !strict_tag_regex().is_match(t) {
            hits += detect_filtered(t, &all_cats, &[], false).len().max(1);
        }
    }
    for cf in &rec.collision_flags {
        if !strict_tag_regex().is_match(&cf.base_tag) {
            hits += detect_filtered(&cf.base_tag, &all_cats, &[], false)
                .len()
                .max(1);
        }
        if !strict_tag_regex().is_match(&cf.resolved_tag) {
            hits += detect_filtered(&cf.resolved_tag, &all_cats, &[], false)
                .len()
                .max(1);
        }
    }

    // Catch raw PII smuggled into unknown/extra JSON fields appended to the line.
    if let Ok(serde_json::Value::Object(mut obj)) = serde_json::from_str::<serde_json::Value>(raw_line) {
        const KNOWN_KEYS: &[&str] = &[
            "seq",
            "ts",
            "event_type",
            "tenant_id",
            "conversation_hmac",
            "policy_version",
            "viewer_automagik_sub",
            "viewer_automagik_id_fingerprint",
            "viewer_key_alg",
            "viewer_public_key_b64",
            "allowed_tenants",
            "allowed_categories",
            "blind",
            "hwm_id",
            "category_counts",
            "tags",
            "unmatched_tags",
            "collision_flags",
            "reason",
            "reason_code",
            "reason_ticket",
            "reason_sha3_256",
            "ttl_secs",
            "expires_at",
            "request_nonce",
            "denial_code",
            "purged_count",
            "prev_hash",
            "event_hash",
            "ml_dsa_87_sig_b64",
        ];
        for k in KNOWN_KEYS {
            obj.remove(*k);
        }
        if !obj.is_empty()
            && let Ok(extra_json) = serde_json::to_string(&obj)
        {
            hits += detect_filtered(&extra_json, &all_cats, &[], false).len();
        }
    }

    hits
}

// ---------------------------------------------------------------------------
// Tagging & HMAC Helpers
// ---------------------------------------------------------------------------

fn compute_base_tag_and_hex(pepper: &[u8; 32], category: &str, norm: &str) -> (String, String) {
    let cat_upper = category.to_ascii_uppercase();
    let key = hmac::Key::new(hmac::HMAC_SHA256, pepper);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(category.as_bytes());
    ctx.update(b":");
    ctx.update(norm.as_bytes());
    let sig = ctx.sign();
    let bytes = sig.as_ref();
    let mut hex12 = String::with_capacity(12);
    for &b in &bytes[..6] {
        use std::fmt::Write;
        let _ = write!(&mut hex12, "{b:02X}");
    }
    let tag = format!("[PII_{cat_upper}_{hex12}]");
    (tag, hex12)
}

fn compute_collision_ext_byte(
    pepper: &[u8; 32],
    base_tag: &str,
    norm: &str,
    attempt: u32,
) -> u8 {
    let key = hmac::Key::new(hmac::HMAC_SHA256, pepper);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(base_tag.as_bytes());
    ctx.update(&[0x00]);
    ctx.update(norm.as_bytes());
    ctx.update(&[0x00]);
    ctx.update(&attempt.to_le_bytes());
    ctx.sign().as_ref()[0]
}

fn compute_value_mac_hex(pepper: &[u8; 32], category: &str, norm: &str) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, pepper);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(b"cmp:");
    ctx.update(category.as_bytes());
    ctx.update(&[0x00]);
    ctx.update(norm.as_bytes());
    hex_lower(ctx.sign().as_ref())
}

// ---------------------------------------------------------------------------
// File Hygiene & Master Key Helpers
// ---------------------------------------------------------------------------

fn set_dir_mode_0700(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
}

fn sync_parent_dir(path: &Path) -> Result<(), PiiStoreError> {
    #[cfg(unix)]
    {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            let dir = File::open(parent).map_err(|e| {
                PiiStoreError::Io(format!("open dir {} for fsync: {e}", parent.display()))
            })?;
            dir.sync_all().map_err(|e| {
                PiiStoreError::Io(format!("fsync dir {}: {e}", parent.display()))
            })?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn write_json_private<T: Serialize>(path: &Path, value: &T) -> Result<(), PiiStoreError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let existed = parent.exists();
        fs::create_dir_all(parent)
            .map_err(|e| PiiStoreError::Io(format!("create dir {}: {e}", parent.display())))?;
        if !existed {
            set_dir_mode_0700(parent);
        }
    }
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| PiiStoreError::Format(format!("serialize {}: {e}", path.display())))?;
    write_private_atomic(path, &bytes)
        .map_err(|e| PiiStoreError::Io(format!("atomic write {}: {e}", path.display())))?;
    sync_parent_dir(path)?;
    Ok(())
}

/// Read a 32-byte master custody key from `path` (supports 32 raw bytes, 64 hex chars, or base64).
pub fn read_master_key_file(path: &Path) -> Result<Zeroizing<[u8; 32]>, PiiStoreError> {
    let raw = Zeroizing::new(
        fs::read(path)
            .map_err(|e| PiiStoreError::InvalidMasterKey(format!("read {}: {e}", path.display())))?,
    );
    if raw.len() == 32 {
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&raw);
        return Ok(key);
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| PiiStoreError::InvalidMasterKey("key file is neither 32 bytes nor UTF-8".into()))?
        .trim();
    if text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut key = Zeroizing::new([0u8; 32]);
        for i in 0..32 {
            key[i] = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16)
                .map_err(|_| PiiStoreError::InvalidMasterKey("invalid hex key".into()))?;
        }
        return Ok(key);
    }
    let decoded = Zeroizing::new(
        B64.decode(text)
            .map_err(|_| PiiStoreError::InvalidMasterKey("expected 32 raw bytes, 64 hex chars, or 32-byte base64".into()))?,
    );
    if decoded.len() != 32 {
        return Err(PiiStoreError::InvalidMasterKey(format!(
            "decoded master key must be 32 bytes (got {})",
            decoded.len()
        )));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&decoded);
    Ok(key)
}

/// Generate a fresh 32-byte master custody key and publish it atomically (`0600`) to `path`
/// WITHOUT replacing an existing key file (fails with `Io` if `path` already exists).
pub fn generate_and_write_master_key_file(path: &Path) -> Result<Zeroizing<[u8; 32]>, PiiStoreError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let existed = parent.exists();
    fs::create_dir_all(parent)
        .map_err(|e| PiiStoreError::Io(format!("create key dir {}: {e}", parent.display())))?;
    if !existed {
        set_dir_mode_0700(parent);
    }

    let key = random_bytes_32();
    let hex = Zeroizing::new(format!("{}\n", hex_lower(key.as_ref())));

    let tmp_name = format!(
        ".key-tmp-{}-{}",
        std::process::id(),
        hex_lower(&random_bytes_32()[..8])
    );
    let tmp_path = parent.join(tmp_name);
    {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts.open(&tmp_path).map_err(|e| {
            PiiStoreError::Io(format!("create temp key {}: {e}", tmp_path.display()))
        })?;
        f.write_all(hex.as_bytes()).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            PiiStoreError::Io(format!("write temp key {}: {e}", tmp_path.display()))
        })?;
        f.sync_all().map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            PiiStoreError::Io(format!("fsync temp key {}: {e}", tmp_path.display()))
        })?;
    }

    // Atomic no-replace publication via POSIX hard_link; never overwrites an existing key.
    let link_res = fs::hard_link(&tmp_path, path);
    let _ = fs::remove_file(&tmp_path);
    match link_res {
        Ok(()) => {
            sync_parent_dir(path)?;
            Ok(key)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(PiiStoreError::Io(format!(
            "master key file already exists at {} (refusing to overwrite)",
            path.display()
        ))),
        Err(e) => Err(PiiStoreError::Io(format!(
            "publish master key {}: {e}",
            path.display()
        ))),
    }
}

fn resolve_path_for_containment(
    path: &Path,
    reject_dangling_symlinks: bool,
) -> Result<PathBuf, PiiStoreError> {
    use std::path::Component;

    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| PiiStoreError::Io(format!("read current_dir: {e}")))?
            .join(path)
    };

    // Walk components left-to-right, canonicalizing each existing prefix as we go so OS-level
    // symlinks (such as macOS `/var -> /private/var`) and intermediate symlinks are resolved
    // BEFORE `..` parent traversal is applied.
    let mut resolved = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(p) => resolved.push(p.as_os_str()),
            Component::RootDir => resolved.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if resolved.exists() {
                    resolved = fs::canonicalize(&resolved).map_err(|e| {
                        PiiStoreError::Io(format!("canonicalize {}: {e}", resolved.display()))
                    })?;
                }
                resolved.pop();
            }
            Component::Normal(part) => {
                resolved.push(part);
                if resolved.exists() {
                    resolved = fs::canonicalize(&resolved).map_err(|e| {
                        PiiStoreError::Io(format!("canonicalize {}: {e}", resolved.display()))
                    })?;
                } else if reject_dangling_symlinks
                    && let Ok(meta) = fs::symlink_metadata(&resolved)
                    && meta.file_type().is_symlink()
                {
                    return Err(PiiStoreError::InvalidMasterKey(format!(
                        "refusing dangling symlink component {}",
                        resolved.display()
                    )));
                }
            }
        }
    }
    Ok(resolved)
}

// Clippy on Linux does not see the macOS and Windows part and would delete it.
#[allow(clippy::needless_bool)]
fn path_is_within(candidate: &Path, dir: &Path) -> bool {
    if candidate == dir || candidate.starts_with(dir) {
        return true;
    }
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        let c_parts: Vec<String> = candidate
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
            .collect();
        let d_parts: Vec<String> = dir
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
            .collect();
        if c_parts.len() >= d_parts.len() && c_parts[..d_parts.len()] == d_parts[..] {
            return true;
        }
    }
    false
}

/// Fail-closed placement guard (P1-1 / R4 / R6): refuse any master key or device key path located
/// inside (or symlinked/hard-linked into) `store_dir`, as well as a symlinked or dangling-symlink
/// `store_dir`, so backups/copies of `store_dir` never co-locate key material alongside sealed PII
/// ciphertext and sealed ledger signing keys.
pub fn ensure_key_file_outside_store_dir(
    store_dir: &Path,
    key_file: &Path,
) -> Result<(), PiiStoreError> {
    if let Ok(meta) = fs::symlink_metadata(store_dir)
        && meta.file_type().is_symlink()
    {
        return Err(PiiStoreError::InvalidMasterKey(format!(
            "refusing symlinked store directory {}",
            store_dir.display()
        )));
    }
    if let Ok(meta) = fs::symlink_metadata(key_file) {
        if meta.file_type().is_symlink() {
            return Err(PiiStoreError::InvalidMasterKey(format!(
                "refusing symlinked key file {}",
                key_file.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.nlink() > 1 {
                return Err(PiiStoreError::InvalidMasterKey(format!(
                    "refusing hard-linked key file {} (nlink={})",
                    key_file.display(),
                    meta.nlink()
                )));
            }
        }
    }
    let resolved_store = resolve_path_for_containment(store_dir, true)?;
    let resolved_key = resolve_path_for_containment(key_file, true)?;
    if path_is_within(&resolved_key, &resolved_store) {
        return Err(PiiStoreError::InvalidMasterKey(format!(
            "key file {} must NOT live inside store directory {} (keep custody key in a separate directory outside the store or use --passphrase-env)",
            key_file.display(),
            store_dir.display()
        )));
    }
    Ok(())
}

pub fn receipts_file_path(store_dir: &Path) -> PathBuf {
    store_dir.join(RECEIPTS_FILE)
}

pub fn read_store_meta(store_dir: &Path) -> Result<StoreMeta, PiiStoreError> {
    let path = store_dir.join(META_FILE);
    let raw = fs::read_to_string(&path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            PiiStoreError::StoreNotFound(store_dir.display().to_string())
        } else {
            PiiStoreError::Io(format!("read {}: {e}", path.display()))
        }
    })?;
    let meta: StoreMeta = serde_json::from_str(&raw)
        .map_err(|e| PiiStoreError::Format(format!("parse {}: {e}", path.display())))?;
    if meta.schema != STORE_SCHEMA {
        return Err(PiiStoreError::Format(format!(
            "unsupported store schema `{}` (expected `{STORE_SCHEMA}`)",
            meta.schema
        )));
    }
    Ok(meta)
}

// ---------------------------------------------------------------------------
// Governed PII Store Engine
// ---------------------------------------------------------------------------

pub struct PiiStore {
    store_dir: PathBuf,
    master_key: Zeroizing<[u8; 32]>,
    meta: StoreMeta,
    signing_sk: PqcSigningSecretKeys,
    mappings: MappingDatabase,
    reviewers: ReviewerRegistry,
    consumed_nonces: ConsumedNonces,
    ledger: PiiAuditLedger,
    /// Optional out-of-store monotonic high-water mark path (Gate B Option A / B1).
    /// When attached, every state-advancing mutation verifies against and automatically advances
    /// this file under `LOCK_EX` so revocations, registrations, blind marks, scrubs, purges, and
    /// reveals cannot be rolled back by restoring a coherent pre-change store snapshot.
    hwm_path: Option<PathBuf>,
}

impl PiiStore {
    /// Initialize a brand-new governed PII store using a 32-byte master custody key.
    pub fn init_with_master_key(
        store_dir: &Path,
        master_key: Zeroizing<[u8; 32]>,
        initial_tenant: Option<&str>,
    ) -> Result<Self, PiiStoreError> {
        let meta_path = store_dir.join(META_FILE);
        if meta_path.exists() {
            return Err(PiiStoreError::StoreAlreadyExists(
                store_dir.display().to_string(),
            ));
        }
        Self::init_internal(store_dir, master_key, MasterKeyMode::KeyFile, initial_tenant, None)
    }

    /// Initialize a brand-new governed PII store deriving the master custody key via `alex-vault`
    /// `derive_owner_kek` (Argon2id + SP 800-56C SHA3-256).
    pub fn init_with_passphrase(
        store_dir: &Path,
        passphrase: &[u8],
        device_factor: Option<&[u8]>,
        initial_tenant: Option<&str>,
    ) -> Result<Self, PiiStoreError> {
        let meta_path = store_dir.join(META_FILE);
        if meta_path.exists() {
            return Err(PiiStoreError::StoreAlreadyExists(
                store_dir.display().to_string(),
            ));
        }
        if passphrase.is_empty() {
            return Err(PiiStoreError::InvalidMasterKey(
                "passphrase must not be empty".into(),
            ));
        }
        let store_id = format!("piis_{}", hex_lower(&random_bytes_32()[..16]));
        let salt = random_bytes_32();
        let kdf_params = KdfParams::floor();
        let master_key = derive_owner_kek(passphrase, &salt, kdf_params, &store_id, device_factor)
            .map_err(|e| PiiStoreError::Crypto(e.to_string()))?;
        let mode = MasterKeyMode::PassphraseKdf {
            salt_b64: B64.encode(*salt),
            kdf_params,
            uses_device_factor: device_factor.is_some(),
        };
        Self::init_internal(store_dir, master_key, mode, initial_tenant, Some(store_id))
    }

    fn init_internal(
        store_dir: &Path,
        master_key: Zeroizing<[u8; 32]>,
        key_mode: MasterKeyMode,
        initial_tenant: Option<&str>,
        store_id_override: Option<String>,
    ) -> Result<Self, PiiStoreError> {
        fs::create_dir_all(store_dir)
            .map_err(|e| PiiStoreError::Io(format!("create store dir {}: {e}", store_dir.display())))?;
        set_dir_mode_0700(store_dir);
        let lock = StoreLockGuard::acquire(store_dir)?;
        // Authoritative existence check under `store.lock` so concurrent initializers never race.
        if store_dir.join(META_FILE).exists() {
            return Err(PiiStoreError::StoreAlreadyExists(
                store_dir.display().to_string(),
            ));
        }

        let store_id = store_id_override
            .unwrap_or_else(|| format!("piis_{}", hex_lower(&random_bytes_32()[..16])));
        let (signing_pks, signing_sk) = generate_pqc_signing_keypairs()
            .map_err(|e| PiiStoreError::Crypto(e.to_string()))?;

        let signing_bundle = signing_sk.to_bundle();
        let signing_bundle_json = Zeroizing::new(
            serde_json::to_vec(&signing_bundle)
                .map_err(|e| PiiStoreError::Crypto(format!("serialize signing bundle: {e}")))?,
        );
        let signer_aad = ledger_signer_aad(&store_id, &signing_pks);
        let sealed_signing_sk = aead_seal(&master_key, &signer_aad, &signing_bundle_json)
            .map_err(|e| PiiStoreError::Crypto(e.to_string()))?;

        let meta = StoreMeta {
            schema: STORE_SCHEMA.to_string(),
            store_id,
            created_at_unix: now_unix(),
            key_mode,
            signing_pks,
            sealed_signing_sk,
            sealed_tenants: BTreeMap::new(),
        };

        let mut store = Self {
            store_dir: store_dir.to_path_buf(),
            master_key,
            meta,
            signing_sk,
            mappings: MappingDatabase::default(),
            reviewers: ReviewerRegistry::default(),
            consumed_nonces: ConsumedNonces::default(),
            ledger: PiiAuditLedger::new(receipts_file_path(store_dir)),
            hwm_path: None,
        };

        if let Some(tid) = initial_tenant {
            store.provision_tenant_locked(&lock, tid)?;
        } else {
            store.save_meta()?;
        }
        store.save_mappings()?;
        store.save_reviewers()?;
        store.save_nonces()?;
        store.ledger.init_head_anchor(&store.signing_sk)?;
        Ok(store)
    }

    /// Open an existing governed PII store using its 32-byte master custody key.
    pub fn open_with_master_key(
        store_dir: &Path,
        master_key: Zeroizing<[u8; 32]>,
    ) -> Result<Self, PiiStoreError> {
        let meta = read_store_meta(store_dir)?;
        Self::open_internal(store_dir, meta, master_key)
    }

    /// Open an existing passphrase-derived governed PII store using `derive_owner_kek`.
    pub fn open_with_passphrase(
        store_dir: &Path,
        passphrase: &[u8],
        device_factor: Option<&[u8]>,
    ) -> Result<Self, PiiStoreError> {
        let meta = read_store_meta(store_dir)?;
        let MasterKeyMode::PassphraseKdf {
            ref salt_b64,
            kdf_params,
            uses_device_factor,
        } = meta.key_mode
        else {
            return Err(PiiStoreError::InvalidMasterKey(
                "store was initialized with a key file, not passphrase KDF".into(),
            ));
        };
        if uses_device_factor && device_factor.is_none() {
            return Err(PiiStoreError::InvalidMasterKey(
                "store requires a device factor alongside passphrase".into(),
            ));
        }
        let salt_raw = B64
            .decode(salt_b64)
            .map_err(|e| PiiStoreError::Format(format!("invalid KDF salt base64: {e}")))?;
        let salt: [u8; 32] = salt_raw
            .try_into()
            .map_err(|_| PiiStoreError::Format("invalid KDF salt length".into()))?;
        let master_key = derive_owner_kek(passphrase, &salt, kdf_params, &meta.store_id, device_factor)
            .map_err(|e| PiiStoreError::Crypto(e.to_string()))?;
        Self::open_internal(store_dir, meta, master_key)
    }

    /// Open an existing governed PII store using its 32-byte master custody key and attach an
    /// out-of-store high-water mark (fail-closed if HWM is missing, tampered, or ahead of store).
    #[allow(dead_code)]
    pub fn open_with_master_key_and_hwm(
        store_dir: &Path,
        master_key: Zeroizing<[u8; 32]>,
        hwm_path: &Path,
    ) -> Result<Self, PiiStoreError> {
        let mut store = Self::open_with_master_key(store_dir, master_key)?;
        store.sync_high_water_mark(hwm_path)?;
        Ok(store)
    }

    /// Open an existing passphrase-derived governed PII store and attach an out-of-store
    /// high-water mark (fail-closed if HWM is missing, tampered, or ahead of store).
    #[allow(dead_code)]
    pub fn open_with_passphrase_and_hwm(
        store_dir: &Path,
        passphrase: &[u8],
        device_factor: Option<&[u8]>,
        hwm_path: &Path,
    ) -> Result<Self, PiiStoreError> {
        let mut store = Self::open_with_passphrase(store_dir, passphrase, device_factor)?;
        store.sync_high_water_mark(hwm_path)?;
        Ok(store)
    }

    fn open_internal(
        store_dir: &Path,
        meta: StoreMeta,
        master_key: Zeroizing<[u8; 32]>,
    ) -> Result<Self, PiiStoreError> {
        let lock = StoreLockGuard::acquire(store_dir)?;
        let signer_aad = ledger_signer_aad(&meta.store_id, &meta.signing_pks);
        let signing_json = aead_open(&master_key, &signer_aad, &meta.sealed_signing_sk)
            .map_err(|e| PiiStoreError::Crypto(format!("unseal ledger signing key failed: {e}")))?;
        let signing_bundle: PqcSigningSecretBundle = serde_json::from_slice(&signing_json)
            .map_err(|e| PiiStoreError::Format(format!("decode signing bundle: {e}")))?;
        let signing_sk = PqcSigningSecretKeys::from_bundle(&signing_bundle)
            .map_err(|e| PiiStoreError::Crypto(e.to_string()))?;

        // Fail closed when any required authenticated state file is missing or tampered.
        let mappings: MappingDatabase = read_json_required(&store_dir.join(MAPPINGS_FILE))?;
        let reviewers: ReviewerRegistry = read_json_required(&store_dir.join(REVIEWERS_FILE))?;
        let consumed_nonces: ConsumedNonces = read_json_required(&store_dir.join(NONCES_FILE))?;

        let mut store = Self {
            store_dir: store_dir.to_path_buf(),
            master_key,
            meta,
            signing_sk,
            mappings,
            reviewers,
            consumed_nonces,
            ledger: PiiAuditLedger::new(receipts_file_path(store_dir)),
            hwm_path: None,
        };
        store.verify_state_macs_under_lock(&lock)?;
        Ok(store)
    }

    fn try_roll_forward_reviewers_from_tail(
        &mut self,
        tail_rev_gen: u64,
        tail_rec: Option<&PiiReceiptRecord>,
    ) -> Result<bool, PiiStoreError> {
        if self.reviewers.generation.checked_add(1) != Some(tail_rev_gen) {
            return Ok(false);
        }
        let Some(rec) = tail_rec else {
            return Ok(false);
        };
        match rec.event_type.as_str() {
            EVENT_VIEWER_REVOKE => {
                let Some(fp) = rec.viewer_automagik_id_fingerprint.as_deref() else {
                    return Ok(false);
                };
                let Some(existing) = self.reviewers.viewers.get(fp) else {
                    // Stale reviewers.json does not contain the viewer being revoked ->
                    // does not match the pre-revoke state; refuse to roll forward.
                    return Ok(false);
                };
                if rec.viewer_automagik_sub.as_deref() != Some(existing.automagik_sub.as_str()) {
                    return Ok(false);
                }
                self.reviewers.viewers.remove(fp);
                self.reviewers.generation = tail_rev_gen;
                self.save_reviewers()?;
                Ok(true)
            }
            EVENT_VIEWER_REGISTER => {
                let (
                    Some(sub),
                    Some(fp),
                    Some(alg_str),
                    Some(pk_b64),
                    Some(max_ttl_secs),
                ) = (
                    rec.viewer_automagik_sub.as_deref(),
                    rec.viewer_automagik_id_fingerprint.as_deref(),
                    rec.viewer_key_alg.as_deref(),
                    rec.viewer_public_key_b64.as_deref(),
                    rec.ttl_secs,
                )
                else {
                    return Ok(false);
                };
                if rec.allowed_tenants.is_empty()
                    || max_ttl_secs == 0
                    || max_ttl_secs > MAX_REVEAL_TTL_SECS
                {
                    return Ok(false);
                }
                let Ok(key_alg) = ViewerKeyAlg::parse(alg_str) else {
                    return Ok(false);
                };
                if validate_viewer_public_key(key_alg, pk_b64).is_err() {
                    return Ok(false);
                }
                let expected_fp = compute_automagik_fingerprint(sub, key_alg, pk_b64);
                if constant_time::verify_slices_are_equal(expected_fp.as_bytes(), fp.as_bytes())
                    .is_err()
                {
                    return Ok(false);
                }
                let replayed = ViewerRecord {
                    automagik_sub: sub.to_string(),
                    key_alg,
                    public_key_b64: pk_b64.to_string(),
                    viewer_fingerprint: fp.to_string(),
                    allowed_tenants: rec.allowed_tenants.clone(),
                    allowed_categories: rec.allowed_categories.clone(),
                    max_ttl_secs,
                    registered_at_unix: rec.ts,
                };
                self.reviewers.viewers.insert(fp.to_string(), replayed);
                self.reviewers.generation = tail_rev_gen;
                self.save_reviewers()?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn try_roll_forward_blind_set_from_tail(
        &mut self,
        tail_blind_gen: u64,
        tail_rec: Option<&PiiReceiptRecord>,
    ) -> Result<bool, PiiStoreError> {
        if self.mappings.blind_generation.checked_add(1) != Some(tail_blind_gen) {
            return Ok(false);
        }
        let Some(rec) = tail_rec else {
            return Ok(false);
        };
        let is_blind_scrub = rec.event_type == EVENT_SCRUB
            && (rec.blind == Some(true) || rec.policy_version.as_deref() == Some("mark_blind"));
        if !is_blind_scrub {
            return Ok(false);
        }
        if rec.tenant_id.trim().is_empty()
            || validate_conversation_hmac(&rec.conversation_hmac).is_err()
        {
            return Ok(false);
        }
        if self
            .mappings
            .is_blind(&rec.tenant_id, &rec.conversation_hmac)
        {
            // blind_gen only bumps on the FIRST blind transition for this conversation;
            // if already blind in stale mappings.json, state does not match pre-bump state.
            return Ok(false);
        }
        self.mappings
            .blind_conversations
            .entry(rec.tenant_id.clone())
            .or_default()
            .insert(rec.conversation_hmac.clone());
        self.mappings.blind_generation = tail_blind_gen;
        self.save_mappings()?;
        Ok(true)
    }

    fn verify_state_macs_under_lock(&mut self, _lock: &StoreLockGuard) -> Result<(), PiiStoreError> {
        // R1 + R1-bis + R3a: Under `LOCK_EX`, run `verified_tail` FIRST (recovering/promoting any
        // pending head anchor matching the actual ledger tail). Authenticate each on-disk state
        // file's MAC at its own generation FIRST, then enforce strict generation equality OR
        // perform deterministic roll-forward replay ONLY when `state.gen + 1 == tail.gen` AND the
        // verified signed tail receipt is the exact matching governance/blind-scrub event.
        // Never blindly re-MAC stale state to the head's generation.
        let tail = self
            .ledger
            .verified_tail(&self.meta.signing_pks.ml_dsa_87_pk_b64)?;

        let expected_rev = compute_reviewers_mac_hex(
            &self.master_key,
            &self.meta.store_id,
            self.reviewers.generation,
            &self.reviewers.viewers,
        );
        verify_mac_hex(&expected_rev, &self.reviewers.mac_hex, "viewer registry")?;

        let expected_blind = compute_blind_set_mac_hex(
            &self.master_key,
            &self.meta.store_id,
            self.mappings.blind_generation,
            &self.mappings.blind_conversations,
        );
        verify_mac_hex(
            &expected_blind,
            &self.mappings.blind_set_mac_hex,
            "blind calibration set",
        )?;

        let expected_nonces = compute_nonces_mac_hex(
            &self.master_key,
            &self.meta.store_id,
            &self.consumed_nonces.nonces,
            &self.consumed_nonces.replay_denied_nonces,
        );
        verify_mac_hex(
            &expected_nonces,
            &self.consumed_nonces.mac_hex,
            "consumed nonces",
        )?;

        if self.reviewers.generation != tail.reviewers_gen
            && !self.try_roll_forward_reviewers_from_tail(
                tail.reviewers_gen,
                tail.tail_receipt.as_ref(),
            )?
        {
            return Err(PiiStoreError::Crypto(format!(
                "viewer registry generation {} does not match verified ledger tail generation {} (possible rollback or interrupted revoke)",
                self.reviewers.generation, tail.reviewers_gen
            )));
        }
        if self.mappings.blind_generation != tail.blind_gen
            && !self.try_roll_forward_blind_set_from_tail(
                tail.blind_gen,
                tail.tail_receipt.as_ref(),
            )?
        {
            return Err(PiiStoreError::Crypto(format!(
                "blind calibration set generation {} does not match verified ledger tail generation {} (possible rollback)",
                self.mappings.blind_generation, tail.blind_gen
            )));
        }
        Ok(())
    }

    fn reload_state_under_lock(&mut self, lock: &StoreLockGuard) -> Result<(), PiiStoreError> {
        let disk_meta = read_store_meta(&self.store_dir)?;
        if disk_meta.store_id != self.meta.store_id {
            return Err(PiiStoreError::Format(
                "store_id changed on disk while store handle was open".into(),
            ));
        }
        self.meta = disk_meta;
        self.mappings = read_json_required(&self.store_dir.join(MAPPINGS_FILE))?;
        self.reviewers = read_json_required(&self.store_dir.join(REVIEWERS_FILE))?;
        self.consumed_nonces = read_json_required(&self.store_dir.join(NONCES_FILE))?;
        self.verify_state_macs_under_lock(lock)?;
        Ok(())
    }

    #[allow(dead_code)]
    pub fn store_dir(&self) -> &Path {
        &self.store_dir
    }

    pub fn meta(&self) -> &StoreMeta {
        &self.meta
    }

    pub fn signing_pks(&self) -> &PqcSigningPublicKeys {
        &self.meta.signing_pks
    }

    #[allow(dead_code)]
    pub fn receipts_path(&self) -> &Path {
        self.ledger.path()
    }

    pub fn has_tenant(&self, tenant_id: &str) -> bool {
        self.meta.sealed_tenants.contains_key(tenant_id)
    }

    /// Provision a new tenant with freshly minted `TenantKeyMaterial` sealed under the master key.
    pub fn provision_tenant(&mut self, tenant_id: &str) -> Result<(), PiiStoreError> {
        let lock = StoreLockGuard::acquire(&self.store_dir)?;
        self.reload_state_under_lock(&lock)?;
        self.verify_and_advance_configured_hwm_under_lock(&lock)?;
        self.provision_tenant_locked(&lock, tenant_id)
    }

    fn provision_tenant_locked(
        &mut self,
        _lock: &StoreLockGuard,
        tenant_id: &str,
    ) -> Result<(), PiiStoreError> {
        let tid = tenant_id.trim();
        if tid.is_empty()
            || tid.contains('*')
            || tid.chars().any(char::is_whitespace)
            || tid.chars().any(char::is_control)
            || tid.chars().count() > 128
        {
            return Err(PiiStoreError::InvalidInput(
                "tenant_id must be 1..=128 chars without wildcards, whitespace, or control chars"
                    .into(),
            ));
        }
        let has_secret = scan_secrets(tid)
            .into_iter()
            .any(|d| matches!(d.confidence, Confidence::High | Confidence::Medium));
        if !detect_pii_categories(tid).is_empty() || has_secret {
            return Err(PiiStoreError::InvalidInput(
                "tenant_id must be an opaque identifier without raw PII or secrets".into(),
            ));
        }
        if self.meta.sealed_tenants.contains_key(tid) {
            return Err(PiiStoreError::TenantAlreadyExists(tid.to_string()));
        }

        let keys = TenantKeyMaterial::generate();
        let bundle = keys.to_bundle();
        let bundle_json = Zeroizing::new(
            serde_json::to_vec(&bundle)
                .map_err(|e| PiiStoreError::Crypto(format!("serialize tenant keys: {e}")))?,
        );
        let aad = tenant_key_aad(&self.meta.store_id, tid);
        let sealed = aead_seal(&self.master_key, &aad, &bundle_json)
            .map_err(|e| PiiStoreError::Crypto(e.to_string()))?;

        self.meta.sealed_tenants.insert(tid.to_string(), sealed);
        self.save_meta()
    }

    fn unseal_tenant_keys(&self, tenant_id: &str) -> Result<TenantKeyMaterial, PiiStoreError> {
        let sealed = self
            .meta
            .sealed_tenants
            .get(tenant_id)
            .ok_or_else(|| PiiStoreError::TenantNotFound(tenant_id.to_string()))?;
        let aad = tenant_key_aad(&self.meta.store_id, tenant_id);
        let pt = aead_open(&self.master_key, &aad, sealed)
            .map_err(|e| PiiStoreError::Crypto(format!("unseal tenant `{tenant_id}` keys: {e}")))?;
        let bundle: TenantKeyBundle = serde_json::from_slice(&pt)
            .map_err(|e| PiiStoreError::Format(format!("parse tenant key bundle: {e}")))?;
        TenantKeyMaterial::from_bundle(&bundle)
    }

    /// Mark a conversation as blind calibration (hard-refuses any future reveal attempts),
    /// advancing `blind_gen` in the signed ledger head anchor before saving `mappings.json` (R1).
    #[allow(dead_code)]
    pub fn mark_conversation_blind(
        &mut self,
        tenant_id: &str,
        conversation_hmac: &str,
    ) -> Result<(), PiiStoreError> {
        validate_conversation_hmac(conversation_hmac)?;
        let lock = StoreLockGuard::acquire(&self.store_dir)?;
        self.reload_state_under_lock(&lock)?;
        self.verify_and_advance_configured_hwm_under_lock(&lock)?;
        if !self.has_tenant(tenant_id) {
            return Err(PiiStoreError::TenantNotFound(tenant_id.to_string()));
        }
        let newly_blinded = self
            .mappings
            .blind_conversations
            .entry(tenant_id.to_string())
            .or_default()
            .insert(conversation_hmac.to_string());
        if newly_blinded {
            let (_rec, _, next_blind_gen) = self.ledger.append_signed_with_gens(
                &self.meta.signing_pks,
                &self.signing_sk,
                ReceiptDraft {
                    ts: now_unix(),
                    event_type: EVENT_SCRUB.to_string(),
                    tenant_id: tenant_id.to_string(),
                    conversation_hmac: conversation_hmac.to_string(),
                    policy_version: Some("mark_blind".to_string()),
                    viewer_automagik_sub: None,
                    viewer_automagik_id_fingerprint: None,
                    viewer_key_alg: None,
                    viewer_public_key_b64: None,
                    allowed_tenants: Vec::new(),
                    allowed_categories: Vec::new(),
                    blind: Some(true),
                    hwm_id: None,
                    category_counts: BTreeMap::new(),
                    tags: Vec::new(),
                    unmatched_tags: Vec::new(),
                    collision_flags: Vec::new(),
                    reason: None,
                    reason_code: None,
                    reason_ticket: None,
                    reason_sha3_256: None,
                    ttl_secs: None,
                    expires_at: None,
                    request_nonce: None,
                    denial_code: None,
                    purged_count: None,
                },
                false,
                true,
            )?;
            self.verify_and_advance_configured_hwm_under_lock(&lock)?;
            self.mappings.blind_generation = next_blind_gen;
        }
        self.save_mappings()
    }

    /// Store one pseudonymized mapping entry with collision-safe deterministic tagging and AAD-bound
    /// `AES-256-GCM-SIV` encryption, persisting durably to `mappings.json`.
    #[allow(dead_code)]
    pub fn put_at(
        &mut self,
        now: u64,
        tenant_id: &str,
        conversation_hmac: &str,
        category: &str,
        value: &str,
        ttl_secs: u64,
    ) -> Result<PutResult, PiiStoreError> {
        validate_conversation_hmac(conversation_hmac)?;
        let lock = StoreLockGuard::acquire(&self.store_dir)?;
        self.reload_state_under_lock(&lock)?;
        self.verify_and_advance_configured_hwm_under_lock(&lock)?;
        let tenant_keys = self.unseal_tenant_keys(tenant_id)?;
        let blind = self.mappings.is_blind(tenant_id, conversation_hmac);
        let res = self.put_in_memory(
            &tenant_keys,
            now,
            tenant_id,
            conversation_hmac,
            category,
            &[],
            blind,
            value,
            ttl_secs,
        )?;
        self.save_mappings()?;
        Ok(res)
    }

    #[allow(clippy::too_many_arguments)]
    fn put_in_memory(
        &mut self,
        tenant_keys: &TenantKeyMaterial,
        now: u64,
        tenant_id: &str,
        conversation_hmac: &str,
        category: &str,
        covered_categories: &[String],
        blind: bool,
        value: &str,
        ttl_secs: u64,
    ) -> Result<PutResult, PiiStoreError> {
        validate_conversation_hmac(conversation_hmac)?;
        let cat = canonical_category(category).to_ascii_lowercase();
        let cat_upper = cat.to_ascii_uppercase();
        let mut extra_cats: Vec<String> = covered_categories
            .iter()
            .map(|c| canonical_category(c).to_ascii_lowercase())
            .filter(|c| c != &cat)
            .collect();
        extra_cats.sort();
        extra_cats.dedup();
        let norm = normalize(&cat, value);
        let value_mac_hex = compute_value_mac_hex(&tenant_keys.pepper, &cat, &norm);
        let (base_tag, base_hex) = compute_base_tag_and_hex(&tenant_keys.pepper, &cat, &norm);
        let expires_at_unix = if ttl_secs == 0 {
            0
        } else {
            now.saturating_add(ttl_secs)
        };

        let conv_map = self
            .mappings
            .tenants
            .entry(tenant_id.to_string())
            .or_default()
            .entry(conversation_hmac.to_string())
            .or_default();

        // Check base slot first
        if let Some(existing) = conv_map.get(&base_tag)
            && !existing.is_expired_at(now)
        {
            if constant_time::verify_slices_are_equal(
                existing.value_mac_hex.as_bytes(),
                value_mac_hex.as_bytes(),
            )
            .is_ok()
            {
                // If this reuse covers additional overlapping categories not yet bound to the
                // incumbent entry, authenticate and re-seal the ORIGINAL incumbent plaintext with
                // the expanded category list so earlier scrub output never silently changes spelling.
                let need_reseal_cats = !extra_cats.is_empty()
                    && extra_cats
                        .iter()
                        .any(|c| !existing.covered_categories.contains(c));
                let need_reseal_blind = blind && !existing.blind;
                if need_reseal_cats || need_reseal_blind {
                    let old_aad = mapping_entry_aad(
                        tenant_id,
                        conversation_hmac,
                        &base_tag,
                        &existing.category,
                        existing.expires_at_unix,
                        &existing.covered_categories,
                        existing.blind,
                    );
                    let inc_bytes = aead_open(&tenant_keys.aes_key, &old_aad, &existing.sealed_value)
                        .map_err(|e| PiiStoreError::Crypto(format!("re-seal incumbent plaintext: {e}")))?;
                    let inc_text = Zeroizing::new(
                        String::from_utf8(inc_bytes.to_vec()).map_err(|e| {
                            PiiStoreError::Format(format!("incumbent plaintext invalid UTF-8: {e}"))
                        })?,
                    );
                    let mut merged_cats = existing.covered_categories.clone();
                    merged_cats.extend(extra_cats);
                    merged_cats.sort();
                    merged_cats.dedup();
                    let updated = seal_mapping_entry(
                        tenant_keys,
                        tenant_id,
                        conversation_hmac,
                        &base_tag,
                        &cat,
                        &merged_cats,
                        existing.blind || blind,
                        existing.created_at_unix,
                        existing.expires_at_unix,
                        existing.value_mac_hex.clone(),
                        &inc_text,
                    )?;
                    conv_map.insert(base_tag.clone(), updated);
                }
                return Ok(PutResult {
                    tag: base_tag,
                    category: cat,
                    reused: true,
                    collision: None,
                });
            }

            // Live collision with a DIFFERENT normalized plaintext: NEVER overwrite incumbent!
            let mut extended_hex = base_hex;
            for attempt in 1..=MAX_COLLISION_ATTEMPTS {
                let ext = compute_collision_ext_byte(&tenant_keys.pepper, &base_tag, &norm, attempt);
                use std::fmt::Write;
                let _ = write!(&mut extended_hex, "{ext:02X}");
                let candidate_tag = format!("[PII_{cat_upper}_{extended_hex}]");

                if let Some(slot) = conv_map.get(&candidate_tag)
                    && !slot.is_expired_at(now)
                {
                    if constant_time::verify_slices_are_equal(
                        slot.value_mac_hex.as_bytes(),
                        value_mac_hex.as_bytes(),
                    )
                    .is_ok()
                    {
                        let need_reseal_cats = !extra_cats.is_empty()
                            && extra_cats
                                .iter()
                                .any(|c| !slot.covered_categories.contains(c));
                        let need_reseal_blind = blind && !slot.blind;
                        if need_reseal_cats || need_reseal_blind {
                            let old_aad = mapping_entry_aad(
                                tenant_id,
                                conversation_hmac,
                                &candidate_tag,
                                &slot.category,
                                slot.expires_at_unix,
                                &slot.covered_categories,
                                slot.blind,
                            );
                            let inc_bytes =
                                aead_open(&tenant_keys.aes_key, &old_aad, &slot.sealed_value)
                                    .map_err(|e| {
                                        PiiStoreError::Crypto(format!(
                                            "re-seal collision incumbent plaintext: {e}"
                                        ))
                                    })?;
                            let inc_text = Zeroizing::new(
                                String::from_utf8(inc_bytes.to_vec()).map_err(|e| {
                                    PiiStoreError::Format(format!(
                                        "collision incumbent plaintext invalid UTF-8: {e}"
                                    ))
                                })?,
                            );
                            let mut merged_cats = slot.covered_categories.clone();
                            merged_cats.extend(extra_cats);
                            merged_cats.sort();
                            merged_cats.dedup();
                            let updated = seal_mapping_entry(
                                tenant_keys,
                                tenant_id,
                                conversation_hmac,
                                &candidate_tag,
                                &cat,
                                &merged_cats,
                                slot.blind || blind,
                                slot.created_at_unix,
                                slot.expires_at_unix,
                                slot.value_mac_hex.clone(),
                                &inc_text,
                            )?;
                            conv_map.insert(candidate_tag.clone(), updated);
                        }
                        return Ok(PutResult {
                            tag: candidate_tag.clone(),
                            category: cat,
                            reused: true,
                            collision: Some(CollisionFlag {
                                base_tag,
                                resolved_tag: candidate_tag,
                            }),
                        });
                    }
                    continue;
                }

                let entry = seal_mapping_entry(
                    tenant_keys,
                    tenant_id,
                    conversation_hmac,
                    &candidate_tag,
                    &cat,
                    &extra_cats,
                    blind,
                    now,
                    expires_at_unix,
                    value_mac_hex,
                    value,
                )?;
                conv_map.insert(candidate_tag.clone(), entry);
                return Ok(PutResult {
                    tag: candidate_tag.clone(),
                    category: cat,
                    reused: false,
                    collision: Some(CollisionFlag {
                        base_tag,
                        resolved_tag: candidate_tag,
                    }),
                });
            }

            return Err(PiiStoreError::CollisionExhausted {
                category: cat,
                base_tag,
            });
        }

        // Empty or expired base slot -> insert cleanly
        let entry = seal_mapping_entry(
            tenant_keys,
            tenant_id,
            conversation_hmac,
            &base_tag,
            &cat,
            &extra_cats,
            blind,
            now,
            expires_at_unix,
            value_mac_hex,
            value,
        )?;
        conv_map.insert(base_tag.clone(), entry);
        Ok(PutResult {
            tag: base_tag,
            category: cat,
            reused: false,
            collision: None,
        })
    }

    /// Detect & scrub PII in `text`, persist AAD-bound mappings for `(tenant_id, conversation_hmac)`,
    /// and append a signed `pii.scrub` audit receipt (zero plaintext in receipt).
    #[allow(clippy::too_many_arguments)]
    pub fn scrub_text_at(
        &mut self,
        now: u64,
        tenant_id: &str,
        conversation_hmac: &str,
        text: &str,
        guard: &HashSet<String>,
        custom_patterns: &[String],
        heuristic_names: bool,
        ttl_secs: u64,
        policy_version: Option<&str>,
        blind: bool,
    ) -> Result<ScrubSummary, PiiStoreError> {
        // Validate metadata at entry BEFORE mutating mappings or appending receipts.
        validate_conversation_hmac(conversation_hmac)?;
        if let Some(pv) = policy_version {
            validate_policy_version(pv)?;
        }

        let lock = StoreLockGuard::acquire(&self.store_dir)?;
        self.reload_state_under_lock(&lock)?;
        self.verify_and_advance_configured_hwm_under_lock(&lock)?;
        let tenant_keys = self.unseal_tenant_keys(tenant_id)?;

        let newly_blinded = if blind {
            self.mappings
                .blind_conversations
                .entry(tenant_id.to_string())
                .or_default()
                .insert(conversation_hmac.to_string())
        } else {
            false
        };

        let dets = merge_overlapping_detections_for_pii_store(detect_filtered(
            text,
            guard,
            custom_patterns,
            heuristic_names,
        ));

        let chars: Vec<char> = text.chars().collect();
        let mut out = String::with_capacity(text.len());
        let mut redactions = Vec::with_capacity(dets.len());
        let mut category_counts: BTreeMap<String, u64> = BTreeMap::new();
        let mut tags = Vec::new();
        let mut seen_tags: BTreeSet<String> = BTreeSet::new();
        let mut collision_flags = Vec::new();
        let mut cursor = 0usize;

        for d in dets {
            if d.start < cursor || d.end > chars.len() || d.start >= d.end {
                continue;
            }
            out.extend(chars[cursor..d.start].iter());
            let value: String = chars[d.start..d.end].iter().collect();
            let put = self.put_in_memory(
                &tenant_keys,
                now,
                tenant_id,
                conversation_hmac,
                &d.category,
                &d.covered_categories,
                blind || self.mappings.is_blind(tenant_id, conversation_hmac),
                &value,
                ttl_secs,
            )?;
            out.push_str(&put.tag);
            *category_counts.entry(put.category.clone()).or_insert(0) += 1;
            if seen_tags.insert(put.tag.clone()) {
                tags.push(put.tag.clone());
            }
            if let Some(cf) = put.collision {
                collision_flags.push(cf);
            }
            redactions.push(ScrubRedaction {
                tag: put.tag,
                category: put.category,
                start: d.start,
                end: d.end,
            });
            cursor = d.end;
        }
        out.extend(chars[cursor..].iter());

        let receipt = if newly_blinded {
            // R1: When marking a new blind conversation, commit the bumped `blind_gen` in the
            // signed ledger head anchor FIRST, then persist `mappings.json` with the matching
            // generation MAC so an attacker cannot roll back the blind set without failing closed.
            let (rec, _, next_blind_gen) = self.ledger.append_signed_with_gens(
                &self.meta.signing_pks,
                &self.signing_sk,
                ReceiptDraft {
                    ts: now,
                    event_type: EVENT_SCRUB.to_string(),
                    tenant_id: tenant_id.to_string(),
                    conversation_hmac: conversation_hmac.to_string(),
                    policy_version: policy_version.map(str::to_string),
                    viewer_automagik_sub: None,
                    viewer_automagik_id_fingerprint: None,
                    viewer_key_alg: None,
                    viewer_public_key_b64: None,
                    allowed_tenants: Vec::new(),
                    allowed_categories: Vec::new(),
                    blind: Some(true),
                    hwm_id: None,
                    category_counts: category_counts.clone(),
                    tags: tags.clone(),
                    unmatched_tags: Vec::new(),
                    collision_flags: collision_flags.clone(),
                    reason: None,
                    reason_code: None,
                    reason_ticket: None,
                    reason_sha3_256: None,
                    ttl_secs: None,
                    expires_at: None,
                    request_nonce: None,
                    denial_code: None,
                    purged_count: None,
                },
                false,
                true,
            )?;
            self.verify_and_advance_configured_hwm_under_lock(&lock)?;
            self.mappings.blind_generation = next_blind_gen;
            self.save_mappings()?;
            rec
        } else {
            self.save_mappings()?;
            let rec = self.ledger.append_signed(
                &self.meta.signing_pks,
                &self.signing_sk,
                ReceiptDraft {
                    ts: now,
                    event_type: EVENT_SCRUB.to_string(),
                    tenant_id: tenant_id.to_string(),
                    conversation_hmac: conversation_hmac.to_string(),
                    policy_version: policy_version.map(str::to_string),
                    viewer_automagik_sub: None,
                    viewer_automagik_id_fingerprint: None,
                    viewer_key_alg: None,
                    viewer_public_key_b64: None,
                    allowed_tenants: Vec::new(),
                    allowed_categories: Vec::new(),
                    blind: if blind { Some(true) } else { None },
                    hwm_id: None,
                    category_counts: category_counts.clone(),
                    tags: tags.clone(),
                    unmatched_tags: Vec::new(),
                    collision_flags: collision_flags.clone(),
                    reason: None,
                    reason_code: None,
                    reason_ticket: None,
                    reason_sha3_256: None,
                    ttl_secs: None,
                    expires_at: None,
                    request_nonce: None,
                    denial_code: None,
                    purged_count: None,
                },
            )?;
            self.verify_and_advance_configured_hwm_under_lock(&lock)?;
            rec
        };

        Ok(ScrubSummary {
            scrubbed_text: out,
            tenant_id: tenant_id.to_string(),
            conversation_hmac: conversation_hmac.to_string(),
            blind,
            tag_count: redactions.len(),
            category_counts,
            tags,
            collision_flags,
            redactions,
            receipt_seq: receipt.seq,
            receipt_hash: receipt.event_hash,
        })
    }

    /// Register an Automagik ID viewer with cryptographic public key and explicit least-privilege ACL.
    #[allow(clippy::too_many_arguments)]
    pub fn register_viewer_at(
        &mut self,
        now: u64,
        automagik_sub: &str,
        key_alg: ViewerKeyAlg,
        public_key_b64: &str,
        allowed_tenants: Vec<String>,
        allowed_categories: Vec<String>,
        max_ttl_secs: u64,
    ) -> Result<ViewerRecord, PiiStoreError> {
        let sub = automagik_sub.trim();
        if sub.is_empty() || sub.chars().any(char::is_control) || sub.chars().count() > 128 {
            return Err(PiiStoreError::InvalidInput(
                "automagik_sub must be 1..=128 non-control characters".into(),
            ));
        }
        let sub_has_secret = scan_secrets(sub)
            .into_iter()
            .any(|d| matches!(d.confidence, Confidence::High | Confidence::Medium));
        if !detect_pii_categories(sub).is_empty() || sub_has_secret {
            return Err(PiiStoreError::InvalidInput(
                "automagik_sub must be an opaque subject ID without raw PII or secrets".into(),
            ));
        }
        let pk_clean = public_key_b64.trim();
        validate_viewer_public_key(key_alg, pk_clean)?;

        let tenants: Vec<String> = allowed_tenants
            .into_iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();
        if tenants.is_empty() {
            return Err(PiiStoreError::InvalidInput(
                "allowed_tenants must be non-empty (fail-closed deny-all default)".into(),
            ));
        }
        if tenants
            .iter()
            .any(|t| t.contains('*') || t.contains('?') || t.chars().any(char::is_control))
        {
            return Err(PiiStoreError::InvalidInput(
                "wildcards and control characters are forbidden in allowed_tenants".into(),
            ));
        }
        if tenants.iter().any(|t| !detect_pii_categories(t).is_empty()) {
            return Err(PiiStoreError::InvalidInput(
                "allowed_tenants must not contain raw PII".into(),
            ));
        }

        // P3-1: fail closed at the library boundary too — never silently convert a malformed
        // category list (e.g. `[""]` or `[" "]`) into unrestricted all-categories access.
        if allowed_categories.iter().any(|c| c.trim().is_empty()) {
            return Err(PiiStoreError::InvalidInput(
                "allowed_categories must not contain blank entries (pass an empty Vec to allow all categories)"
                    .into(),
            ));
        }
        let categories: Vec<String> = allowed_categories
            .into_iter()
            .map(|c| canonical_category(c.trim()).to_ascii_lowercase())
            .collect();
        if categories.iter().any(|c| c.contains('*') || c.contains('?')) {
            return Err(PiiStoreError::InvalidInput(
                "wildcards are forbidden in allowed_categories (leave empty to allow all categories)".into(),
            ));
        }

        let clamped_ttl = if max_ttl_secs == 0 {
            DEFAULT_REVEAL_TTL_SECS
        } else {
            max_ttl_secs.min(MAX_REVEAL_TTL_SECS)
        };
        let viewer_fingerprint = compute_automagik_fingerprint(sub, key_alg, pk_clean);

        let lock = StoreLockGuard::acquire(&self.store_dir)?;
        self.reload_state_under_lock(&lock)?;
        self.verify_and_advance_configured_hwm_under_lock(&lock)?;
        let record = ViewerRecord {
            automagik_sub: sub.to_string(),
            key_alg,
            public_key_b64: pk_clean.to_string(),
            viewer_fingerprint: viewer_fingerprint.clone(),
            allowed_tenants: tenants.clone(),
            allowed_categories: categories.clone(),
            max_ttl_secs: clamped_ttl,
            registered_at_unix: now,
        };

        // Fail-closed governance audit (P1-2): append + fsync signed `pii.viewer_register` receipt
        // BEFORE persisting the authenticated viewer registry so no reveal grant can occur unaudited.
        let (_receipt, next_rev_gen, _) = self.ledger.append_signed_with_gens(
            &self.meta.signing_pks,
            &self.signing_sk,
            ReceiptDraft {
                ts: now,
                event_type: EVENT_VIEWER_REGISTER.to_string(),
                tenant_id: "store_governance".to_string(),
                conversation_hmac: "store_governance".to_string(),
                policy_version: None,
                viewer_automagik_sub: Some(sub.to_string()),
                viewer_automagik_id_fingerprint: Some(viewer_fingerprint.clone()),
                viewer_key_alg: Some(key_alg.as_str().to_string()),
                viewer_public_key_b64: Some(pk_clean.to_string()),
                allowed_tenants: tenants,
                allowed_categories: categories,
                blind: None,
                hwm_id: None,
                category_counts: BTreeMap::new(),
                tags: Vec::new(),
                unmatched_tags: Vec::new(),
                collision_flags: Vec::new(),
                reason: None,
                reason_code: None,
                reason_ticket: None,
                reason_sha3_256: None,
                ttl_secs: Some(clamped_ttl),
                expires_at: None,
                request_nonce: None,
                denial_code: None,
                purged_count: None,
            },
            true,
            false,
        )?;

        self.verify_and_advance_configured_hwm_under_lock(&lock)?;
        self.reviewers.generation = next_rev_gen;
        self.reviewers
            .viewers
            .insert(viewer_fingerprint, record.clone());
        self.save_reviewers()?;
        Ok(record)
    }

    /// Revoke an existing registered viewer by canonical fingerprint (`aid1:<32hex>`), recording a
    /// signed `pii.viewer_revoke` audit receipt (advancing `reviewers_gen` in the signed ledger
    /// head anchor) and removing the viewer from the authenticated `reviewers.json` registry.
    ///
    /// **Crash/save-failure safety (R1 + R3):** Because `reviewers_gen` advances in the signed
    /// `ledger.head.json` BEFORE `save_reviewers()` writes disk, if `save_reviewers()` fails after
    /// the receipt commits, the store fails closed on subsequent operations (rejecting reveals by
    /// the stale `reviewers.json`) rather than leaving the revoked viewer active.
    pub fn revoke_viewer_at(
        &mut self,
        now: u64,
        viewer_fingerprint: &str,
    ) -> Result<ViewerRevokeReport, PiiStoreError> {
        let fp = viewer_fingerprint.trim();
        let lock = StoreLockGuard::acquire(&self.store_dir)?;
        self.reload_state_under_lock(&lock)?;
        self.verify_and_advance_configured_hwm_under_lock(&lock)?;
        let Some(existing) = self.reviewers.viewers.get(fp).cloned() else {
            return Err(PiiStoreError::ViewerNotFound(fp.to_string()));
        };

        let (receipt, next_rev_gen, _) = self.ledger.append_signed_with_gens(
            &self.meta.signing_pks,
            &self.signing_sk,
            ReceiptDraft {
                ts: now,
                event_type: EVENT_VIEWER_REVOKE.to_string(),
                tenant_id: "store_governance".to_string(),
                conversation_hmac: "store_governance".to_string(),
                policy_version: None,
                viewer_automagik_sub: Some(existing.automagik_sub.clone()),
                viewer_automagik_id_fingerprint: Some(existing.viewer_fingerprint.clone()),
                viewer_key_alg: Some(existing.key_alg.as_str().to_string()),
                viewer_public_key_b64: None,
                allowed_tenants: existing.allowed_tenants,
                allowed_categories: existing.allowed_categories,
                blind: None,
                hwm_id: None,
                category_counts: BTreeMap::new(),
                tags: Vec::new(),
                unmatched_tags: Vec::new(),
                collision_flags: Vec::new(),
                reason: None,
                reason_code: None,
                reason_ticket: None,
                reason_sha3_256: None,
                ttl_secs: Some(existing.max_ttl_secs),
                expires_at: None,
                request_nonce: None,
                denial_code: None,
                purged_count: None,
            },
            true,
            false,
        )?;

        self.verify_and_advance_configured_hwm_under_lock(&lock)?;
        self.reviewers.generation = next_rev_gen;
        self.reviewers.viewers.remove(fp);
        self.save_reviewers()?;
        Ok(ViewerRevokeReport {
            viewer_fingerprint: existing.viewer_fingerprint,
            automagik_sub: existing.automagik_sub,
            receipt_seq: receipt.seq,
            receipt_hash: receipt.event_hash,
        })
    }

    /// Execute a governed temporary reveal using the current wall clock.
    pub fn reveal_now(
        &mut self,
        req: &SignedRevealRequest,
    ) -> Result<RevealSessionResponse, PiiStoreError> {
        self.reveal_with_clock(now_unix, req)
    }

    /// Initialize an out-of-store monotonic high-water mark file strictly outside `store_dir`
    /// (Gate B Option A, A6 + A7). Refuses to overwrite an existing HWM file or mint a second HWM
    /// for an already-bound store (use `rebaseline_high_water_mark_at` for audited rotation).
    /// Atomically appends a dedicated ML-DSA-87 signed `pii.hwm_bind` receipt advancing `seq` by 1
    /// and binding `(hwm_bound = true, hwm_id)` in `ledger.head.json`.
    pub fn init_high_water_mark(&mut self, hwm_path: &Path) -> Result<HighWaterMark, PiiStoreError> {
        ensure_key_file_outside_store_dir(&self.store_dir, hwm_path)?;
        let lock = StoreLockGuard::acquire(&self.store_dir)?;
        self.reload_state_under_lock(&lock)?;
        if hwm_path.exists() {
            return Err(PiiStoreError::Io(format!(
                "high-water mark file already exists at {} (refusing overwrite; use rebaseline-hwm)",
                hwm_path.display()
            )));
        }
        let tail = self
            .ledger
            .verified_tail(&self.meta.signing_pks.ml_dsa_87_pk_b64)?;
        if tail.hwm_bound {
            return Err(PiiStoreError::RollbackDetected(
                "store is already bound to an out-of-store high-water mark; use rebaseline-hwm to rotate hwm_id"
                    .into(),
            ));
        }
        let hwm_id = generate_hwm_id();
        let (rec, rev_gen, blind_gen) = self.ledger.append_hwm_bind_receipt(
            &self.meta.signing_pks,
            &self.signing_sk,
            now_unix(),
            &hwm_id,
        )?;
        let hwm = self.write_hwm_file(
            hwm_path,
            &hwm_id,
            rec.seq,
            &rec.event_hash,
            rev_gen,
            blind_gen,
        )?;
        self.hwm_path = Some(hwm_path.to_path_buf());
        Ok(hwm)
    }

    /// Verify monotonicity against an existing out-of-store high-water mark, attach it to this
    /// `PiiStore` handle so subsequent mutations advance it automatically (B1), and advance it
    /// to the current verified ledger head (Gate B Option A). When transitioning an unbound store
    /// (`hwm_bound = false -> true`), atomically appends a signed `pii.hwm_bind` receipt advancing
    /// `seq` by 1 and binding the HWM's `hwm_id` in `ledger.head.json` (A6 + A7). Fails closed
    /// with `RollbackDetected` on rollback, fork, wrong `hwm_id`, or missing/tampered HWM file.
    pub fn sync_high_water_mark(&mut self, hwm_path: &Path) -> Result<HighWaterMark, PiiStoreError> {
        let lock = StoreLockGuard::acquire(&self.store_dir)?;
        self.reload_state_under_lock(&lock)?;
        let tail_before = self
            .ledger
            .verified_tail(&self.meta.signing_pks.ml_dsa_87_pk_b64)?;
        let hwm = self.verify_and_advance_hwm_under_lock(&lock, hwm_path)?;
        let final_hwm = if !tail_before.hwm_bound {
            let (rec, rev_gen, blind_gen) = self.ledger.append_hwm_bind_receipt(
                &self.meta.signing_pks,
                &self.signing_sk,
                now_unix(),
                &hwm.hwm_id,
            )?;
            self.write_hwm_file(
                hwm_path,
                &hwm.hwm_id,
                rec.seq,
                &rec.event_hash,
                rev_gen,
                blind_gen,
            )?
        } else {
            hwm
        };
        self.hwm_path = Some(hwm_path.to_path_buf());
        Ok(final_hwm)
    }

    /// Explicitly re-baseline an out-of-store high-water mark after a legitimate operator backup
    /// restore, minting a fresh immutable `hwm_id` (A7), emitting a signed `pii.hwm_bind` receipt
    /// if transitioning from `hwm_bound = false -> true` (A6), recording a signed
    /// `pii.hwm_rebaseline` ledger receipt (with coded/hashed reason, zero raw free text), and
    /// writing the new authenticated HWM bound to the new `hwm_id` (Gate B Option A).
    pub fn rebaseline_high_water_mark_at(
        &mut self,
        now: u64,
        hwm_path: &Path,
        reason: &str,
    ) -> Result<HighWaterMark, PiiStoreError> {
        ensure_key_file_outside_store_dir(&self.store_dir, hwm_path)?;
        let trimmed = reason.trim();
        let reason_chars = trimmed.chars().count();
        if !(MIN_REASON_LEN..=MAX_REASON_LEN).contains(&reason_chars) {
            return Err(PiiStoreError::InvalidReason(format!(
                "rebaseline reason length must be {MIN_REASON_LEN}..={MAX_REASON_LEN} chars"
            )));
        }
        let reason_pii = detect_pii_categories_for_reason(trimmed);
        if !reason_pii.is_empty() {
            return Err(PiiStoreError::PiiInReason {
                categories: reason_pii,
            });
        }
        let (reason_code, reason_ticket, reason_sha3_256) = classify_and_hash_reason(trimmed);

        let lock = StoreLockGuard::acquire(&self.store_dir)?;
        self.reload_state_under_lock(&lock)?;
        let tail_before = self
            .ledger
            .verified_tail(&self.meta.signing_pks.ml_dsa_87_pk_b64)?;
        let new_hwm_id = generate_hwm_id();
        if !tail_before.hwm_bound {
            self.ledger.append_hwm_bind_receipt(
                &self.meta.signing_pks,
                &self.signing_sk,
                now,
                &new_hwm_id,
            )?;
        }
        let (rec, rev_gen, blind_gen) = self.ledger.append_signed_with_anchor_updates(
            &self.meta.signing_pks,
            &self.signing_sk,
            ReceiptDraft {
                ts: now,
                event_type: EVENT_HWM_REBASELINE.to_string(),
                tenant_id: "store_governance".to_string(),
                conversation_hmac: "store_governance".to_string(),
                policy_version: None,
                viewer_automagik_sub: None,
                viewer_automagik_id_fingerprint: None,
                viewer_key_alg: None,
                viewer_public_key_b64: None,
                allowed_tenants: Vec::new(),
                allowed_categories: Vec::new(),
                blind: None,
                hwm_id: Some(new_hwm_id.clone()),
                category_counts: BTreeMap::new(),
                tags: Vec::new(),
                unmatched_tags: Vec::new(),
                collision_flags: Vec::new(),
                reason: None,
                reason_code: Some(reason_code),
                reason_ticket,
                reason_sha3_256: Some(reason_sha3_256),
                ttl_secs: None,
                expires_at: None,
                request_nonce: None,
                denial_code: None,
                purged_count: None,
            },
            false,
            false,
            Some(&new_hwm_id),
        )?;
        let hwm = self.write_hwm_file(
            hwm_path,
            &new_hwm_id,
            rec.seq,
            &rec.event_hash,
            rev_gen,
            blind_gen,
        )?;
        self.hwm_path = Some(hwm_path.to_path_buf());
        Ok(hwm)
    }

    fn enforce_hwm_under_lock(
        &self,
        lock: &StoreLockGuard,
        hwm_path: Option<&Path>,
    ) -> Result<(), PiiStoreError> {
        match hwm_path {
            Some(path) => {
                self.verify_and_advance_hwm_under_lock(lock, path)?;
            }
            None => {
                // B1b: Once a store is cryptographically HWM-bound in signed `ledger.head.json`,
                // refuse any state-advancing mutation or reveal without an attached out-of-store HWM.
                let tail = self
                    .ledger
                    .verified_tail(&self.meta.signing_pks.ml_dsa_87_pk_b64)?;
                if tail.hwm_bound {
                    return Err(PiiStoreError::RollbackDetected(
                        "store is bound to an out-of-store high-water mark; attach --high-water-file / ALEX_DATAGUARD_PII_HWM_FILE".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    fn verify_and_advance_configured_hwm_under_lock(
        &self,
        lock: &StoreLockGuard,
    ) -> Result<(), PiiStoreError> {
        self.enforce_hwm_under_lock(lock, self.hwm_path.as_deref())
    }

    fn read_verified_hwm(&self, hwm_path: &Path) -> Result<HighWaterMark, PiiStoreError> {
        ensure_key_file_outside_store_dir(&self.store_dir, hwm_path)?;
        let raw = fs::read_to_string(hwm_path).map_err(|e| {
            PiiStoreError::RollbackDetected(format!(
                "missing or unreadable out-of-store high-water mark {}: {e}",
                hwm_path.display()
            ))
        })?;
        let hwm: HighWaterMark = serde_json::from_str(&raw).map_err(|e| {
            PiiStoreError::RollbackDetected(format!(
                "malformed high-water mark {}: {e}",
                hwm_path.display()
            ))
        })?;
        if hwm.store_id != self.meta.store_id {
            return Err(PiiStoreError::RollbackDetected(format!(
                "high-water mark store_id `{}` does not match store `{}`",
                hwm.store_id, self.meta.store_id
            )));
        }
        if !is_valid_hwm_id(&hwm.hwm_id) {
            return Err(PiiStoreError::RollbackDetected(
                "high-water mark is missing a valid 128-bit hex hwm_id".into(),
            ));
        }
        let expected_mac = compute_hwm_mac_hex(
            &self.master_key,
            &hwm.store_id,
            &hwm.hwm_id,
            hwm.seq,
            &hwm.head_hash,
            hwm.reviewers_gen,
            hwm.blind_gen,
        );
        verify_mac_hex(&expected_mac, &hwm.mac_hex, "high-water mark")
            .map_err(|e| PiiStoreError::RollbackDetected(e.to_string()))?;
        Ok(hwm)
    }

    fn write_hwm_file(
        &self,
        hwm_path: &Path,
        hwm_id: &str,
        seq: u64,
        head_hash: &str,
        reviewers_gen: u64,
        blind_gen: u64,
    ) -> Result<HighWaterMark, PiiStoreError> {
        ensure_key_file_outside_store_dir(&self.store_dir, hwm_path)?;
        if !is_valid_hwm_id(hwm_id) {
            return Err(PiiStoreError::InvalidInput(
                "hwm_id must be 32 lowercase hex chars".into(),
            ));
        }
        if let Some(parent) = hwm_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            let existed = parent.exists();
            fs::create_dir_all(parent).map_err(|e| {
                PiiStoreError::Io(format!("create HWM dir {}: {e}", parent.display()))
            })?;
            if !existed {
                set_dir_mode_0700(parent);
            }
        }
        let mac_hex = compute_hwm_mac_hex(
            &self.master_key,
            &self.meta.store_id,
            hwm_id,
            seq,
            head_hash,
            reviewers_gen,
            blind_gen,
        );
        let hwm = HighWaterMark {
            store_id: self.meta.store_id.clone(),
            hwm_id: hwm_id.to_string(),
            seq,
            head_hash: head_hash.to_string(),
            reviewers_gen,
            blind_gen,
            mac_hex,
        };
        write_json_private(hwm_path, &hwm)?;
        Ok(hwm)
    }

    fn verify_and_advance_hwm_under_lock(
        &self,
        _lock: &StoreLockGuard,
        hwm_path: &Path,
    ) -> Result<HighWaterMark, PiiStoreError> {
        let hwm = self.read_verified_hwm(hwm_path)?;
        let tail = self
            .ledger
            .verified_tail(&self.meta.signing_pks.ml_dsa_87_pk_b64)?;
        if tail.hwm_bound {
            let Some(ref expected_hwm_id) = tail.hwm_id else {
                return Err(PiiStoreError::RollbackDetected(
                    "store is bound to an HWM without a signed hwm_id in ledger.head.json".into(),
                ));
            };
            if constant_time::verify_slices_are_equal(
                expected_hwm_id.as_bytes(),
                hwm.hwm_id.as_bytes(),
            )
            .is_err()
            {
                return Err(PiiStoreError::RollbackDetected(format!(
                    "attached high-water mark hwm_id `{}` does not match signed store hwm_id `{expected_hwm_id}`",
                    hwm.hwm_id
                )));
            }
        }
        let cur_hash = tail.head_hash;
        let cur_seq = tail.next_seq.saturating_sub(1);
        let cur_rev_gen = tail.reviewers_gen;
        let cur_blind_gen = tail.blind_gen;
        if cur_seq < hwm.seq
            || cur_rev_gen < hwm.reviewers_gen
            || cur_blind_gen < hwm.blind_gen
            || (cur_seq == hwm.seq && cur_hash != hwm.head_hash)
        {
            return Err(PiiStoreError::RollbackDetected(format!(
                "store head (seq={cur_seq}, rev_gen={cur_rev_gen}, blind_gen={cur_blind_gen}) \
                 regressed or diverged behind out-of-store high-water mark \
                 (seq={}, rev_gen={}, blind_gen={})",
                hwm.seq, hwm.reviewers_gen, hwm.blind_gen
            )));
        }
        if cur_seq > hwm.seq
            || cur_rev_gen > hwm.reviewers_gen
            || cur_blind_gen > hwm.blind_gen
        {
            if cur_seq > hwm.seq && hwm.seq > 0 {
                self.ledger.verify_ancestor_chain(
                    &self.meta.signing_pks.ml_dsa_87_pk_b64,
                    hwm.seq,
                    &hwm.head_hash,
                    cur_seq,
                    &cur_hash,
                )?;
            }
            self.write_hwm_file(
                hwm_path,
                &hwm.hwm_id,
                cur_seq,
                &cur_hash,
                cur_rev_gen,
                cur_blind_gen,
            )
        } else {
            Ok(hwm)
        }
    }

    /// Execute a governed temporary reveal using the current wall clock and an out-of-store
    /// high-water mark (Gate B Option A).
    pub fn reveal_now_with_hwm(
        &mut self,
        req: &SignedRevealRequest,
        hwm_path: &Path,
    ) -> Result<RevealSessionResponse, PiiStoreError> {
        self.reveal_with_clock_and_hwm(now_unix, req, hwm_path)
    }

    /// Execute a governed temporary reveal using an injectable clock and out-of-store high-water
    /// mark (Gate B Option A).
    pub fn reveal_with_clock_and_hwm<F>(
        &mut self,
        clock: F,
        req: &SignedRevealRequest,
        hwm_path: &Path,
    ) -> Result<RevealSessionResponse, PiiStoreError>
    where
        F: FnMut() -> u64,
    {
        self.reveal_with_clock_internal(clock, req, Some(hwm_path))
    }

    /// Execute a governed temporary reveal at deterministic timestamp `now`
    /// (fail-closed audit-before-decrypt).
    #[allow(dead_code)]
    pub fn reveal_at(
        &mut self,
        now: u64,
        req: &SignedRevealRequest,
    ) -> Result<RevealSessionResponse, PiiStoreError> {
        self.reveal_with_clock(|| now, req)
    }

    /// Phase-1 lockless pre-auth viewer lookup (P2-1 + E2): reads atomically-renamed
    /// `reviewers.json` WITHOUT acquiring `LOCK_SH` or verifying ML-DSA-87 ledger anchors so
    /// sustained unauthenticated floods cannot starve `LOCK_EX` writers (`scrub`, `purge`).
    /// Verifies the fast master-derived HMAC over `reviewers.json`; Phase 2 under `LOCK_EX` is
    /// authoritative (`verified_tail`, strict generation binding, and out-of-store HWM).
    fn load_verified_viewer_prelock(
        &self,
        fingerprint: &str,
    ) -> Result<ViewerRecord, PiiStoreError> {
        let reviewers: ReviewerRegistry = read_json_required(&self.store_dir.join(REVIEWERS_FILE))?;
        let expected_rev = compute_reviewers_mac_hex(
            &self.master_key,
            &self.meta.store_id,
            reviewers.generation,
            &reviewers.viewers,
        );
        verify_mac_hex(&expected_rev, &reviewers.mac_hex, "viewer registry")?;
        reviewers
            .viewers
            .get(fingerprint)
            .cloned()
            .ok_or_else(|| PiiStoreError::ViewerNotFound(fingerprint.to_string()))
    }

    /// Execute a governed temporary reveal using an injectable clock:
    /// - Authenticates the viewer (`viewer_fingerprint` + canonical re-derivation + cryptographic
    ///   signature + clock skew) BEFORE acquiring exclusive `store.lock` or writing any ledger
    ///   denial receipt, preventing unauthenticated callers from forging viewer-attributed denials,
    ///   probing blind conversations, or holding the exclusive lock (P2-1 / P3-2 / E2).
    /// - Serializes nonce checks, nonce persistence, and receipt append under `store.lock`.
    /// - Re-reads `clock()` immediately after the audit receipt `fsync`s and BEFORE decrypting,
    ///   aborting with zero plaintext if any selected mapping expired during the audit wait.
    pub fn reveal_with_clock<F>(
        &mut self,
        clock: F,
        req: &SignedRevealRequest,
    ) -> Result<RevealSessionResponse, PiiStoreError>
    where
        F: FnMut() -> u64,
    {
        let configured = self.hwm_path.clone();
        self.reveal_with_clock_internal(clock, req, configured.as_deref())
    }

    fn reveal_with_clock_internal<F>(
        &mut self,
        mut clock: F,
        req: &SignedRevealRequest,
        hwm_path: Option<&Path>,
    ) -> Result<RevealSessionResponse, PiiStoreError>
    where
        F: FnMut() -> u64,
    {
        // Phase 1 (lockless, pre-LOCK_EX, zero ledger writes on failure):
        // 1. Viewer lookup & canonical fingerprint re-derivation
        let viewer_pre = self.load_verified_viewer_prelock(&req.viewer_fingerprint)?;
        let expected_fp = compute_automagik_fingerprint(
            &viewer_pre.automagik_sub,
            viewer_pre.key_alg,
            &viewer_pre.public_key_b64,
        );
        let fp_ok = constant_time::verify_slices_are_equal(
            viewer_pre.viewer_fingerprint.as_bytes(),
            expected_fp.as_bytes(),
        )
        .is_ok()
            && constant_time::verify_slices_are_equal(
                req.viewer_fingerprint.as_bytes(),
                expected_fp.as_bytes(),
            )
            .is_ok();
        if !fp_ok {
            return Err(PiiStoreError::FingerprintMismatch);
        }

        // 2. Cryptographic signature verification (domain-isolated PiiRevealGrant) BEFORE any
        //    exclusive lock or ledger denial receipt!
        verify_reveal_signature(&viewer_pre, req)?;

        // 3. Clock skew check (±60s) before taking LOCK_EX so stale captured requests cannot
        //    hold the exclusive lock or spam the ledger.
        let now = clock();
        if now.abs_diff(req.issued_at_unix) > MAX_CLOCK_SKEW_SECS {
            return Err(PiiStoreError::ExpiredOrFutureRequest {
                now,
                issued_at: req.issued_at_unix,
            });
        }

        // Phase 2 (authoritative under exclusive `store.lock`, reloading authenticated state):
        let lock = StoreLockGuard::acquire(&self.store_dir)?;
        self.reload_state_under_lock(&lock)?;
        self.enforce_hwm_under_lock(&lock, hwm_path)?;

        // Re-confirm the authenticated viewer is still registered with the exact verified key
        // under `store.lock` (eliminating revoke/key-rotation TOCTOU between Phase 1 and Phase 2).
        let Some(viewer) = self.reviewers.viewers.get(&req.viewer_fingerprint).cloned() else {
            return Err(PiiStoreError::ViewerNotFound(req.viewer_fingerprint.clone()));
        };
        if viewer.automagik_sub != viewer_pre.automagik_sub
            || viewer.key_alg != viewer_pre.key_alg
            || viewer.public_key_b64 != viewer_pre.public_key_b64
            || viewer.viewer_fingerprint != viewer_pre.viewer_fingerprint
        {
            return Err(PiiStoreError::FingerprintMismatch);
        }

        // 4. Blind calibration hard veto (context_mode OR conversation marked blind at scrub time)
        if req.context_mode.trim().eq_ignore_ascii_case("blind_calibration")
            || self.mappings.is_blind(&req.tenant_id, &req.conversation_hmac)
        {
            return self.deny_reveal(
                &lock,
                hwm_path,
                now,
                req,
                Some(&viewer),
                PiiStoreError::BlindCalibrationForbidden,
            );
        }

        // 5. Tag bounds, zero wildcards, zero whitespace, strict tag syntax
        if req.tags.is_empty() || req.tags.len() > MAX_TAGS_PER_REVEAL {
            return self.deny_reveal(
                &lock,
                hwm_path,
                now,
                req,
                Some(&viewer),
                PiiStoreError::InvalidTagScope(format!(
                    "tags count must be 1..={MAX_TAGS_PER_REVEAL} (got {})",
                    req.tags.len()
                )),
            );
        }
        let mut requested_tags: Vec<String> = Vec::with_capacity(req.tags.len());
        let mut seen_req_tags: BTreeSet<String> = BTreeSet::new();
        for raw_tag in &req.tags {
            if raw_tag.contains('*')
                || raw_tag.contains('?')
                || raw_tag.chars().any(char::is_whitespace)
                || !is_valid_pii_tag(raw_tag)
            {
                return self.deny_reveal(
                    &lock,
                    hwm_path,
                    now,
                    req,
                    Some(&viewer),
                    PiiStoreError::InvalidTagScope(
                        "wildcards, whitespace, and non-tag strings are forbidden".into(),
                    ),
                );
            }
            let c = canon(raw_tag);
            if seen_req_tags.insert(c.clone()) {
                requested_tags.push(c);
            }
        }

        // 6. Reason length (Unicode characters) & strict PII scan (including heuristic names);
        //    only structured code + optional ticket + SHA3-256 commitment ever enter the ledger (P2-2).
        let trimmed_reason = req.reason.trim();
        let reason_chars = trimmed_reason.chars().count();
        if !(MIN_REASON_LEN..=MAX_REASON_LEN).contains(&reason_chars) {
            return self.deny_reveal(
                &lock,
                hwm_path,
                now,
                req,
                Some(&viewer),
                PiiStoreError::InvalidReason(format!(
                    "reason length must be {MIN_REASON_LEN}..={MAX_REASON_LEN} chars"
                )),
            );
        }
        let reason_pii_cats = detect_pii_categories_for_reason(trimmed_reason);
        if !reason_pii_cats.is_empty() {
            return self.deny_reveal(
                &lock,
                hwm_path,
                now,
                req,
                Some(&viewer),
                PiiStoreError::PiiInReason {
                    categories: reason_pii_cats,
                },
            );
        }
        let (reason_code, reason_ticket, reason_sha3_256) =
            classify_and_hash_reason(trimmed_reason);

        // 7. Platform & per-viewer TTL ceiling
        if req.ttl_secs == 0 || req.ttl_secs > MAX_REVEAL_TTL_SECS {
            return self.deny_reveal(
                &lock,
                hwm_path,
                now,
                req,
                Some(&viewer),
                PiiStoreError::InvalidTtl(format!(
                    "ttl_secs must be 1..={MAX_REVEAL_TTL_SECS} (got {})",
                    req.ttl_secs
                )),
            );
        }
        let viewer_max_ttl = viewer.max_ttl_secs.min(MAX_REVEAL_TTL_SECS);
        if viewer_max_ttl == 0 || req.ttl_secs > viewer_max_ttl {
            return self.deny_reveal(
                &lock,
                hwm_path,
                now,
                req,
                Some(&viewer),
                PiiStoreError::InvalidTtl(format!(
                    "ttl_secs {} exceeds viewer max_ttl_secs {viewer_max_ttl}",
                    req.ttl_secs
                )),
            );
        }

        // 8. Tenant ACL (explicit allowlist; empty = deny-all, wildcards forbidden)
        if viewer.allowed_tenants.is_empty()
            || !viewer
                .allowed_tenants
                .iter()
                .any(|t| !t.contains('*') && t == &req.tenant_id)
        {
            return self.deny_reveal(
                &lock,
                hwm_path,
                now,
                req,
                Some(&viewer),
                PiiStoreError::TenantForbidden {
                    tenant_id: req.tenant_id.clone(),
                },
            );
        }

        // 9. Anti-replay nonce validation & lookup (under `store.lock` after reload)
        let nonce = req.nonce.trim();
        if nonce.len() < MIN_NONCE_LEN
            || nonce.len() > MAX_NONCE_LEN
            || nonce.chars().any(char::is_whitespace)
            || nonce.chars().any(char::is_control)
            || !is_pii_free_nonce(nonce)
        {
            return self.deny_reveal(
                &lock,
                hwm_path,
                now,
                req,
                Some(&viewer),
                PiiStoreError::InvalidNonce(format!(
                    "nonce must be {MIN_NONCE_LEN}..={MAX_NONCE_LEN} opaque non-whitespace chars without raw PII"
                )),
            );
        }
        if self.consumed_nonces.nonces.contains_key(nonce) {
            // E3: Emit at most ONE `REPLAY_DETECTED` denial receipt per replayed nonce so a tight
            // replay loop of a captured valid request within ±60s cannot bloat the ledger.
            if self
                .consumed_nonces
                .replay_denied_nonces
                .insert(nonce.to_string())
            {
                let _ = self.save_nonces();
                return self.deny_reveal(
                    &lock,
                    hwm_path,
                    now,
                    req,
                    Some(&viewer),
                    PiiStoreError::ReplayDetected,
                );
            }
            return Err(PiiStoreError::ReplayDetected);
        }

        // 10. Tenant existence + target entry resolution + Category ACL (WITHOUT decrypting yet!)
        if !self.has_tenant(&req.tenant_id) {
            return self.deny_reveal(
                &lock,
                hwm_path,
                now,
                req,
                Some(&viewer),
                PiiStoreError::TenantNotFound(req.tenant_id.clone()),
            );
        }

        let conv_entries = self
            .mappings
            .tenants
            .get(&req.tenant_id)
            .and_then(|t| t.get(&req.conversation_hmac));

        let mut live_targets: Vec<(String, StoredMapping)> = Vec::new();
        let mut unmatched_tags: Vec<String> = Vec::new();
        let mut category_counts: BTreeMap<String, u64> = BTreeMap::new();
        let mut matched_tags: Vec<String> = Vec::new();

        for tag in &requested_tags {
            match conv_entries.and_then(|m| m.get(tag)) {
                Some(entry) if !entry.is_expired_at(now) => {
                    if entry.blind {
                        return self.deny_reveal(
                            &lock,
                            hwm_path,
                            now,
                            req,
                            Some(&viewer),
                            PiiStoreError::BlindCalibrationForbidden,
                        );
                    }
                    if !viewer.allowed_categories.is_empty() {
                        for req_cat in entry.effective_categories() {
                            if !viewer.allowed_categories.iter().any(|c| c == req_cat) {
                                return self.deny_reveal(
                                    &lock,
                                    hwm_path,
                                    now,
                                    req,
                                    Some(&viewer),
                                    PiiStoreError::CategoryForbidden {
                                        category: req_cat.to_string(),
                                    },
                                );
                            }
                        }
                    }
                    *category_counts.entry(entry.category.clone()).or_insert(0) += 1;
                    matched_tags.push(tag.clone());
                    live_targets.push((tag.clone(), entry.clone()));
                }
                _ => {
                    unmatched_tags.push(tag.clone());
                }
            }
        }

        // 11. FAIL-CLOSED AUDIT-BEFORE-DECRYPT (holding `store.lock`):
        //     (a) Persist anti-replay nonce durably (0600 + fsync + parent-dir fsync).
        self.consumed_nonces.nonces.insert(nonce.to_string(), now);
        if let Err(e) = self.save_nonces() {
            self.consumed_nonces.nonces.remove(nonce);
            return Err(PiiStoreError::AuditWriteFailed(format!(
                "persist anti-replay nonce failed: {e}"
            )));
        }

        //     (b) Verify ledger tail & append + fsync signed `pii.reveal` receipt FIRST.
        let expires_at = now.saturating_add(req.ttl_secs);
        let receipt = self.ledger.append_signed(
            &self.meta.signing_pks,
            &self.signing_sk,
            ReceiptDraft {
                ts: now,
                event_type: EVENT_REVEAL.to_string(),
                tenant_id: req.tenant_id.clone(),
                conversation_hmac: req.conversation_hmac.clone(),
                policy_version: None,
                viewer_automagik_sub: Some(viewer.automagik_sub.clone()),
                viewer_automagik_id_fingerprint: Some(viewer.viewer_fingerprint.clone()),
                viewer_key_alg: None,
                viewer_public_key_b64: None,
                allowed_tenants: Vec::new(),
                allowed_categories: Vec::new(),
                blind: None,
                hwm_id: None,
                category_counts,
                tags: matched_tags,
                unmatched_tags: unmatched_tags.clone(),
                collision_flags: Vec::new(),
                reason: None,
                reason_code: Some(reason_code),
                reason_ticket,
                reason_sha3_256: Some(reason_sha3_256),
                ttl_secs: Some(req.ttl_secs),
                expires_at: Some(expires_at),
                request_nonce: Some(nonce.to_string()),
                denial_code: None,
                purged_count: None,
            },
        )?;
        match hwm_path {
            Some(hwm) => {
                self.verify_and_advance_hwm_under_lock(&lock, hwm)?;
            }
            None => {
                // B1b: Refuse reveals without an out-of-store HWM on any HWM-bound store.
                let tail = self
                    .ledger
                    .verified_tail(&self.meta.signing_pks.ml_dsa_87_pk_b64)?;
                if tail.hwm_bound {
                    return Err(PiiStoreError::RollbackDetected(
                        "store is bound to an out-of-store high-water mark; attach --high-water-file / ALEX_DATAGUARD_PII_HWM_FILE".into(),
                    ));
                }
            }
        }

        //     (c) Re-check live expiry AFTER the audit wait and IMMEDIATELY BEFORE decryption!
        let decrypt_now = clock();
        let expired_during_audit: Vec<String> = live_targets
            .iter()
            .filter(|(_, entry)| entry.is_expired_at(decrypt_now) || decrypt_now >= expires_at)
            .map(|(tag, _)| tag.clone())
            .collect();
        if !expired_during_audit.is_empty() {
            return self.deny_reveal(
                &lock,
                hwm_path,
                decrypt_now,
                req,
                Some(&viewer),
                PiiStoreError::MappingExpiredBeforeDecrypt {
                    expired_tags: expired_during_audit,
                },
            );
        }

        //     (d) ONLY AFTER `fsync` SUCCEEDS and live expiry re-check passes, unseal tenant keys
        //         & decrypt via AAD-bound AEAD!
        let mut spans = Vec::with_capacity(live_targets.len());
        if !live_targets.is_empty() {
            let tenant_keys = self.unseal_tenant_keys(&req.tenant_id)?;
            for (tag, entry) in live_targets {
                if entry.tenant_id != req.tenant_id
                    || entry.conversation_hmac != req.conversation_hmac
                    || entry.tag != tag
                {
                    return Err(PiiStoreError::Crypto(
                        "mapping metadata binding mismatch (possible ciphertext transplant)".into(),
                    ));
                }
                let aad = mapping_entry_aad(
                    &req.tenant_id,
                    &req.conversation_hmac,
                    &tag,
                    &entry.category,
                    entry.expires_at_unix,
                    &entry.covered_categories,
                    entry.blind,
                );
                let pt_bytes = aead_open(&tenant_keys.aes_key, &aad, &entry.sealed_value)
                    .map_err(|e| PiiStoreError::Crypto(e.to_string()))?;
                let pt_str = String::from_utf8(pt_bytes.to_vec())
                    .map_err(|e| PiiStoreError::Format(format!("decrypted plaintext invalid UTF-8: {e}")))?;
                spans.push(RevealedSpan {
                    tag,
                    category: entry.category,
                    value: pt_str,
                });
            }
        }

        let reveal_id = format!("rev_{}", &receipt.event_hash[..24]);
        Ok(RevealSessionResponse {
            reveal_id,
            tenant_id: req.tenant_id.clone(),
            conversation_hmac: req.conversation_hmac.clone(),
            viewer_fingerprint: viewer.viewer_fingerprint,
            receipt_seq: receipt.seq,
            receipt_hash: receipt.event_hash,
            issued_at: now,
            expires_at,
            ttl_secs: req.ttl_secs,
            spans,
            unmatched_tags,
        })
    }

    /// Purge all expired mappings for `tenant_id` at timestamp `now` using a durable
    /// `purge.intent.json` journal:
    /// 1. If a previous purge for `tenant_id` was interrupted:
    ///    - If `intent.mappings_deleted == true`, deletions already committed; do NOT touch
    ///      `mappings.json` (preserving any freshly scrubbed live slots) and finish appending the
    ///      signed `pii.purge` receipt with the original deletion counts.
    ///    - If `intent.mappings_deleted == false`, re-check EVERY target against
    ///      `entry.is_expired_at(intent.ts) && entry.created_at_unix <= intent.ts` before deleting
    ///      so a live mapping recreated after `intent.ts` is NEVER deleted or misreported (P2-3).
    /// 2. Persist `purge.intent.json` (`0600` + fsync), commit deletions + flip `mappings_deleted`,
    ///    append + fsync signed `pii.purge` receipt, then remove `purge.intent.json`.
    pub fn purge_expired_at(
        &mut self,
        now: u64,
        tenant_id: &str,
    ) -> Result<PurgeReport, PiiStoreError> {
        let lock = StoreLockGuard::acquire(&self.store_dir)?;
        self.reload_state_under_lock(&lock)?;
        self.verify_and_advance_configured_hwm_under_lock(&lock)?;
        if !self.has_tenant(tenant_id) {
            return Err(PiiStoreError::TenantNotFound(tenant_id.to_string()));
        }

        let intent_path = self.store_dir.join(PURGE_INTENT_FILE);
        let mut intent: PurgeIntent = match fs::read_to_string(&intent_path) {
            Ok(raw) => {
                let pending: PurgeIntent = serde_json::from_str(&raw).map_err(|e| {
                    PiiStoreError::Format(format!("parse {}: {e}", intent_path.display()))
                })?;
                // R2a: Authenticate purge.intent.json with master-key-derived HMAC-SHA256
                // (`derive_state_mac_key(master_key, store_id, "purge_intent")`) and fail closed
                // on missing/invalid MAC or future timestamp (`intent.ts > now`).
                let expected_mac =
                    compute_purge_intent_mac_hex(&self.master_key, &self.meta.store_id, &pending);
                verify_mac_hex(&expected_mac, &pending.mac_hex, "purge intent")?;
                if pending.ts > now {
                    return Err(PiiStoreError::InvalidInput(format!(
                        "purge intent timestamp {} is in the future relative to now={now} (refusing fail-closed)",
                        pending.ts
                    )));
                }
                if pending.tenant_id != tenant_id {
                    return Err(PiiStoreError::Io(format!(
                        "pending purge intent exists for tenant `{}`; finish purging `{}` first",
                        pending.tenant_id, pending.tenant_id
                    )));
                }
                pending
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut targets: Vec<(String, String)> = Vec::new();
                let mut target_details: Vec<PurgeTargetDetail> = Vec::new();
                let mut category_counts: BTreeMap<String, u64> = BTreeMap::new();
                let mut purged_tags: Vec<String> = Vec::new();

                if let Some(convs) = self.mappings.tenants.get(tenant_id) {
                    for (conv_hmac, entries) in convs {
                        for (key, entry) in entries {
                            if entry.is_expired_at(now) {
                                targets.push((conv_hmac.clone(), key.clone()));
                                target_details.push(PurgeTargetDetail {
                                    conv_hmac: conv_hmac.clone(),
                                    key: key.clone(),
                                    category: entry.category.clone(),
                                    tag: entry.tag.clone(),
                                });
                                *category_counts.entry(entry.category.clone()).or_insert(0) += 1;
                                if is_valid_pii_tag(&entry.tag) {
                                    purged_tags.push(entry.tag.clone());
                                }
                            }
                        }
                    }
                }
                let mut created = PurgeIntent {
                    tenant_id: tenant_id.to_string(),
                    ts: now,
                    targets,
                    target_details,
                    category_counts,
                    purged_tags,
                    mappings_deleted: false,
                    mac_hex: String::new(),
                };
                self.save_purge_intent(&intent_path, &mut created)?;
                created
            }
            Err(e) => {
                return Err(PiiStoreError::Io(format!(
                    "read {}: {e}",
                    intent_path.display()
                )));
            }
        };

        if !intent.mappings_deleted {
            // Re-verify every target BEFORE deleting (P2-3 + R2):
            // - Present & expired at `intent.ts` with `created_at_unix <= intent.ts`: delete and count.
            // - Present & recreated live after `intent.ts` (P2-3): preserve and exclude from count.
            // - Already absent (R2 crash between `save_mappings()` and intent flip): keep counted
            //   from the verified `target_details` snapshotted in the intent!
            let detail_map: BTreeMap<(&str, &str), &PurgeTargetDetail> = intent
                .target_details
                .iter()
                .map(|d| ((d.conv_hmac.as_str(), d.key.as_str()), d))
                .collect();
            let mut actual_targets: Vec<(String, String)> = Vec::new();
            let mut actual_details: Vec<PurgeTargetDetail> = Vec::new();
            let mut actual_category_counts: BTreeMap<String, u64> = BTreeMap::new();
            let mut actual_purged_tags: Vec<String> = Vec::new();

            let mut mutated_mappings = false;
            for (conv_hmac, key) in &intent.targets {
                enum TargetDisposition {
                    DeleteExpired,
                    SkipLive,
                    AlreadyDeleted,
                }
                let disposition = match self
                    .mappings
                    .tenants
                    .get(tenant_id)
                    .and_then(|c| c.get(conv_hmac))
                    .and_then(|e| e.get(key))
                {
                    Some(entry) if entry.is_expired_at(intent.ts) && entry.created_at_unix <= intent.ts => {
                        TargetDisposition::DeleteExpired
                    }
                    Some(_) => TargetDisposition::SkipLive,
                    None => TargetDisposition::AlreadyDeleted,
                };
                match disposition {
                    TargetDisposition::DeleteExpired => {
                        if let Some(convs) = self.mappings.tenants.get_mut(tenant_id)
                            && let Some(entries) = convs.get_mut(conv_hmac)
                            && let Some(removed) = entries.remove(key)
                        {
                            mutated_mappings = true;
                            actual_targets.push((conv_hmac.clone(), key.clone()));
                            actual_details.push(PurgeTargetDetail {
                                conv_hmac: conv_hmac.clone(),
                                key: key.clone(),
                                category: removed.category.clone(),
                                tag: removed.tag.clone(),
                            });
                            *actual_category_counts.entry(removed.category).or_insert(0) += 1;
                            if is_valid_pii_tag(&removed.tag) {
                                actual_purged_tags.push(removed.tag);
                            }
                        }
                    }
                    TargetDisposition::SkipLive => {}
                    TargetDisposition::AlreadyDeleted => {
                        actual_targets.push((conv_hmac.clone(), key.clone()));
                        if let Some(detail) = detail_map.get(&(conv_hmac.as_str(), key.as_str())) {
                            actual_details.push((*detail).clone());
                            *actual_category_counts
                                .entry(detail.category.clone())
                                .or_insert(0) += 1;
                            if is_valid_pii_tag(&detail.tag) {
                                actual_purged_tags.push(detail.tag.clone());
                            }
                        } else if is_valid_pii_tag(key) {
                            actual_purged_tags.push(key.clone());
                        }
                    }
                }
            }
            if let Some(convs) = self.mappings.tenants.get_mut(tenant_id) {
                convs.retain(|_, entries| !entries.is_empty());
            }
            if mutated_mappings {
                self.save_mappings()?;
            }

            intent.targets = actual_targets;
            intent.target_details = actual_details;
            intent.category_counts = actual_category_counts;
            intent.purged_tags = actual_purged_tags;
            intent.mappings_deleted = true;
            self.save_purge_intent(&intent_path, &mut intent)?;
        }

        let purged_count = intent.targets.len() as u64;

        // Record signed completion receipt ONLY AFTER deletion committed; if the ledger is
        // currently unwritable, `purge.intent.json` stays on disk with `mappings_deleted = true`
        // so the next retry records the exact original deletion count without touching any newly
        // created live entries.
        let receipt = self.ledger.append_signed(
            &self.meta.signing_pks,
            &self.signing_sk,
            ReceiptDraft {
                ts: intent.ts,
                event_type: EVENT_PURGE.to_string(),
                tenant_id: tenant_id.to_string(),
                conversation_hmac: "tenant_purge".to_string(),
                policy_version: None,
                viewer_automagik_sub: None,
                viewer_automagik_id_fingerprint: None,
                viewer_key_alg: None,
                viewer_public_key_b64: None,
                allowed_tenants: Vec::new(),
                allowed_categories: Vec::new(),
                blind: None,
                hwm_id: None,
                category_counts: intent.category_counts.clone(),
                tags: intent.purged_tags,
                unmatched_tags: Vec::new(),
                collision_flags: Vec::new(),
                reason: None,
                reason_code: None,
                reason_ticket: None,
                reason_sha3_256: None,
                ttl_secs: None,
                expires_at: None,
                request_nonce: None,
                denial_code: None,
                purged_count: Some(purged_count),
            },
        )?;

        self.verify_and_advance_configured_hwm_under_lock(&lock)?;
        let _ = fs::remove_file(&intent_path);
        let _ = sync_parent_dir(&intent_path);

        Ok(PurgeReport {
            tenant_id: tenant_id.to_string(),
            purged_count,
            category_counts: intent.category_counts,
            receipt_seq: receipt.seq,
            receipt_hash: receipt.event_hash,
        })
    }

    /// Verify this store's audit ledger against its own signing public key.
    #[allow(dead_code)]
    pub fn audit_verify(&self) -> PiiAuditVerifyReport {
        audit_verify(self.ledger.path(), &self.meta.signing_pks.ml_dsa_87_pk_b64)
    }

    fn deny_reveal(
        &self,
        lock: &StoreLockGuard,
        hwm_path: Option<&Path>,
        now: u64,
        req: &SignedRevealRequest,
        viewer: Option<&ViewerRecord>,
        err: PiiStoreError,
    ) -> Result<RevealSessionResponse, PiiStoreError> {
        let safe_tenant = sanitize_untrusted_field(&req.tenant_id);
        let safe_conv = if pure_hex_or_prefixed_hmac_regex().is_match(&req.conversation_hmac) {
            req.conversation_hmac.clone()
        } else {
            sanitize_untrusted_field(&req.conversation_hmac)
        };
        let safe_fp = if strict_fingerprint_regex().is_match(&req.viewer_fingerprint) {
            Some(req.viewer_fingerprint.clone())
        } else {
            viewer.map(|v| v.viewer_fingerprint.clone())
        };
        let safe_tags: Vec<String> = req
            .tags
            .iter()
            .filter(|t| is_valid_pii_tag(t))
            .map(|t| canon(t))
            .take(MAX_TAGS_PER_REVEAL)
            .collect();
        let safe_nonce = {
            let n = req.nonce.trim();
            let structured_cats: HashSet<String> = [
                CAT_CPF, CAT_CNPJ, CAT_CNS, CAT_CEP, CAT_EMAIL, CAT_CARD,
            ]
            .into_iter()
            .map(String::from)
            .collect();
            let has_known_secret = scan_secrets(n)
                .into_iter()
                .any(|d| matches!(d.confidence, Confidence::High | Confidence::Medium));
            if strict_opaque_nonce_regex().is_match(n)
                && detect_filtered(n, &structured_cats, &[], false).is_empty()
                && !has_known_secret
            {
                Some(n.to_string())
            } else {
                None
            }
        };

        // Best-effort forensic denial receipt (NEVER include `req.reason` or unvalidated PII!).
        let _ = self.ledger.append_signed(
            &self.meta.signing_pks,
            &self.signing_sk,
            ReceiptDraft {
                ts: now,
                event_type: EVENT_REVEAL_DENIED.to_string(),
                tenant_id: safe_tenant,
                conversation_hmac: safe_conv,
                policy_version: None,
                viewer_automagik_sub: viewer.map(|v| v.automagik_sub.clone()),
                viewer_automagik_id_fingerprint: safe_fp,
                viewer_key_alg: None,
                viewer_public_key_b64: None,
                allowed_tenants: Vec::new(),
                allowed_categories: Vec::new(),
                blind: None,
                hwm_id: None,
                category_counts: BTreeMap::new(),
                tags: safe_tags,
                unmatched_tags: Vec::new(),
                collision_flags: Vec::new(),
                reason: None,
                reason_code: None,
                reason_ticket: None,
                reason_sha3_256: None,
                ttl_secs: None,
                expires_at: None,
                request_nonce: safe_nonce,
                denial_code: err.denial_code().map(str::to_string),
                purged_count: None,
            },
        );
        if let Some(hwm) = hwm_path {
            let _ = self.verify_and_advance_hwm_under_lock(lock, hwm);
        }
        Err(err)
    }

    fn save_meta(&self) -> Result<(), PiiStoreError> {
        write_json_private(&self.store_dir.join(META_FILE), &self.meta)
    }

    fn save_mappings(&mut self) -> Result<(), PiiStoreError> {
        self.mappings.blind_set_mac_hex = compute_blind_set_mac_hex(
            &self.master_key,
            &self.meta.store_id,
            self.mappings.blind_generation,
            &self.mappings.blind_conversations,
        );
        write_json_private(&self.store_dir.join(MAPPINGS_FILE), &self.mappings)
    }

    fn save_reviewers(&mut self) -> Result<(), PiiStoreError> {
        self.reviewers.mac_hex = compute_reviewers_mac_hex(
            &self.master_key,
            &self.meta.store_id,
            self.reviewers.generation,
            &self.reviewers.viewers,
        );
        write_json_private(&self.store_dir.join(REVIEWERS_FILE), &self.reviewers)
    }

    fn save_purge_intent(
        &self,
        intent_path: &Path,
        intent: &mut PurgeIntent,
    ) -> Result<(), PiiStoreError> {
        intent.mac_hex =
            compute_purge_intent_mac_hex(&self.master_key, &self.meta.store_id, intent);
        write_json_private(intent_path, intent)
    }

    fn save_nonces(&mut self) -> Result<(), PiiStoreError> {
        self.consumed_nonces.mac_hex = compute_nonces_mac_hex(
            &self.master_key,
            &self.meta.store_id,
            &self.consumed_nonces.nonces,
            &self.consumed_nonces.replay_denied_nonces,
        );
        write_json_private(&self.store_dir.join(NONCES_FILE), &self.consumed_nonces)
    }
}

/// Configuration for [`PiiRevealService`] (Gate B Option A endpoint guard: E1, E2, E3, and
/// out-of-store high-water mark). `enabled` defaults to `false` so `POST /api/pii/reveal` stays
/// strictly disabled until Gate B security review clears.
#[derive(Debug, Clone)]
pub struct RevealEndpointConfig {
    pub enabled: bool,
    pub rate_limit_max_requests: u32,
    pub rate_limit_window_secs: u64,
    pub max_tracked_clients: usize,
}

impl Default for RevealEndpointConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            rate_limit_max_requests: 10,
            rate_limit_window_secs: 60,
            max_tracked_clients: 4096,
        }
    }
}

/// Transport-neutral HTTP response produced by [`PiiRevealService::handle_http_reveal_at`] with
/// mandatory `Cache-Control: no-store` headers and E1-collapsed opaque pre-auth errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevealHttpResponse {
    pub status: u16,
    pub headers: Vec<(&'static str, &'static str)>,
    pub body_json: String,
}

/// Hard upper bound on `POST /api/pii/reveal` request body size before JSON parsing (E2 DoS guard).
pub const MAX_REVEAL_HTTP_BODY_BYTES: usize = 64 * 1024;

const NO_STORE_HEADERS: [(&str, &str); 2] = [
    ("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0"),
    ("Pragma", "no-cache"),
];

/// Governed reveal service wrapper enforcing Gate B Option A:
/// - Disabled by default (`RevealEndpointConfig::default().enabled == false`).
/// - Out-of-store high-water mark (`hwm_path`) refusing service on coherent snapshot rollback.
/// - **E1:** Collapses every pre-auth failure into one identical opaque `401 Unauthorized`.
/// - **E2:** Per-client sliding-window rate limiting before JSON parsing / disk / crypto, paired
///   with lockless Phase-1 viewer verification so pre-auth floods cannot starve writers.
/// - **E3:** At most one signed `REPLAY_DETECTED` denial receipt per replayed nonce.
#[allow(dead_code)]
pub struct PiiRevealService {
    store: PiiStore,
    hwm_path: PathBuf,
    config: RevealEndpointConfig,
    /// client_key -> (window_start_unix, count_in_window)
    client_windows: BTreeMap<String, (u64, u32)>,
}

#[allow(dead_code)]
impl PiiRevealService {
    pub fn new(
        mut store: PiiStore,
        hwm_path: PathBuf,
        config: RevealEndpointConfig,
    ) -> Result<Self, PiiStoreError> {
        store.sync_high_water_mark(&hwm_path)?;
        Ok(Self {
            store,
            hwm_path,
            config,
            client_windows: BTreeMap::new(),
        })
    }

    pub fn store(&self) -> &PiiStore {
        &self.store
    }

    pub fn store_mut(&mut self) -> &mut PiiStore {
        &mut self.store
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    fn check_rate_limit(&mut self, now: u64, client_key: &str) -> bool {
        let win = self.config.rate_limit_window_secs.max(1);
        let max_req = self.config.rate_limit_max_requests.max(1);
        if self.client_windows.len() >= self.config.max_tracked_clients
            && !self.client_windows.contains_key(client_key)
        {
            self.client_windows
                .retain(|_, (start, _)| now.saturating_sub(*start) < win);
            // Fail closed (429) when still full after pruning expired windows so a multi-key
            // flood can NEVER evict and reset already rate-limited active clients (E2).
            if self.client_windows.len() >= self.config.max_tracked_clients {
                return false;
            }
        }
        let entry = self
            .client_windows
            .entry(client_key.to_string())
            .or_insert((now, 0));
        if now.saturating_sub(entry.0) >= win {
            *entry = (now, 1);
            true
        } else if entry.1 < max_req {
            entry.1 += 1;
            true
        } else {
            false
        }
    }

    fn http_json(status: u16, body_json: String) -> RevealHttpResponse {
        RevealHttpResponse {
            status,
            headers: NO_STORE_HEADERS.to_vec(),
            body_json,
        }
    }

    /// Handle one `POST /api/pii/reveal` request payload at deterministic timestamp `now`.
    pub fn handle_http_reveal_at(
        &mut self,
        now: u64,
        client_key: &str,
        raw_body: &str,
    ) -> RevealHttpResponse {
        if !self.config.enabled {
            return Self::http_json(503, r#"{"error":"reveal_endpoint_disabled"}"#.to_string());
        }
        if !self.check_rate_limit(now, client_key) {
            return Self::http_json(429, r#"{"error":"rate_limited"}"#.to_string());
        }
        if raw_body.len() > MAX_REVEAL_HTTP_BODY_BYTES {
            return Self::http_json(413, r#"{"error":"payload_too_large"}"#.to_string());
        }
        let Ok(req) = serde_json::from_str::<SignedRevealRequest>(raw_body) else {
            return Self::http_json(401, r#"{"error":"unauthorized"}"#.to_string());
        };
        match self
            .store
            .reveal_with_clock_and_hwm(|| now, &req, &self.hwm_path)
        {
            Ok(resp) => match serde_json::to_string(&resp) {
                Ok(json) => Self::http_json(200, json),
                Err(_) => Self::http_json(503, r#"{"error":"service_unavailable"}"#.to_string()),
            },
            // E1: Collapse ALL pre-auth failures into ONE identical opaque 401 Unauthorized.
            Err(
                PiiStoreError::ViewerNotFound(_)
                | PiiStoreError::FingerprintMismatch
                | PiiStoreError::InvalidSignature(_)
                | PiiStoreError::ExpiredOrFutureRequest { .. },
            ) => Self::http_json(401, r#"{"error":"unauthorized"}"#.to_string()),
            Err(PiiStoreError::ReplayDetected) => {
                Self::http_json(409, r#"{"error":"replay_detected"}"#.to_string())
            }
            Err(
                PiiStoreError::BlindCalibrationForbidden
                | PiiStoreError::TenantForbidden { .. }
                | PiiStoreError::CategoryForbidden { .. }
                | PiiStoreError::TenantNotFound(_),
            ) => Self::http_json(403, r#"{"error":"forbidden"}"#.to_string()),
            Err(
                PiiStoreError::InvalidTagScope(_)
                | PiiStoreError::InvalidReason(_)
                | PiiStoreError::PiiInReason { .. }
                | PiiStoreError::InvalidTtl(_)
                | PiiStoreError::InvalidNonce(_)
                | PiiStoreError::InvalidInput(_),
            ) => Self::http_json(400, r#"{"error":"invalid_request"}"#.to_string()),
            Err(PiiStoreError::MappingExpiredBeforeDecrypt { .. }) => {
                Self::http_json(410, r#"{"error":"mapping_expired"}"#.to_string())
            }
            // Coherent rollback / ledger / integrity errors refuse service cleanly.
            Err(
                PiiStoreError::RollbackDetected(_)
                | PiiStoreError::AuditWriteFailed(_)
                | PiiStoreError::Crypto(_)
                | PiiStoreError::Io(_)
                | PiiStoreError::Format(_)
                | PiiStoreError::StoreAlreadyExists(_)
                | PiiStoreError::StoreNotFound(_)
                | PiiStoreError::InvalidMasterKey(_)
                | PiiStoreError::TenantAlreadyExists(_)
                | PiiStoreError::CollisionExhausted { .. },
            ) => Self::http_json(503, r#"{"error":"service_unavailable"}"#.to_string()),
        }
    }
}

fn sanitize_untrusted_field(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !detect_pii_categories(trimmed).is_empty() {
        "redacted_untrusted".to_string()
    } else {
        trimmed.chars().take(128).collect()
    }
}

#[allow(clippy::too_many_arguments)]
fn seal_mapping_entry(
    tenant_keys: &TenantKeyMaterial,
    tenant_id: &str,
    conversation_hmac: &str,
    tag: &str,
    category: &str,
    covered_categories: &[String],
    blind: bool,
    created_at_unix: u64,
    expires_at_unix: u64,
    value_mac_hex: String,
    plaintext: &str,
) -> Result<StoredMapping, PiiStoreError> {
    let aad = mapping_entry_aad(
        tenant_id,
        conversation_hmac,
        tag,
        category,
        expires_at_unix,
        covered_categories,
        blind,
    );
    let sealed_value = aead_seal(&tenant_keys.aes_key, &aad, plaintext.as_bytes())
        .map_err(|e| PiiStoreError::Crypto(e.to_string()))?;
    Ok(StoredMapping {
        tenant_id: tenant_id.to_string(),
        conversation_hmac: conversation_hmac.to_string(),
        tag: tag.to_string(),
        category: category.to_string(),
        covered_categories: covered_categories.to_vec(),
        blind,
        created_at_unix,
        expires_at_unix,
        value_mac_hex,
        sealed_value,
    })
}

fn validate_conversation_hmac(conversation_hmac: &str) -> Result<(), PiiStoreError> {
    if conversation_hmac.trim().is_empty()
        || conversation_hmac.chars().any(char::is_control)
        || conversation_hmac.chars().count() > 128
    {
        return Err(PiiStoreError::InvalidInput(
            "conversation_hmac must be 1..=128 non-control characters".into(),
        ));
    }
    if !pure_hex_or_prefixed_hmac_regex().is_match(conversation_hmac)
        && !detect_pii_categories(conversation_hmac).is_empty()
    {
        return Err(PiiStoreError::InvalidInput(
            "conversation_hmac must not contain raw PII".into(),
        ));
    }
    Ok(())
}

fn validate_policy_version(pv: &str) -> Result<(), PiiStoreError> {
    let trimmed = pv.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(char::is_control)
        || trimmed.chars().count() > 128
    {
        return Err(PiiStoreError::InvalidInput(
            "policy_version must be 1..=128 non-control characters".into(),
        ));
    }
    let has_secret = scan_secrets(trimmed)
        .into_iter()
        .any(|d| matches!(d.confidence, Confidence::High | Confidence::Medium));
    if !detect_pii_categories(trimmed).is_empty() || has_secret {
        return Err(PiiStoreError::InvalidInput(
            "policy_version must not contain raw PII or secrets".into(),
        ));
    }
    Ok(())
}

fn is_pii_free_nonce(nonce: &str) -> bool {
    let structured_cats: HashSet<String> = [
        CAT_CPF, CAT_CNPJ, CAT_CNS, CAT_CEP, CAT_EMAIL, CAT_CARD,
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let has_secret = scan_secrets(nonce)
        .into_iter()
        .any(|d| matches!(d.confidence, Confidence::High | Confidence::Medium));
    detect_filtered(nonce, &structured_cats, &[], false).is_empty() && !has_secret
}

struct MergedPiiSpan {
    start: usize,
    end: usize,
    category: String,
    covered_categories: Vec<String>,
}

fn pii_category_priority(label: &str) -> u8 {
    match canonical_category(label) {
        CAT_API_KEY => 10,
        CAT_CPF | CAT_CNPJ | CAT_CNS => 9,
        CAT_CEP | CAT_EMAIL | CAT_PIX | CAT_CUSTOM => 8,
        CAT_CARD => 7,
        CAT_PHONE => 6,
        CAT_PERSON => 5,
        _ => 3,
    }
}

/// Merge overlapping PII detections into non-overlapping spans that ALWAYS cover the full union
/// extent of overlapping matches (so e.g. `custom` + `email` partial overlap never leaves `@domain`
/// in clear text) while preserving all overlapping sensitive categories in `covered_categories`
/// so a narrow viewer ACL can never reveal data from a broader/sibling category.
fn merge_overlapping_detections_for_pii_store(raw_dets: Vec<Detection>) -> Vec<MergedPiiSpan> {
    let mut dets: Vec<Detection> = raw_dets.into_iter().filter(|d| d.start < d.end).collect();
    if dets.is_empty() {
        return Vec::new();
    }
    dets.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then((b.end - b.start).cmp(&(a.end - a.start)))
            .then(pii_category_priority(&b.label).cmp(&pii_category_priority(&a.label)))
    });

    // Partition into connected overlapping clusters `[cluster_start..cluster_end]`.
    let mut clusters: Vec<(usize, usize, Vec<Detection>)> = Vec::new();
    for d in dets {
        if let Some(last) = clusters.last_mut()
            && d.start < last.1
        {
            if d.end > last.1 {
                last.1 = d.end;
            }
            last.2.push(d);
        } else {
            clusters.push((d.start, d.end, vec![d]));
        }
    }

    let mut out = Vec::with_capacity(clusters.len());
    for (cluster_start, cluster_end, members) in clusters {
        let full_span_winner = members
            .iter()
            .filter(|d| d.start == cluster_start && d.end == cluster_end)
            .max_by_key(|d| (pii_category_priority(&d.label), d.end - d.start));

        if let Some(winner) = full_span_winner {
            let winner_cat = canonical_category(&winner.label).to_ascii_lowercase();
            let winner_prio = pii_category_priority(&winner.label);
            let mut covered: BTreeSet<String> = BTreeSet::new();
            for m in &members {
                let m_cat = canonical_category(&m.label).to_ascii_lowercase();
                let exact_same_span_lower_prio = m.start == cluster_start
                    && m.end == cluster_end
                    && pii_category_priority(&m.label) < winner_prio;
                if m_cat != winner_cat && !exact_same_span_lower_prio {
                    covered.insert(m_cat);
                }
            }
            out.push(MergedPiiSpan {
                start: cluster_start,
                end: cluster_end,
                category: winner_cat,
                covered_categories: covered.into_iter().collect(),
            });
        } else {
            // Genuine partial overlap: merge full union `[cluster_start..cluster_end]` and require
            // viewer ACL authorization for ALL distinct categories present in the cluster.
            let primary = members
                .iter()
                .max_by_key(|d| (pii_category_priority(&d.label), d.end - d.start))
                .expect("non-empty cluster");
            let primary_cat = canonical_category(&primary.label).to_ascii_lowercase();
            let mut covered: BTreeSet<String> = BTreeSet::new();
            for m in &members {
                let m_cat = canonical_category(&m.label).to_ascii_lowercase();
                if m_cat != primary_cat {
                    covered.insert(m_cat);
                }
            }
            out.push(MergedPiiSpan {
                start: cluster_start,
                end: cluster_end,
                category: primary_cat,
                covered_categories: covered.into_iter().collect(),
            });
        }
    }
    out
}

fn verify_reveal_signature(
    viewer: &ViewerRecord,
    req: &SignedRevealRequest,
) -> Result<(), PiiStoreError> {
    match viewer.key_alg {
        ViewerKeyAlg::Ed25519 => {
            let pk_bytes = validate_viewer_public_key(ViewerKeyAlg::Ed25519, &viewer.public_key_b64)?;
            let sig_bytes = B64
                .decode(req.signature_b64.trim())
                .map_err(|e| PiiStoreError::InvalidSignature(format!("ed25519 sig base64: {e}")))?;
            if sig_bytes.len() != ED25519_SIG_LEN {
                return Err(PiiStoreError::InvalidSignature(format!(
                    "ed25519 signature must be {ED25519_SIG_LEN} bytes"
                )));
            }
            let msg = ed25519_reveal_grant_message(req);
            UnparsedPublicKey::new(&ED25519, &pk_bytes)
                .verify(&msg, &sig_bytes)
                .map_err(|_| PiiStoreError::InvalidSignature("ed25519 verification failed".into()))
        }
        ViewerKeyAlg::MlDsa87 => {
            let payload = canonical_reveal_grant_bytes(req);
            verify_ml_dsa_87(
                &viewer.public_key_b64,
                SigDomain::PiiRevealGrant,
                &payload,
                req.signature_b64.trim(),
            )
            .map_err(|e| PiiStoreError::InvalidSignature(e.to_string()))
        }
    }
}

fn read_json_required<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, PiiStoreError> {
    let raw = fs::read_to_string(path).map_err(|e| {
        PiiStoreError::Io(format!(
            "required store state file missing or unreadable {}: {e}",
            path.display()
        ))
    })?;
    serde_json::from_str(&raw)
        .map_err(|e| PiiStoreError::Format(format!("parse {}: {e}", path.display())))
}

// ---------------------------------------------------------------------------
// Comprehensive Adversarial Unit & Integration Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::KeyPair;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_store_dir(name: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "alex-dg-pii-{name}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn gen_ed25519_viewer() -> (Ed25519KeyPair, String) {
        let kp = Ed25519KeyPair::generate().expect("ed25519 keygen");
        let pk_b64 = B64.encode(kp.public_key().as_ref());
        (kp, pk_b64)
    }

    #[allow(clippy::too_many_arguments)]
    fn make_signed_ed25519_request(
        kp: &Ed25519KeyPair,
        viewer_fp: &str,
        tenant_id: &str,
        conv: &str,
        tags: Vec<String>,
        reason: &str,
        ttl_secs: u64,
        context_mode: &str,
        nonce: &str,
        issued_at_unix: u64,
    ) -> SignedRevealRequest {
        let mut req = SignedRevealRequest {
            viewer_fingerprint: viewer_fp.to_string(),
            tenant_id: tenant_id.to_string(),
            conversation_hmac: conv.to_string(),
            tags,
            reason: reason.to_string(),
            ttl_secs,
            context_mode: context_mode.to_string(),
            nonce: nonce.to_string(),
            issued_at_unix,
            signature_b64: String::new(),
        };
        sign_reveal_request_ed25519(kp, &mut req);
        req
    }

    #[test]
    fn roundtrip_scrub_reload_ed25519_reveal_and_audit_verify() {
        let dir = temp_store_dir("ed25519-rt");
        let key = random_bytes_32();
        let now = 1_770_000_000u64;
        let conv = "conv_a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4";

        let mut store =
            PiiStore::init_with_master_key(&dir, key.clone(), Some("tenant-alpha")).unwrap();
        let (kp, pk_b64) = gen_ed25519_viewer();
        let viewer = store
            .register_viewer_at(
                now,
                "automagik|reviewer-ops-01",
                ViewerKeyAlg::Ed25519,
                &pk_b64,
                vec!["tenant-alpha".into()],
                vec![],
                120,
            )
            .unwrap();
        assert!(viewer.viewer_fingerprint.starts_with("aid1:"));
        assert_eq!(viewer.viewer_fingerprint.len(), 5 + 32);

        let guard: HashSet<String> = ["cpf", "email"].into_iter().map(String::from).collect();
        let summary = store
            .scrub_text_at(
                now,
                "tenant-alpha",
                conv,
                "Titular CPF 529.982.247-25 email ana.silva@example.org",
                &guard,
                &[],
                false,
                3600,
                Some("v1.0"),
                false,
            )
            .unwrap();
        assert_eq!(summary.tag_count, 2);
        assert!(!summary.scrubbed_text.contains("529.982.247-25"));
        assert!(!summary.scrubbed_text.contains("ana.silva@example.org"));

        // Durable reload from disk with master key
        drop(store);
        let mut reopened = PiiStore::open_with_master_key(&dir, key).unwrap();

        let req = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-alpha",
            conv,
            summary.tags.clone(),
            "Dispute ticket #4821 — verify customer billing identity",
            60,
            "operator_inspection",
            "nonce_ed25519_roundtrip_0001",
            now + 5,
        );
        let revealed = reopened.reveal_at(now + 10, &req).unwrap();
        assert!(revealed.unmatched_tags.is_empty());
        assert_eq!(revealed.spans.len(), 2);
        let values: Vec<&str> = revealed.spans.iter().map(|s| s.value.as_str()).collect();
        assert!(values.contains(&"529.982.247-25"));
        assert!(values.contains(&"ana.silva@example.org"));

        let report = reopened.audit_verify();
        assert!(report.valid, "audit failed: {:?}", report.error);
        assert_eq!(report.entries, 3);
        assert_eq!(report.viewer_register_events, 1);
        assert_eq!(report.scrub_events, 1);
        assert_eq!(report.reveal_events, 1);
        assert_eq!(report.pii_leak_findings, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn roundtrip_ml_dsa_87_viewer_reveal_and_passphrase_kdf() {
        let dir = temp_store_dir("mldsa-rt");
        let now = 1_770_000_100u64;
        let conv = "conv_deadbeef00112233445566778899aabb";
        let passphrase = b"correct-sovereign-custody-passphrase";
        let device_factor = [0x5Au8; 32];

        let mut store = PiiStore::init_with_passphrase(
            &dir,
            passphrase,
            Some(&device_factor),
            Some("tenant-pqc"),
        )
        .unwrap();

        let (viewer_pks, viewer_sks) = generate_pqc_signing_keypairs().unwrap();
        let viewer = store
            .register_viewer_at(
                now,
                "automagik|pqc-auditor-01",
                ViewerKeyAlg::MlDsa87,
                &viewer_pks.ml_dsa_87_pk_b64,
                vec!["tenant-pqc".into()],
                vec!["cpf".into()],
                60,
            )
            .unwrap();

        let put = store
            .put_at(now, "tenant-pqc", conv, "cpf", "529.982.247-25", 3600)
            .unwrap();

        // Reload via passphrase + device factor (and verify wrong passphrase fails!)
        drop(store);
        assert!(PiiStore::open_with_passphrase(&dir, b"wrong-passphrase", Some(&device_factor)).is_err());
        assert!(PiiStore::open_with_passphrase(&dir, passphrase, None).is_err());
        let mut reopened =
            PiiStore::open_with_passphrase(&dir, passphrase, Some(&device_factor)).unwrap();

        let mut req = SignedRevealRequest {
            viewer_fingerprint: viewer.viewer_fingerprint.clone(),
            tenant_id: "tenant-pqc".into(),
            conversation_hmac: conv.into(),
            tags: vec![put.tag.clone()],
            reason: "Regulator compliance inquiry #9921 verification".into(),
            ttl_secs: 45,
            context_mode: "operator_inspection".into(),
            nonce: "nonce_mldsa87_roundtrip_0001".into(),
            issued_at_unix: now,
            signature_b64: String::new(),
        };
        sign_reveal_request_ml_dsa_87(&viewer_sks.ml_dsa_87_sk, &mut req).unwrap();

        let resp = reopened.reveal_at(now + 2, &req).unwrap();
        assert_eq!(resp.spans.len(), 1);
        assert_eq!(resp.spans[0].value, "529.982.247-25");

        let audit = reopened.audit_verify();
        assert!(audit.valid, "audit error: {:?}", audit.error);
        assert_eq!(audit.reveal_events, 1);
        assert_eq!(audit.pii_leak_findings, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn aad_tamper_cross_tenant_swap_fails_aead() {
        let dir = temp_store_dir("aad-tenant");
        let key = random_bytes_32();
        let now = 1_770_000_200u64;
        let conv = "conv_11112222333344445555666677778888";

        let mut store = PiiStore::init_with_master_key(&dir, key.clone(), Some("tenant-a")).unwrap();
        store.provision_tenant("tenant-b").unwrap();
        let (kp, pk_b64) = gen_ed25519_viewer();
        let viewer = store
            .register_viewer_at(
                now,
                "automagik|auditor",
                ViewerKeyAlg::Ed25519,
                &pk_b64,
                vec!["tenant-a".into(), "tenant-b".into()],
                vec![],
                60,
            )
            .unwrap();
        let put_a = store
            .put_at(now, "tenant-a", conv, "cpf", "529.982.247-25", 3600)
            .unwrap();
        drop(store);

        // Tamper on disk: transplant tenant-a's ciphertext into tenant-b (even rewriting metadata!)
        let mappings_path = dir.join(MAPPINGS_FILE);
        let mut db: MappingDatabase =
            serde_json::from_str(&fs::read_to_string(&mappings_path).unwrap()).unwrap();
        let mut stolen = db.tenants["tenant-a"][conv][&put_a.tag].clone();
        stolen.tenant_id = "tenant-b".into();
        db.tenants
            .entry("tenant-b".into())
            .or_default()
            .entry(conv.into())
            .or_default()
            .insert(put_a.tag.clone(), stolen);
        fs::write(&mappings_path, serde_json::to_vec_pretty(&db).unwrap()).unwrap();

        let mut reopened = PiiStore::open_with_master_key(&dir, key).unwrap();
        let req = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-b",
            conv,
            vec![put_a.tag],
            "Verify tampered cross-tenant transplant rejection",
            60,
            "operator_inspection",
            "nonce_aad_tenant_swap_0001",
            now,
        );
        let err = reopened.reveal_at(now, &req).unwrap_err();
        assert!(matches!(err, PiiStoreError::Crypto(_)), "got {err:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn aad_tamper_cross_conversation_transplant_fails_aead() {
        let dir = temp_store_dir("aad-conv");
        let key = random_bytes_32();
        let now = 1_770_000_300u64;
        let conv_a = "conv_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let conv_b = "conv_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        let mut store = PiiStore::init_with_master_key(&dir, key.clone(), Some("tenant-a")).unwrap();
        let (kp, pk_b64) = gen_ed25519_viewer();
        let viewer = store
            .register_viewer_at(
                now,
                "automagik|auditor",
                ViewerKeyAlg::Ed25519,
                &pk_b64,
                vec!["tenant-a".into()],
                vec![],
                60,
            )
            .unwrap();
        let put = store
            .put_at(now, "tenant-a", conv_a, "cpf", "529.982.247-25", 3600)
            .unwrap();
        drop(store);

        // Tamper on disk: transplant ciphertext from conv_a to conv_b under the SAME tenant key!
        let mappings_path = dir.join(MAPPINGS_FILE);
        let mut db: MappingDatabase =
            serde_json::from_str(&fs::read_to_string(&mappings_path).unwrap()).unwrap();
        let mut stolen = db.tenants["tenant-a"][conv_a][&put.tag].clone();
        stolen.conversation_hmac = conv_b.into();
        db.tenants
            .get_mut("tenant-a")
            .unwrap()
            .entry(conv_b.into())
            .or_default()
            .insert(put.tag.clone(), stolen);
        fs::write(&mappings_path, serde_json::to_vec_pretty(&db).unwrap()).unwrap();

        let mut reopened = PiiStore::open_with_master_key(&dir, key).unwrap();
        let req = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv_b,
            vec![put.tag],
            "Verify cross-conversation transplant rejection",
            60,
            "operator_inspection",
            "nonce_aad_conv_swap_0001",
            now,
        );
        let err = reopened.reveal_at(now, &req).unwrap_err();
        assert!(matches!(err, PiiStoreError::Crypto(_)), "got {err:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn aad_tamper_tag_and_category_substitution_fails_aead() {
        let dir = temp_store_dir("aad-tagcat");
        let key = random_bytes_32();
        let now = 1_770_000_400u64;
        let conv = "conv_cccccccccccccccccccccccccccccccc";

        let mut store = PiiStore::init_with_master_key(&dir, key.clone(), Some("tenant-a")).unwrap();
        let (kp, pk_b64) = gen_ed25519_viewer();
        let viewer = store
            .register_viewer_at(
                now,
                "automagik|email-only",
                ViewerKeyAlg::Ed25519,
                &pk_b64,
                vec!["tenant-a".into()],
                vec!["email".into()],
                60,
            )
            .unwrap();
        let put_cpf = store
            .put_at(now, "tenant-a", conv, "cpf", "529.982.247-25", 3600)
            .unwrap();
        let put_email = store
            .put_at(now, "tenant-a", conv, "email", "user@example.org", 3600)
            .unwrap();
        drop(store);

        // Tamper 1: Relabel CPF entry's `category` to "email" to try bypassing category ACL.
        let mappings_path = dir.join(MAPPINGS_FILE);
        let mut db: MappingDatabase =
            serde_json::from_str(&fs::read_to_string(&mappings_path).unwrap()).unwrap();
        db.tenants
            .get_mut("tenant-a")
            .unwrap()
            .get_mut(conv)
            .unwrap()
            .get_mut(&put_cpf.tag)
            .unwrap()
            .category = "email".into();
        // Tamper 2: Swap sealed_value from CPF into email tag slot.
        let cpf_box = db.tenants["tenant-a"][conv][&put_cpf.tag].sealed_value.clone();
        db.tenants
            .get_mut("tenant-a")
            .unwrap()
            .get_mut(conv)
            .unwrap()
            .get_mut(&put_email.tag)
            .unwrap()
            .sealed_value = cpf_box;
        fs::write(&mappings_path, serde_json::to_vec_pretty(&db).unwrap()).unwrap();

        let mut reopened = PiiStore::open_with_master_key(&dir, key).unwrap();

        let req_cat = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv,
            vec![put_cpf.tag],
            "Verify category substitution tamper fails AEAD",
            60,
            "operator_inspection",
            "nonce_aad_cat_tamper_0001",
            now,
        );
        assert!(matches!(
            reopened.reveal_at(now, &req_cat).unwrap_err(),
            PiiStoreError::Crypto(_)
        ));

        let req_tag = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv,
            vec![put_email.tag],
            "Verify tag ciphertext swap tamper fails AEAD",
            60,
            "operator_inspection",
            "nonce_aad_tag_tamper_0002",
            now,
        );
        assert!(matches!(
            reopened.reveal_at(now, &req_tag).unwrap_err(),
            PiiStoreError::Crypto(_)
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn aad_tamper_on_disk_ttl_extension_fails_aead() {
        let dir = temp_store_dir("aad-ttl");
        let key = random_bytes_32();
        let now = 1_770_000_500u64;
        let conv = "conv_dddddddddddddddddddddddddddddddd";

        let mut store = PiiStore::init_with_master_key(&dir, key.clone(), Some("tenant-a")).unwrap();
        let (kp, pk_b64) = gen_ed25519_viewer();
        let viewer = store
            .register_viewer_at(
                now,
                "automagik|auditor",
                ViewerKeyAlg::Ed25519,
                &pk_b64,
                vec!["tenant-a".into()],
                vec![],
                60,
            )
            .unwrap();
        let put = store
            .put_at(now, "tenant-a", conv, "cpf", "529.982.247-25", 10)
            .unwrap();
        drop(store);

        // Tamper on disk: extend `expires_at_unix` far into the future so expired entry looks live.
        let mappings_path = dir.join(MAPPINGS_FILE);
        let mut db: MappingDatabase =
            serde_json::from_str(&fs::read_to_string(&mappings_path).unwrap()).unwrap();
        db.tenants
            .get_mut("tenant-a")
            .unwrap()
            .get_mut(conv)
            .unwrap()
            .get_mut(&put.tag)
            .unwrap()
            .expires_at_unix = now + 999_999;
        fs::write(&mappings_path, serde_json::to_vec_pretty(&db).unwrap()).unwrap();

        let mut reopened = PiiStore::open_with_master_key(&dir, key).unwrap();
        let req = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv,
            vec![put.tag],
            "Verify on-disk TTL extension tamper fails AEAD",
            60,
            "operator_inspection",
            "nonce_aad_ttl_tamper_0001",
            now + 100,
        );
        let err = reopened.reveal_at(now + 100, &req).unwrap_err();
        assert!(matches!(err, PiiStoreError::Crypto(_)), "got {err:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn collision_safety_never_overwrites_incumbent_and_extends_deterministically() {
        let dir = temp_store_dir("collision");
        let key = random_bytes_32();
        let now = 1_770_000_600u64;
        let conv = "conv_eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";

        let mut store = PiiStore::init_with_master_key(&dir, key, Some("tenant-a")).unwrap();
        let (kp, pk_b64) = gen_ed25519_viewer();
        let viewer = store
            .register_viewer_at(
                now,
                "automagik|auditor",
                ViewerKeyAlg::Ed25519,
                &pk_b64,
                vec!["tenant-a".into()],
                vec![],
                60,
            )
            .unwrap();

        // Compute the exact base tag that "529.982.247-25" will map to, and seed a live incumbent
        // with a DIFFERENT normalized plaintext into that exact base slot.
        let tenant_keys = store.unseal_tenant_keys("tenant-a").unwrap();
        let target_norm = normalize("cpf", "529.982.247-25");
        let (base_tag, _) = compute_base_tag_and_hex(&tenant_keys.pepper, "cpf", &target_norm);
        let incumbent_val = "987.654.321-00";
        let incumbent_mac =
            compute_value_mac_hex(&tenant_keys.pepper, "cpf", &normalize("cpf", incumbent_val));
        let incumbent_entry = seal_mapping_entry(
            &tenant_keys,
            "tenant-a",
            conv,
            &base_tag,
            "cpf",
            &[],
            false,
            now,
            now + 3600,
            incumbent_mac,
            incumbent_val,
        )
        .unwrap();
        store
            .mappings
            .tenants
            .entry("tenant-a".into())
            .or_default()
            .entry(conv.into())
            .or_default()
            .insert(base_tag.clone(), incumbent_entry);
        store.save_mappings().unwrap();

        // Now scrub text containing "529.982.247-25" -> MUST collide against incumbent, NOT overwrite!
        let guard: HashSet<String> = ["cpf"].into_iter().map(String::from).collect();
        let scrub = store
            .scrub_text_at(
                now,
                "tenant-a",
                conv,
                "Cliente CPF 529.982.247-25",
                &guard,
                &[],
                false,
                3600,
                None,
                false,
            )
            .unwrap();
        assert_eq!(scrub.collision_flags.len(), 1);
        let flag = &scrub.collision_flags[0];
        assert_eq!(flag.base_tag, base_tag);
        assert_ne!(flag.resolved_tag, base_tag);
        assert_eq!(flag.resolved_tag.len(), base_tag.len() + 2); // +2 hex chars

        // Second put of the same CPF resolves deterministically to the same extended tag!
        let repeat = store
            .put_at(now, "tenant-a", conv, "cpf", "52998224725", 3600)
            .unwrap();
        assert_eq!(repeat.tag, flag.resolved_tag);
        assert!(repeat.reused);

        // Reveal BOTH base_tag and resolved_tag: incumbent intact, newcomer distinct!
        let req = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv,
            vec![base_tag.clone(), flag.resolved_tag.clone()],
            "Collision safety verification for incumbent and extended tag",
            60,
            "operator_inspection",
            "nonce_collision_verify_0001",
            now,
        );
        let resp = store.reveal_at(now, &req).unwrap();
        assert_eq!(resp.spans.len(), 2);
        let by_tag: BTreeMap<String, String> = resp
            .spans
            .iter()
            .map(|s| (s.tag.clone(), s.value.clone()))
            .collect();
        assert_eq!(by_tag[&base_tag], incumbent_val);
        assert_eq!(by_tag[&flag.resolved_tag], "529.982.247-25");

        // Verify ledger contains CollisionFlag and ZERO plaintext PII
        let ledger_raw = fs::read_to_string(store.receipts_path()).unwrap();
        assert!(ledger_raw.contains(&flag.resolved_tag));
        assert!(!ledger_raw.contains("529.982.247-25"));
        assert!(!ledger_raw.contains(incumbent_val));
        assert!(store.audit_verify().valid);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ttl_expiry_returns_unmatched_and_purge_logs_signed_receipt() {
        let dir = temp_store_dir("ttl-purge");
        let key = random_bytes_32();
        let now = 1_770_000_700u64;
        let conv = "conv_ffffffffffffffffffffffffffffffff";

        let mut store = PiiStore::init_with_master_key(&dir, key, Some("tenant-a")).unwrap();
        let (kp, pk_b64) = gen_ed25519_viewer();
        let viewer = store
            .register_viewer_at(
                now,
                "automagik|auditor",
                ViewerKeyAlg::Ed25519,
                &pk_b64,
                vec!["tenant-a".into()],
                vec![],
                60,
            )
            .unwrap();

        let put = store
            .put_at(now, "tenant-a", conv, "cpf", "529.982.247-25", 30)
            .unwrap();

        // After TTL expiry (now + 30), reveal returns `unmatched` and ZERO spans!
        let req = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv,
            vec![put.tag.clone()],
            "Verify expired mapping never returns stale value",
            60,
            "operator_inspection",
            "nonce_expired_lookup_0001",
            now + 30,
        );
        let resp = store.reveal_at(now + 30, &req).unwrap();
        assert!(resp.spans.is_empty());
        assert_eq!(resp.unmatched_tags, vec![put.tag.clone()]);

        // Purge expired reclaims the entry and logs a signed `pii.purge` receipt
        let purge = store.purge_expired_at(now + 30, "tenant-a").unwrap();
        assert_eq!(purge.purged_count, 1);
        assert_eq!(purge.category_counts.get("cpf"), Some(&1));

        let audit = store.audit_verify();
        assert!(audit.valid, "audit failed: {:?}", audit.error);
        assert_eq!(audit.purge_events, 1);
        assert_eq!(audit.reveal_events, 1);
        assert_eq!(audit.pii_leak_findings, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn authorization_and_anti_replay_negative_checks() {
        let dir = temp_store_dir("authz-neg");
        let key = random_bytes_32();
        let now = 1_770_000_800u64;
        let conv = "conv_1234567890abcdef1234567890abcdef";

        let mut store = PiiStore::init_with_master_key(&dir, key, Some("tenant-a")).unwrap();
        store.provision_tenant("tenant-b").unwrap();

        let (kp, pk_b64) = gen_ed25519_viewer();
        let (wrong_kp, _) = gen_ed25519_viewer();
        let viewer = store
            .register_viewer_at(
                now,
                "automagik|scoped-viewer",
                ViewerKeyAlg::Ed25519,
                &pk_b64,
                vec!["tenant-a".into()],
                vec!["email".into()],
                90,
            )
            .unwrap();

        let put_cpf = store
            .put_at(now, "tenant-a", conv, "cpf", "529.982.247-25", 3600)
            .unwrap();
        let put_email = store
            .put_at(now, "tenant-a", conv, "email", "alice@example.org", 3600)
            .unwrap();

        // 1. Wrong viewer signature rejected -> writes `pii.reveal_denied`
        let bad_sig = make_signed_ed25519_request(
            &wrong_kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv,
            vec![put_email.tag.clone()],
            "Valid audit reason for wrong signature check",
            60,
            "operator_inspection",
            "nonce_neg_bad_sig_0001",
            now,
        );
        assert!(matches!(
            store.reveal_at(now, &bad_sig).unwrap_err(),
            PiiStoreError::InvalidSignature(_)
        ));

        // 2. Valid request succeeds once; replay of SAME nonce rejected with ReplayDetected!
        let valid_req = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv,
            vec![put_email.tag.clone()],
            "Valid audit reason for replay test case",
            60,
            "operator_inspection",
            "nonce_neg_replay_0002",
            now,
        );
        assert!(store.reveal_at(now, &valid_req).is_ok());
        assert!(matches!(
            store.reveal_at(now, &valid_req).unwrap_err(),
            PiiStoreError::ReplayDetected
        ));

        // 3. Expired (>60s past) and future (>60s ahead) timestamps rejected
        let past_req = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv,
            vec![put_email.tag.clone()],
            "Valid audit reason for clock skew past",
            60,
            "operator_inspection",
            "nonce_neg_past_0003",
            now - 61,
        );
        assert!(matches!(
            store.reveal_at(now, &past_req).unwrap_err(),
            PiiStoreError::ExpiredOrFutureRequest { .. }
        ));
        let future_req = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv,
            vec![put_email.tag.clone()],
            "Valid audit reason for clock skew future",
            60,
            "operator_inspection",
            "nonce_neg_future_0004",
            now + 61,
        );
        assert!(matches!(
            store.reveal_at(now, &future_req).unwrap_err(),
            PiiStoreError::ExpiredOrFutureRequest { .. }
        ));

        // 4. Unauthorized tenant rejected
        let bad_tenant = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-b",
            conv,
            vec![put_email.tag.clone()],
            "Valid audit reason for unauthorized tenant",
            60,
            "operator_inspection",
            "nonce_neg_tenant_0005",
            now,
        );
        assert!(matches!(
            store.reveal_at(now, &bad_tenant).unwrap_err(),
            PiiStoreError::TenantForbidden { .. }
        ));

        // 5. Unauthorized category rejected (viewer only allowed `email`, requests `cpf`)
        let bad_cat = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv,
            vec![put_cpf.tag.clone()],
            "Valid audit reason for unauthorized category",
            60,
            "operator_inspection",
            "nonce_neg_cat_0006",
            now,
        );
        assert!(matches!(
            store.reveal_at(now, &bad_cat).unwrap_err(),
            PiiStoreError::CategoryForbidden { .. }
        ));

        // 6. Wildcard tags ("*" and "[PII_*]") rejected
        for wc in ["*", "[PII_*]", "[PII_CPF_*]"] {
            let wc_req = make_signed_ed25519_request(
                &kp,
                &viewer.viewer_fingerprint,
                "tenant-a",
                conv,
                vec![wc.to_string()],
                "Valid audit reason for wildcard rejection",
                60,
                "operator_inspection",
                "nonce_neg_wildcard_0007",
                now,
            );
            assert!(matches!(
                store.reveal_at(now, &wc_req).unwrap_err(),
                PiiStoreError::InvalidTagScope(_)
            ));
        }

        // 7. Empty / too-short reason rejected; reason containing raw CPF or email rejected (PiiInReason)!
        let short_reason = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv,
            vec![put_email.tag.clone()],
            "short",
            60,
            "operator_inspection",
            "nonce_neg_short_0008",
            now,
        );
        assert!(matches!(
            store.reveal_at(now, &short_reason).unwrap_err(),
            PiiStoreError::InvalidReason(_)
        ));
        let pii_cpf_reason = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv,
            vec![put_email.tag.clone()],
            "Checking CPF 529.982.247-25 for customer dispute",
            60,
            "operator_inspection",
            "nonce_neg_piicpf_0009",
            now,
        );
        assert!(matches!(
            store.reveal_at(now, &pii_cpf_reason).unwrap_err(),
            PiiStoreError::PiiInReason { .. }
        ));
        let pii_email_reason = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv,
            vec![put_email.tag.clone()],
            "Checking email alice@example.org for dispute",
            60,
            "operator_inspection",
            "nonce_neg_piiemail_0010",
            now,
        );
        assert!(matches!(
            store.reveal_at(now, &pii_email_reason).unwrap_err(),
            PiiStoreError::PiiInReason { .. }
        ));

        // 8. TTL > viewer max_ttl (90) and TTL > platform hard cap (300) rejected
        for bad_ttl in [0, 91, 301] {
            let ttl_req = make_signed_ed25519_request(
                &kp,
                &viewer.viewer_fingerprint,
                "tenant-a",
                conv,
                vec![put_email.tag.clone()],
                "Valid audit reason for TTL ceiling check",
                bad_ttl,
                "operator_inspection",
                "nonce_neg_ttl_0011",
                now,
            );
            assert!(matches!(
                store.reveal_at(now, &ttl_req).unwrap_err(),
                PiiStoreError::InvalidTtl(_)
            ));
        }

        // Verify ALL denial receipts form a valid chain with ZERO leaked PII (even from PiiInReason attempts!)
        let audit = store.audit_verify();
        assert!(audit.valid, "audit failed: {:?}", audit.error);
        assert!(audit.denied_events >= 10);
        assert_eq!(audit.pii_leak_findings, 0);
        let raw_ledger = fs::read_to_string(store.receipts_path()).unwrap();
        assert!(!raw_ledger.contains("529.982.247-25"));
        assert!(!raw_ledger.contains("alice@example.org"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn blind_calibration_hard_veto_blocks_both_context_mode_and_blind_conversation() {
        let dir = temp_store_dir("blind-veto");
        let key = random_bytes_32();
        let now = 1_770_000_900u64;
        let conv_normal = "conv_00001111222233334444555566667777";
        let conv_blind = "conv_88889999aaaabbbbccccddddeeeeffff";

        let mut store = PiiStore::init_with_master_key(&dir, key, Some("tenant-a")).unwrap();
        let (kp, pk_b64) = gen_ed25519_viewer();
        let viewer = store
            .register_viewer_at(
                now,
                "automagik|senior-reviewer",
                ViewerKeyAlg::Ed25519,
                &pk_b64,
                vec!["tenant-a".into()],
                vec![],
                60,
            )
            .unwrap();

        let guard: HashSet<String> = ["cpf"].into_iter().map(String::from).collect();
        let normal_scrub = store
            .scrub_text_at(
                now,
                "tenant-a",
                conv_normal,
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                3600,
                None,
                false,
            )
            .unwrap();
        let blind_scrub = store
            .scrub_text_at(
                now,
                "tenant-a",
                conv_blind,
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                3600,
                None,
                true,
            )
            .unwrap();

        // 1. context_mode == "blind_calibration" hard-refused even on normal conversation
        let req1 = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv_normal,
            normal_scrub.tags.clone(),
            "Attempt reveal inside blind calibration queue",
            60,
            "blind_calibration",
            "nonce_blind_mode_0001",
            now,
        );
        assert!(matches!(
            store.reveal_at(now, &req1).unwrap_err(),
            PiiStoreError::BlindCalibrationForbidden
        ));

        // 2. Conversation marked blind=true at scrub time hard-refused even with normal context_mode
        let req2 = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv_blind,
            blind_scrub.tags.clone(),
            "Attempt reveal on conversation marked blind at scrub",
            60,
            "operator_inspection",
            "nonce_blind_conv_0002",
            now,
        );
        assert!(matches!(
            store.reveal_at(now, &req2).unwrap_err(),
            PiiStoreError::BlindCalibrationForbidden
        ));

        // 3. Conversation retroactively marked blind via `mark_conversation_blind` is also hard-refused
        store.mark_conversation_blind("tenant-a", conv_normal).unwrap();
        assert_eq!(store.store_dir(), dir.as_path());
        let req3 = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv_normal,
            normal_scrub.tags,
            "Attempt reveal after conversation marked blind",
            60,
            "operator_inspection",
            "nonce_blind_retro_0003",
            now,
        );
        assert!(matches!(
            store.reveal_at(now, &req3).unwrap_err(),
            PiiStoreError::BlindCalibrationForbidden
        ));

        assert!(store.audit_verify().valid);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fail_closed_audit_before_decrypt_aborts_when_ledger_unwritable_or_corrupt() {
        let dir = temp_store_dir("fail-closed-audit");
        let key = random_bytes_32();
        let now = 1_770_001_000u64;
        let conv = "conv_abababababababababababababababab";

        let mut store = PiiStore::init_with_master_key(&dir, key, Some("tenant-a")).unwrap();
        let (kp, pk_b64) = gen_ed25519_viewer();
        let viewer = store
            .register_viewer_at(
                now,
                "automagik|auditor",
                ViewerKeyAlg::Ed25519,
                &pk_b64,
                vec!["tenant-a".into()],
                vec![],
                60,
            )
            .unwrap();

        let put = store
            .put_at(now, "tenant-a", conv, "cpf", "529.982.247-25", 3600)
            .unwrap();

        // Case 1: Replace `pii_receipts.jsonl` with a directory -> unwritable even as root!
        let receipts_path = store.receipts_path().to_path_buf();
        let saved_receipts = fs::read_to_string(&receipts_path).unwrap();
        let _ = fs::remove_file(&receipts_path);
        fs::create_dir(&receipts_path).unwrap();

        let req1 = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv,
            vec![put.tag.clone()],
            "Valid signed request must fail closed when ledger unwritable",
            60,
            "operator_inspection",
            "nonce_unwritable_ledger_0001",
            now,
        );
        let err1 = store.reveal_at(now, &req1).unwrap_err();
        assert!(
            matches!(err1, PiiStoreError::AuditWriteFailed(_)),
            "expected AuditWriteFailed, got {err1:?}"
        );

        // Case 2: Existing ledger chain is corrupted -> MUST also fail closed before decrypt!
        fs::remove_dir(&receipts_path).unwrap();
        fs::write(&receipts_path, "{\"corrupted\":true}\n").unwrap();

        let req2 = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv,
            vec![put.tag],
            "Valid signed request must fail closed on corrupt ledger",
            60,
            "operator_inspection",
            "nonce_corrupt_ledger_0002",
            now,
        );
        let err2 = store.reveal_at(now, &req2).unwrap_err();
        assert!(
            matches!(err2, PiiStoreError::AuditWriteFailed(_)),
            "expected AuditWriteFailed on corrupt chain, got {err2:?}"
        );

        // Case 3 (Unix non-root): Read-only (0o400) valid ledger file MUST fail closed before decrypt!
        #[cfg(unix)]
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;
            fs::write(&receipts_path, &saved_receipts).unwrap();
            let guard: HashSet<String> = ["cpf"].into_iter().map(String::from).collect();
            let scrub = store
                .scrub_text_at(
                    now,
                    "tenant-a",
                    conv,
                    "CPF 529.982.247-25",
                    &guard,
                    &[],
                    false,
                    3600,
                    None,
                    false,
                )
                .unwrap();
            fs::set_permissions(&receipts_path, fs::Permissions::from_mode(0o400)).unwrap();
            let req3 = make_signed_ed25519_request(
                &kp,
                &viewer.viewer_fingerprint,
                "tenant-a",
                conv,
                scrub.tags,
                "Valid signed request must fail closed on read-only ledger",
                60,
                "operator_inspection",
                "nonce_readonly_ledger_0003",
                now,
            );
            let err3 = store.reveal_at(now, &req3).unwrap_err();
            let _ = fs::set_permissions(&receipts_path, fs::Permissions::from_mode(0o600));
            assert!(
                matches!(err3, PiiStoreError::AuditWriteFailed(_)),
                "expected AuditWriteFailed on read-only ledger, got {err3:?}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ledger_tamper_bit_flip_reorder_and_genesis_truncation_detected() {
        let dir = temp_store_dir("ledger-tamper");
        let key = random_bytes_32();
        let now = 1_770_001_100u64;
        let conv = "conv_cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

        let mut store = PiiStore::init_with_master_key(&dir, key, Some("tenant-a")).unwrap();
        let (kp, pk_b64) = gen_ed25519_viewer();
        let viewer = store
            .register_viewer_at(
                now,
                "automagik|auditor",
                ViewerKeyAlg::Ed25519,
                &pk_b64,
                vec!["tenant-a".into()],
                vec![],
                60,
            )
            .unwrap();

        let guard: HashSet<String> = ["cpf"].into_iter().map(String::from).collect();
        let scrub = store
            .scrub_text_at(
                now,
                "tenant-a",
                conv,
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                3600,
                None,
                false,
            )
            .unwrap();
        let req = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv,
            scrub.tags.clone(),
            "Ledger tamper detection baseline reveal reason",
            60,
            "operator_inspection",
            "nonce_tamper_baseline_0001",
            now,
        );
        store.reveal_at(now, &req).unwrap();

        let pk = store.signing_pks().ml_dsa_87_pk_b64.clone();
        let original = fs::read_to_string(store.receipts_path()).unwrap();
        let lines: Vec<&str> = original.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(audit_verify(store.receipts_path(), &pk).valid);

        // 1. Flip 1 char inside `reason`
        let flipped_path = dir.join("tampered_flip.jsonl");
        let flipped = original.replace("baseline", "baselinE");
        assert_ne!(flipped, original);
        fs::write(&flipped_path, flipped).unwrap();
        let rep1 = audit_verify(&flipped_path, &pk);
        assert!(!rep1.valid);

        // 2. Flip 1 char inside `tags`
        let tag_to_flip = &scrub.tags[0];
        let mut flipped_tag = tag_to_flip.clone();
        let bytes = unsafe { flipped_tag.as_bytes_mut() };
        let idx = bytes.len() - 2; // last hex char before ']'
        bytes[idx] = if bytes[idx] == b'A' { b'B' } else { b'A' };
        let flipped_tag_path = dir.join("tampered_tag.jsonl");
        fs::write(&flipped_tag_path, original.replacen(tag_to_flip, &flipped_tag, 1)).unwrap();
        let rep_tag = audit_verify(&flipped_tag_path, &pk);
        assert!(!rep_tag.valid);

        // 3. Reorder the 2 receipts
        let reordered_path = dir.join("tampered_reorder.jsonl");
        fs::write(&reordered_path, format!("{}\n{}\n", lines[1], lines[0])).unwrap();
        let rep2 = audit_verify(&reordered_path, &pk);
        assert!(!rep2.valid);

        // 4. Truncate genesis (keep only line 2)
        let truncated_path = dir.join("tampered_truncate.jsonl");
        fs::write(&truncated_path, format!("{}\n", lines[1])).unwrap();
        let rep3 = audit_verify(&truncated_path, &pk);
        assert!(!rep3.valid);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_verify_flags_raw_pii_canary_even_on_validly_signed_receipt() {
        let dir = temp_store_dir("canary-signed-pii");
        let key = random_bytes_32();
        let now = 1_770_001_150u64;
        let conv = "conv_13579bdf13579bdf13579bdf13579bdf";

        let store = PiiStore::init_with_master_key(&dir, key, Some("tenant-a")).unwrap();
        // 1. Pre-write defense refuses to append raw PII in a receipt via normal append_signed
        let prewrite_err = store
            .ledger
            .append_signed(
                &store.meta.signing_pks,
                &store.signing_sk,
                ReceiptDraft {
                    ts: now,
                    event_type: EVENT_REVEAL.to_string(),
                    tenant_id: "tenant-a".to_string(),
                    conversation_hmac: conv.to_string(),
                    policy_version: None,
                    viewer_automagik_sub: Some("automagik|canary-test".to_string()),
                    viewer_automagik_id_fingerprint: Some(
                        "aid1:0123456789abcdef0123456789abcdef".to_string(),
                    ),
                    viewer_key_alg: None,
                    viewer_public_key_b64: None,
                    allowed_tenants: Vec::new(),
                    allowed_categories: Vec::new(),
                    blind: None,
                    hwm_id: None,
                    category_counts: BTreeMap::new(),
                    tags: Vec::new(),
                    unmatched_tags: Vec::new(),
                    collision_flags: Vec::new(),
                    reason: Some("Leaked CPF 529.982.247-25 in signed receipt".to_string()),
                    reason_code: None,
                    reason_ticket: None,
                    reason_sha3_256: None,
                    ttl_secs: Some(60),
                    expires_at: Some(now + 60),
                    request_nonce: Some("nonce_canary_test_0001".to_string()),
                    denial_code: None,
                    purged_count: None,
                },
            )
            .unwrap_err();
        assert!(matches!(prewrite_err, PiiStoreError::InvalidInput(_)));

        // 2. Even if an attacker possessing the signing key writes a validly signed receipt with
        //    raw PII directly to disk, `audit_verify` MUST catch it via the canary scan!
        let reason = "Leaked CPF 529.982.247-25 in signed receipt";
        let canonical = canonical_pii_receipt_bytes(
            1,
            now,
            EVENT_REVEAL,
            "tenant-a",
            conv,
            None,
            Some("automagik|canary-test"),
            Some("aid1:0123456789abcdef0123456789abcdef"),
            None,
            None,
            &[],
            &[],
            None,
            None,
            &BTreeMap::new(),
            &[],
            &[],
            &[],
            Some(reason),
            None,
            None,
            None,
            Some(60),
            Some(now + 60),
            Some("nonce_canary_test_0001"),
            None,
            None,
            GENESIS_HASH,
        );
        let event_hash = sha3_512_hex(&canonical);
        let sig = sign_ml_dsa_87(
            &store.signing_sk.ml_dsa_87_sk,
            SigDomain::PiiReceipt,
            event_hash.as_bytes(),
        )
        .unwrap();
        let forged = PiiReceiptRecord {
            seq: 1,
            ts: now,
            event_type: EVENT_REVEAL.to_string(),
            tenant_id: "tenant-a".to_string(),
            conversation_hmac: conv.to_string(),
            policy_version: None,
            viewer_automagik_sub: Some("automagik|canary-test".to_string()),
            viewer_automagik_id_fingerprint: Some(
                "aid1:0123456789abcdef0123456789abcdef".to_string(),
            ),
            viewer_key_alg: None,
            viewer_public_key_b64: None,
            allowed_tenants: Vec::new(),
            allowed_categories: Vec::new(),
            blind: None,
            hwm_id: None,
            category_counts: BTreeMap::new(),
            tags: Vec::new(),
            unmatched_tags: Vec::new(),
            collision_flags: Vec::new(),
            reason: Some(reason.to_string()),
            reason_code: None,
            reason_ticket: None,
            reason_sha3_256: None,
            ttl_secs: Some(60),
            expires_at: Some(now + 60),
            request_nonce: Some("nonce_canary_test_0001".to_string()),
            denial_code: None,
            purged_count: None,
            prev_hash: GENESIS_HASH.to_string(),
            event_hash: event_hash.clone(),
            ml_dsa_87_sig_b64: sig,
        };
        append_private_line(store.receipts_path(), &forged).unwrap();
        let forged_head =
            sign_ledger_head(&store.signing_sk, 1, &event_hash, 0, 0, false, None).unwrap();
        write_json_private(&dir.join(HEAD_FILE), &forged_head).unwrap();

        let report = store.audit_verify();
        assert!(!report.valid);
        assert!(report.pii_leak_findings >= 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reason_length_counts_unicode_characters_consistently() {
        let dir = temp_store_dir("reason-unicode-chars");
        let key = random_bytes_32();
        let now = 1_770_002_000u64;
        let conv = "conv_a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0";

        let mut store = PiiStore::init_with_master_key(&dir, key, Some("tenant-a")).unwrap();
        let (kp, pk_b64) = gen_ed25519_viewer();
        let viewer = store
            .register_viewer_at(
                now,
                "automagik|unicode-reviewer",
                ViewerKeyAlg::Ed25519,
                &pk_b64,
                vec!["tenant-a".into()],
                vec![],
                60,
            )
            .unwrap();
        let guard: HashSet<String> = ["cpf"].into_iter().map(String::from).collect();
        let sum = store
            .scrub_text_at(
                now,
                "tenant-a",
                conv,
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                3600,
                None,
                false,
            )
            .unwrap();

        // 121 'é' characters = 242 UTF-8 bytes (>240 bytes) but 121 Unicode chars (<=240 chars): MUST PASS.
        let reason_121_unicode: String = "é".repeat(121);
        assert_eq!(reason_121_unicode.chars().count(), 121);
        assert!(reason_121_unicode.len() > MAX_REASON_LEN);
        let req_ok = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv,
            sum.tags.clone(),
            &reason_121_unicode,
            60,
            "operator_inspection",
            "nonce_unicode_ok_0001",
            now,
        );
        let resp = store.reveal_at(now, &req_ok).unwrap();
        assert_eq!(resp.spans.len(), 1);

        // 241 'é' characters (>240 Unicode chars): MUST FAIL.
        let reason_241_unicode: String = "é".repeat(241);
        let req_too_long = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv,
            sum.tags,
            &reason_241_unicode,
            60,
            "operator_inspection",
            "nonce_unicode_bad_0002",
            now,
        );
        assert!(matches!(
            store.reveal_at(now, &req_too_long).unwrap_err(),
            PiiStoreError::InvalidReason(_)
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scrub_rejects_raw_pii_in_policy_version_before_writing_disk() {
        let dir = temp_store_dir("policy-ver-pii");
        let key = random_bytes_32();
        let now = 1_770_002_100u64;
        let conv = "conv_b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1";

        let mut store = PiiStore::init_with_master_key(&dir, key, Some("tenant-a")).unwrap();
        let guard: HashSet<String> = ["cpf"].into_iter().map(String::from).collect();

        let err = store
            .scrub_text_at(
                now,
                "tenant-a",
                conv,
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                3600,
                Some("leaked.user@example.org"),
                false,
            )
            .unwrap_err();
        assert!(matches!(err, PiiStoreError::InvalidInput(_)));
        // Neither mappings nor receipts should have been mutated.
        assert!(store.mappings.tenants.is_empty());
        assert!(!store.receipts_path().exists());
        assert!(store.audit_verify().valid);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_nonces_file_fails_closed_on_reopen_and_cross_handle_replay_blocked() {
        let dir = temp_store_dir("nonces-lock-failclosed");
        let key = random_bytes_32();
        let now = 1_770_002_200u64;
        let conv = "conv_c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2";

        let mut store1 =
            PiiStore::init_with_master_key(&dir, key.clone(), Some("tenant-a")).unwrap();
        let (kp, pk_b64) = gen_ed25519_viewer();
        let viewer = store1
            .register_viewer_at(
                now,
                "automagik|concurrent-reviewer",
                ViewerKeyAlg::Ed25519,
                &pk_b64,
                vec!["tenant-a".into()],
                vec![],
                60,
            )
            .unwrap();
        let guard: HashSet<String> = ["cpf"].into_iter().map(String::from).collect();
        let sum = store1
            .scrub_text_at(
                now,
                "tenant-a",
                conv,
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                3600,
                None,
                false,
            )
            .unwrap();

        // Open a SECOND handle BEFORE store1 consumes the nonce (simulates concurrent process race).
        let mut store2 = PiiStore::open_with_master_key(&dir, key.clone()).unwrap();
        let req = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv,
            sum.tags,
            "Concurrent replay race test #2200",
            60,
            "operator_inspection",
            "nonce_concurrent_race_0001",
            now,
        );

        let resp1 = store1.reveal_at(now, &req).unwrap();
        assert_eq!(resp1.spans.len(), 1);

        // store2 MUST reload nonces under store.lock and reject the replay!
        let err2 = store2.reveal_at(now, &req).unwrap_err();
        assert_eq!(err2, PiiStoreError::ReplayDetected);
        assert!(store1.audit_verify().valid);

        // Deleting nonces.json MUST fail closed on reopen!
        fs::remove_file(dir.join(NONCES_FILE)).unwrap();
        let reopen_err = PiiStore::open_with_master_key(&dir, key).err().unwrap();
        assert!(matches!(reopen_err, PiiStoreError::Io(_)));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn overlapping_pii_detections_cover_full_extent_and_enforce_all_categories() {
        let dir = temp_store_dir("overlap-coverage");
        let key = random_bytes_32();
        let now = 1_770_002_300u64;
        let conv = "conv_d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3";

        let mut store = PiiStore::init_with_master_key(&dir, key, Some("tenant-a")).unwrap();
        let guard: HashSet<String> = ["email"].into_iter().map(String::from).collect();
        let custom = vec!["ola cli.user".to_string()];

        let sum = store
            .scrub_text_at(
                now,
                "tenant-a",
                conv,
                "Mensagem: ola cli.user@example.org fim",
                &guard,
                &custom,
                false,
                3600,
                None,
                false,
            )
            .unwrap();
        assert_eq!(sum.tag_count, 1);
        assert!(
            !sum.scrubbed_text.contains("@example.org"),
            "partial overlap leaked clear text: {}",
            sum.scrubbed_text
        );
        assert!(
            !sum.scrubbed_text.contains("cli.user"),
            "partial overlap leaked clear text: {}",
            sum.scrubbed_text
        );

        // Viewer with ONLY `custom` ACL MUST be denied (email is covered in the merged span).
        let (kp_custom, pk_custom) = gen_ed25519_viewer();
        let v_custom = store
            .register_viewer_at(
                now,
                "automagik|custom-only",
                ViewerKeyAlg::Ed25519,
                &pk_custom,
                vec!["tenant-a".into()],
                vec!["custom".into()],
                60,
            )
            .unwrap();
        let req_custom = make_signed_ed25519_request(
            &kp_custom,
            &v_custom.viewer_fingerprint,
            "tenant-a",
            conv,
            sum.tags.clone(),
            "Overlap ACL check custom only #1",
            60,
            "operator_inspection",
            "nonce_overlap_custom_0001",
            now,
        );
        assert!(matches!(
            store.reveal_at(now, &req_custom).unwrap_err(),
            PiiStoreError::CategoryForbidden { .. }
        ));

        // Viewer with ONLY `email` ACL MUST ALSO be denied (`custom` is covered too).
        let (kp_email, pk_email) = gen_ed25519_viewer();
        let v_email = store
            .register_viewer_at(
                now,
                "automagik|email-only",
                ViewerKeyAlg::Ed25519,
                &pk_email,
                vec!["tenant-a".into()],
                vec!["email".into()],
                60,
            )
            .unwrap();
        let req_email = make_signed_ed25519_request(
            &kp_email,
            &v_email.viewer_fingerprint,
            "tenant-a",
            conv,
            sum.tags.clone(),
            "Overlap ACL check email only #2",
            60,
            "operator_inspection",
            "nonce_overlap_email_0002",
            now,
        );
        assert!(matches!(
            store.reveal_at(now, &req_email).unwrap_err(),
            PiiStoreError::CategoryForbidden { .. }
        ));

        // Viewer with BOTH `custom` + `email` ACL succeeds and decrypts full merged span.
        let (kp_both, pk_both) = gen_ed25519_viewer();
        let v_both = store
            .register_viewer_at(
                now,
                "automagik|both-cats",
                ViewerKeyAlg::Ed25519,
                &pk_both,
                vec!["tenant-a".into()],
                vec!["custom".into(), "email".into()],
                60,
            )
            .unwrap();
        let req_both = make_signed_ed25519_request(
            &kp_both,
            &v_both.viewer_fingerprint,
            "tenant-a",
            conv,
            sum.tags.clone(),
            "Overlap ACL check both allowed #3",
            60,
            "operator_inspection",
            "nonce_overlap_both_0003",
            now,
        );
        let resp = store.reveal_at(now, &req_both).unwrap();
        assert_eq!(resp.spans[0].value, "ola cli.user@example.org");

        // Stripping `covered_categories` on disk MUST fail AEAD authentication!
        let mpath = dir.join(MAPPINGS_FILE);
        let mut db: MappingDatabase =
            serde_json::from_str(&fs::read_to_string(&mpath).unwrap()).unwrap();
        let entry = db
            .tenants
            .get_mut("tenant-a")
            .unwrap()
            .get_mut(conv)
            .unwrap()
            .get_mut(&sum.tags[0])
            .unwrap();
        assert!(!entry.covered_categories.is_empty());
        entry.covered_categories.clear();
        fs::write(&mpath, serde_json::to_vec_pretty(&db).unwrap()).unwrap();

        let req_tamper = make_signed_ed25519_request(
            &kp_both,
            &v_both.viewer_fingerprint,
            "tenant-a",
            conv,
            sum.tags,
            "Verify covered_categories AAD tamper #4",
            60,
            "operator_inspection",
            "nonce_overlap_tamper_0004",
            now,
        );
        assert!(matches!(
            store.reveal_at(now, &req_tamper).unwrap_err(),
            PiiStoreError::Crypto(_)
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reveal_rechecks_mapping_expiry_after_audit_wait() {
        let dir = temp_store_dir("post-audit-expiry");
        let key = random_bytes_32();
        let t_scrub = 1_770_002_400u64;
        let conv = "conv_e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4";

        let mut store = PiiStore::init_with_master_key(&dir, key, Some("tenant-a")).unwrap();
        let (kp, pk_b64) = gen_ed25519_viewer();
        let viewer = store
            .register_viewer_at(
                t_scrub,
                "automagik|clock-reviewer",
                ViewerKeyAlg::Ed25519,
                &pk_b64,
                vec!["tenant-a".into()],
                vec![],
                60,
            )
            .unwrap();
        let guard: HashSet<String> = ["cpf"].into_iter().map(String::from).collect();
        // Mapping TTL = 10s -> expires at t_scrub + 10.
        let sum = store
            .scrub_text_at(
                t_scrub,
                "tenant-a",
                conv,
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                10,
                None,
                false,
            )
            .unwrap();

        // First clock tick is t_scrub + 9 (1s left); second tick (after fsync) is t_scrub + 11 (expired!).
        let req = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv,
            sum.tags,
            "Clock skew boundary expiry check #2400",
            60,
            "operator_inspection",
            "nonce_clock_expiry_0001",
            t_scrub + 9,
        );
        let mut ticks = [t_scrub + 9, t_scrub + 11].into_iter();
        let err = store
            .reveal_with_clock(|| ticks.next().unwrap_or(t_scrub + 11), &req)
            .unwrap_err();
        assert!(matches!(
            err,
            PiiStoreError::MappingExpiredBeforeDecrypt { .. }
        ));
        let audit = store.audit_verify();
        assert!(audit.valid, "audit error: {:?}", audit.error);
        assert_eq!(audit.denied_events, 1);
        assert_eq!(audit.aborted_reveal_events, 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn failed_purge_preserves_mappings_for_exact_retry_and_detects_truncation_and_newline() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_store_dir("purge-recover-and-tail");
        let key = random_bytes_32();
        let now = 1_770_002_500u64;
        let conv = "conv_f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5";

        let mut store = PiiStore::init_with_master_key(&dir, key, Some("tenant-a")).unwrap();
        let guard: HashSet<String> = ["cpf", "email"].into_iter().map(String::from).collect();
        store
            .scrub_text_at(
                now,
                "tenant-a",
                conv,
                "CPF 529.982.247-25 email retry@example.org",
                &guard,
                &[],
                false,
                30,
                None,
                false,
            )
            .unwrap();

        // 1. Force a permission-independent ledger failure by moving pii_receipts.jsonl aside and
        //    placing a directory at its path -> purge MUST fail closed in `reload_state_under_lock`
        //    (before touching `mappings.json`), preserving mappings for exact retry once restored!
        let rpath = store.receipts_path().to_path_buf();
        let rpath_bak = dir.join("pii_receipts.jsonl.bak");
        fs::rename(&rpath, &rpath_bak).unwrap();
        fs::create_dir(&rpath).unwrap();
        let purge_err = store.purge_expired_at(now + 60, "tenant-a").unwrap_err();
        assert!(matches!(purge_err, PiiStoreError::AuditWriteFailed(_)));

        // Restore original ledger -> retry MUST delete and record exact original 2 deletions!
        fs::remove_dir(&rpath).unwrap();
        fs::rename(&rpath_bak, &rpath).unwrap();
        let report = store.purge_expired_at(now + 60, "tenant-a").unwrap();
        assert_eq!(report.purged_count, 2);
        assert!(!dir.join(PURGE_INTENT_FILE).exists());

        // 2. Tail truncation detection: remove last line from pii_receipts.jsonl -> audit_verify FAILS!
        let full_ledger = fs::read_to_string(&rpath).unwrap();
        let lines: Vec<&str> = full_ledger.lines().collect();
        assert_eq!(lines.len(), 2);
        fs::write(&rpath, format!("{}\n", lines[0])).unwrap();
        let trunc_report = store.audit_verify();
        assert!(!trunc_report.valid);
        assert!(
            trunc_report
                .error
                .as_deref()
                .unwrap_or("")
                .contains("truncated")
        );

        // 3. Missing trailing newline on final row -> next append MUST fail closed!
        fs::write(&rpath, full_ledger.trim_end_matches('\n')).unwrap();
        let nl_err = store.purge_expired_at(now + 120, "tenant-a").unwrap_err();
        assert!(matches!(nl_err, PiiStoreError::AuditWriteFailed(_)));
        // Clean up the pending purge intent created for now+120 before restoring full ledger
        let _ = fs::remove_file(dir.join(PURGE_INTENT_FILE));

        // Restore full ledger with newline -> valid again, and out-of-band expected_head works.
        fs::write(&rpath, &full_ledger).unwrap();
        let ok_rep = store.audit_verify();
        assert!(ok_rep.valid && ok_rep.head_anchor_verified);
        let bad_oob = audit_verify_with_expected_head(
            &rpath,
            &store.meta.signing_pks.ml_dsa_87_pk_b64,
            Some((99, &ok_rep.head_hash)),
        );
        assert!(!bad_oob.valid);

        // 4. Existing external key directory preserves its permissions (0755 -> stays 0755),
        //    AND attempting to generate over an existing key file MUST fail without overwriting it.
        let shared_dir = temp_store_dir("shared-key-dir");
        fs::set_permissions(&shared_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let ext_key = shared_dir.join("master.key");
        let first_key = generate_and_write_master_key_file(&ext_key).unwrap();
        let dir_mode = fs::metadata(&shared_dir).unwrap().permissions().mode() & 0o777;
        let key_mode = fs::metadata(&ext_key).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o755, "existing external dir mode must be preserved");
        assert_eq!(key_mode, 0o600, "master key file itself must be 0600");
        let overwrite_err = generate_and_write_master_key_file(&ext_key).err().unwrap();
        assert!(matches!(overwrite_err, PiiStoreError::Io(_)));
        assert_eq!(*read_master_key_file(&ext_key).unwrap(), *first_key);

        let _ = fs::remove_dir_all(&shared_dir);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_head_fails_append_and_pending_head_recovers_interrupted_commit() {
        let dir = temp_store_dir("pending-head-recovery");
        let key = random_bytes_32();
        let now = 1_770_002_600u64;
        let conv = "conv_11112222333344445555666677778888";

        let mut store = PiiStore::init_with_master_key(&dir, key, Some("tenant-a")).unwrap();
        let guard: HashSet<String> = ["cpf"].into_iter().map(String::from).collect();
        let head_path = dir.join(HEAD_FILE);
        let pending_path = dir.join(HEAD_PENDING_FILE);

        // Save genesis head anchor before first scrub
        let genesis_head_raw = fs::read_to_string(&head_path).unwrap();

        let sum1 = store
            .scrub_text_at(
                now,
                "tenant-a",
                conv,
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                3600,
                None,
                false,
            )
            .unwrap();
        assert_eq!(sum1.receipt_seq, 1);
        assert!(!pending_path.exists());
        let seq1_head_raw = fs::read_to_string(&head_path).unwrap();

        // 1. Missing ledger.head.json on initialized store MUST fail closed on append!
        fs::remove_file(&head_path).unwrap();
        let miss_err = store
            .scrub_text_at(
                now + 1,
                "tenant-a",
                conv,
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                3600,
                None,
                false,
            )
            .unwrap_err();
        assert!(matches!(miss_err, PiiStoreError::AuditWriteFailed(_)));

        // 2. Simulate crash between receipt #1 fsync and head promotion:
        //    ledger.head.json still has genesis (seq=0), ledger.head.pending.json has seq=1.
        fs::write(&head_path, &genesis_head_raw).unwrap();
        fs::write(&pending_path, &seq1_head_raw).unwrap();
        assert!(store.audit_verify().valid);

        // Next scrub MUST recover pending head -> promote to seq=1 -> append seq=2 cleanly!
        let sum2 = store
            .scrub_text_at(
                now + 2,
                "tenant-a",
                conv,
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                3600,
                None,
                false,
            )
            .unwrap();
        assert_eq!(sum2.receipt_seq, 2);
        assert!(!pending_path.exists());
        let final_audit = store.audit_verify();
        assert!(final_audit.valid && final_audit.entries == 2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn subspan_category_retained_and_incumbent_plaintext_preserved_on_category_expansion() {
        let dir = temp_store_dir("subspan-and-incumbent-case");
        let key = random_bytes_32();
        let now = 1_770_002_700u64;
        let conv = "conv_99998888777766665555444433332222";

        let mut store = PiiStore::init_with_master_key(&dir, key, Some("tenant-a")).unwrap();
        let (kp_email, pk_email) = gen_ed25519_viewer();
        let v_email = store
            .register_viewer_at(
                now,
                "automagik|email-only-sub",
                ViewerKeyAlg::Ed25519,
                &pk_email,
                vec!["tenant-a".into()],
                vec!["email".into()],
                60,
            )
            .unwrap();
        let (kp_all, pk_all) = gen_ed25519_viewer();
        let v_all = store
            .register_viewer_at(
                now,
                "automagik|all-cats-sub",
                ViewerKeyAlg::Ed25519,
                &pk_all,
                vec!["tenant-a".into()],
                vec![],
                60,
            )
            .unwrap();

        // 1. Email containing a Brazilian phone number in its local part:
        //    email-only viewer MUST be denied because phone sub-span is covered!
        let guard_ep: HashSet<String> = ["email", "phone"].into_iter().map(String::from).collect();
        let sum_ep = store
            .scrub_text_at(
                now,
                "tenant-a",
                conv,
                "Contato 11987654321@example.org",
                &guard_ep,
                &[],
                false,
                3600,
                None,
                false,
            )
            .unwrap();
        assert_eq!(sum_ep.tag_count, 1);
        let req_email_denied = make_signed_ed25519_request(
            &kp_email,
            &v_email.viewer_fingerprint,
            "tenant-a",
            conv,
            sum_ep.tags.clone(),
            "Subspan phone inside email ACL check #1",
            60,
            "operator_inspection",
            "nonce_subspan_denied_0001",
            now,
        );
        assert!(matches!(
            store.reveal_at(now, &req_email_denied).unwrap_err(),
            PiiStoreError::CategoryForbidden { .. }
        ));

        // 2. Incumbent plaintext spelling preserved when expanding covered_categories:
        //    First scrub stores uppercase `ALICE@EXAMPLE.ORG`; second scrub has lowercase
        //    `alice@example.org` with overlapping custom literal -> tag reused, category expanded,
        //    and reveal MUST still return original `ALICE@EXAMPLE.ORG`!
        let guard_e: HashSet<String> = ["email"].into_iter().map(String::from).collect();
        let sum_upper = store
            .scrub_text_at(
                now + 1,
                "tenant-a",
                conv,
                "Email ALICE@EXAMPLE.ORG",
                &guard_e,
                &[],
                false,
                3600,
                None,
                false,
            )
            .unwrap();
        let sum_lower_custom = store
            .scrub_text_at(
                now + 2,
                "tenant-a",
                conv,
                "Email alice@example.org",
                &guard_e,
                &["alice".to_string()],
                false,
                3600,
                None,
                false,
            )
            .unwrap();
        assert_eq!(sum_upper.tags, sum_lower_custom.tags);
        // Verify email-only viewer is NOW denied because `custom` was added to `covered_categories`!
        let req_email_after_expand = make_signed_ed25519_request(
            &kp_email,
            &v_email.viewer_fingerprint,
            "tenant-a",
            conv,
            sum_upper.tags.clone(),
            "Verify expanded custom category blocks email-only #2a",
            60,
            "operator_inspection",
            "nonce_expand_blocks_email_0002a",
            now + 2,
        );
        assert!(matches!(
            store.reveal_at(now + 2, &req_email_after_expand).unwrap_err(),
            PiiStoreError::CategoryForbidden { .. }
        ));

        let req_all = make_signed_ed25519_request(
            &kp_all,
            &v_all.viewer_fingerprint,
            "tenant-a",
            conv,
            sum_upper.tags,
            "Verify incumbent spelling preserved #2",
            60,
            "operator_inspection",
            "nonce_incumbent_case_0002",
            now + 2,
        );
        let resp = store.reveal_at(now + 2, &req_all).unwrap();
        assert_eq!(resp.spans[0].value, "ALICE@EXAMPLE.ORG");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn key_placement_guard_refuses_paths_inside_store_dir() {
        let base = temp_store_dir("key-placement-guard");
        let store_dir = base.join("pii-store");
        fs::create_dir_all(&store_dir).unwrap();

        // Direct, nested, and lexical-traversal paths inside store_dir MUST be rejected.
        for bad in [
            store_dir.join("store.key"),
            store_dir.join("nested").join("master.key"),
            store_dir.join("nested").join("..").join("store.key"),
        ] {
            assert!(
                matches!(
                    ensure_key_file_outside_store_dir(&store_dir, &bad),
                    Err(PiiStoreError::InvalidMasterKey(_))
                ),
                "expected rejection for {}",
                bad.display()
            );
        }

        // External sibling path MUST be accepted.
        let good = base.join("external-custody").join("master.key");
        assert!(ensure_key_file_outside_store_dir(&store_dir, &good).is_ok());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link_path = base.join("sneaky.key");
            symlink(store_dir.join("store.key"), &link_path).unwrap();
            assert!(matches!(
                ensure_key_file_outside_store_dir(&store_dir, &link_path),
                Err(PiiStoreError::InvalidMasterKey(_))
            ));

            // Simulate symlinked root ancestor (like macOS `/var -> /private/var`) combined with
            // non-existent `nested/../store.key` traversal.
            let dir_link = base.join("var_alias");
            symlink(&base, &dir_link).unwrap();
            let aliased_traversal = dir_link
                .join("pii-store")
                .join("nested")
                .join("..")
                .join("store.key");
            assert!(matches!(
                ensure_key_file_outside_store_dir(&store_dir, &aliased_traversal),
                Err(PiiStoreError::InvalidMasterKey(_))
            ));

            // Dangling symlink pointing into store_dir MUST also be rejected.
            let dangling_dir = base.join("dangling_store_sub");
            symlink(store_dir.join("nonexistent_sub"), &dangling_dir).unwrap();
            assert!(matches!(
                ensure_key_file_outside_store_dir(&store_dir, &dangling_dir.join("master.key")),
                Err(PiiStoreError::InvalidMasterKey(_))
            ));
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn governance_audit_receipts_revoke_and_state_mac_tamper_detection() {
        let dir = temp_store_dir("governance-p1-2");
        let key = random_bytes_32();
        let now = 1_770_003_000u64;
        let conv = "conv_abababababababababababababababab";

        let mut store =
            PiiStore::init_with_master_key(&dir, key.clone(), Some("tenant-a")).unwrap();
        let (kp, pk_b64) = gen_ed25519_viewer();

        // P3-1: Library API rejects blank entries in allowed_categories instead of failing open.
        assert!(matches!(
            store
                .register_viewer_at(
                    now,
                    "automagik|blank-cat",
                    ViewerKeyAlg::Ed25519,
                    &pk_b64,
                    vec!["tenant-a".into()],
                    vec!["".into()],
                    60,
                )
                .unwrap_err(),
            PiiStoreError::InvalidInput(_)
        ));

        let viewer = store
            .register_viewer_at(
                now,
                "automagik|gov-reviewer",
                ViewerKeyAlg::Ed25519,
                &pk_b64,
                vec!["tenant-a".into()],
                vec!["cpf".into()],
                60,
            )
            .unwrap();

        let guard: HashSet<String> = ["cpf"].into_iter().map(String::from).collect();
        let sum = store
            .scrub_text_at(
                now + 1,
                "tenant-a",
                conv,
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                3600,
                None,
                false,
            )
            .unwrap();

        // Revoke viewer -> writes `pii.viewer_revoke` receipt & blocks subsequent reveals.
        let revoke = store
            .revoke_viewer_at(now + 2, &viewer.viewer_fingerprint)
            .unwrap();
        assert_eq!(revoke.viewer_fingerprint, viewer.viewer_fingerprint);

        let req = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv,
            sum.tags,
            "Attempt reveal after revocation #3000",
            60,
            "operator_inspection",
            "nonce_after_revoke_0001",
            now + 3,
        );
        assert!(matches!(
            store.reveal_at(now + 3, &req).unwrap_err(),
            PiiStoreError::ViewerNotFound(_)
        ));

        let audit = store.audit_verify();
        assert!(audit.valid, "audit error: {:?}", audit.error);
        assert_eq!(audit.viewer_register_events, 1);
        assert_eq!(audit.viewer_revoke_events, 1);

        // 1. Tampering `reviewers.json` on disk (forging a viewer without master_key) fails MAC!
        let rev_path = dir.join(REVIEWERS_FILE);
        let orig_rev = fs::read_to_string(&rev_path).unwrap();
        let mut forged_reg: ReviewerRegistry = serde_json::from_str(&orig_rev).unwrap();
        forged_reg
            .viewers
            .insert(viewer.viewer_fingerprint.clone(), viewer.clone());
        fs::write(&rev_path, serde_json::to_vec_pretty(&forged_reg).unwrap()).unwrap();
        assert!(matches!(
            PiiStore::open_with_master_key(&dir, key.clone()).err().unwrap(),
            PiiStoreError::Crypto(_)
        ));
        fs::write(&rev_path, &orig_rev).unwrap();

        // 2. Tampering `blind_conversations` in `mappings.json` (stripping a blind conv) fails MAC!
        let blind_conv = "conv_cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
        let blind_sum = store
            .scrub_text_at(
                now + 4,
                "tenant-a",
                blind_conv,
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                3600,
                None,
                true,
            )
            .unwrap();
        let map_path = dir.join(MAPPINGS_FILE);
        let orig_map = fs::read_to_string(&map_path).unwrap();
        let mut forged_db: MappingDatabase = serde_json::from_str(&orig_map).unwrap();
        // Verify per-entry `blind` flag was recorded on the StoredMapping itself!
        assert!(
            forged_db.tenants["tenant-a"][blind_conv][&blind_sum.tags[0]].blind,
            "blind flag must be bound to mapping entry"
        );
        forged_db.blind_conversations.clear();
        fs::write(&map_path, serde_json::to_vec_pretty(&forged_db).unwrap()).unwrap();
        assert!(matches!(
            PiiStore::open_with_master_key(&dir, key.clone()).err().unwrap(),
            PiiStoreError::Crypto(_)
        ));
        fs::write(&map_path, &orig_map).unwrap();

        // 3. Tampering `nonces.json` on disk (erasing consumed nonces) fails MAC!
        let nonces_path = dir.join(NONCES_FILE);
        let orig_nonces = fs::read_to_string(&nonces_path).unwrap();
        let mut forged_nonces: ConsumedNonces = serde_json::from_str(&orig_nonces).unwrap();
        forged_nonces.nonces.insert("injected_nonce_0001".into(), now);
        fs::write(
            &nonces_path,
            serde_json::to_vec_pretty(&forged_nonces).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            PiiStore::open_with_master_key(&dir, key).err().unwrap(),
            PiiStoreError::Crypto(_)
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resumed_purge_never_deletes_live_mapping_recreated_after_intent() {
        let dir = temp_store_dir("p2-3-purge-resume-live");
        let key = random_bytes_32();
        let t0 = 1_770_004_000u64;
        let conv = "conv_efefefefefefefefefefefefefefefef";

        let mut store = PiiStore::init_with_master_key(&dir, key, Some("tenant-a")).unwrap();
        let (kp, pk_b64) = gen_ed25519_viewer();
        let viewer = store
            .register_viewer_at(
                t0,
                "automagik|purge-reviewer",
                ViewerKeyAlg::Ed25519,
                &pk_b64,
                vec!["tenant-a".into()],
                vec![],
                60,
            )
            .unwrap();
        let guard: HashSet<String> = ["cpf"].into_iter().map(String::from).collect();

        // Case A: Purge writes intent (mappings_deleted=false), crashes BEFORE deleting mappings,
        //         then scrub recreates a fresh LIVE mapping at the exact same (conv, tag) slot!
        let old_scrub = store
            .scrub_text_at(
                t0,
                "tenant-a",
                conv,
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                10,
                None,
                false,
            )
            .unwrap();
        let tag = old_scrub.tags[0].clone();

        // Simulate crash immediately after staging `purge.intent.json` at t0 + 20 (before delete).
        let intent_path = dir.join(PURGE_INTENT_FILE);
        let mut staged = PurgeIntent {
            tenant_id: "tenant-a".to_string(),
            ts: t0 + 20,
            targets: vec![(conv.to_string(), tag.clone())],
            target_details: vec![PurgeTargetDetail {
                conv_hmac: conv.to_string(),
                key: tag.clone(),
                category: "cpf".to_string(),
                tag: tag.clone(),
            }],
            category_counts: BTreeMap::from([("cpf".to_string(), 1)]),
            purged_tags: vec![tag.clone()],
            mappings_deleted: false,
            mac_hex: String::new(),
        };
        store.save_purge_intent(&intent_path, &mut staged).unwrap();

        // New scrub at t0 + 30 overwrites the expired slot with a fresh LIVE mapping (TTL=3600s).
        let live_scrub = store
            .scrub_text_at(
                t0 + 30,
                "tenant-a",
                conv,
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                3600,
                None,
                false,
            )
            .unwrap();
        assert_eq!(live_scrub.tags[0], tag);

        // Resumed purge MUST NOT delete the fresh live mapping and MUST report 0 purged!
        let rep_a = store.purge_expired_at(t0 + 40, "tenant-a").unwrap();
        assert_eq!(rep_a.purged_count, 0);
        assert!(!intent_path.exists());

        // Reveal MUST still succeed for the live mapping!
        let req_a = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv,
            vec![tag.clone()],
            "Verify live mapping survived resumed purge #4000",
            60,
            "operator_inspection",
            "nonce_purge_live_a_0001",
            t0 + 45,
        );
        let rev_a = store.reveal_at(t0 + 45, &req_a).unwrap();
        assert_eq!(rev_a.spans.len(), 1);
        assert_eq!(rev_a.spans[0].value, "529.982.247-25");

        // Case B: Previous purge ALREADY committed deletion (mappings_deleted=true) and failed on
        //         unwritable ledger; a new scrub recreated the slot live before retry.
        //         Retry MUST preserve the new live mapping AND record the original 1 deletion!
        let mut staged_done = PurgeIntent {
            tenant_id: "tenant-a".to_string(),
            ts: t0 + 50,
            targets: vec![(conv.to_string(), tag.clone())],
            target_details: vec![PurgeTargetDetail {
                conv_hmac: conv.to_string(),
                key: tag.clone(),
                category: "cpf".to_string(),
                tag: tag.clone(),
            }],
            category_counts: BTreeMap::from([("cpf".to_string(), 1)]),
            purged_tags: vec![tag.clone()],
            mappings_deleted: true,
            mac_hex: String::new(),
        };
        store.save_purge_intent(&intent_path, &mut staged_done).unwrap();

        let rep_b = store.purge_expired_at(t0 + 55, "tenant-a").unwrap();
        assert_eq!(rep_b.purged_count, 1);
        assert!(!intent_path.exists());

        let req_b = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv,
            vec![tag],
            "Verify live mapping survived post-delete resume #4001",
            60,
            "operator_inspection",
            "nonce_purge_live_b_0002",
            t0 + 56,
        );
        let rev_b = store.reveal_at(t0 + 56, &req_b).unwrap();
        assert_eq!(rev_b.spans.len(), 1);
        assert_eq!(rev_b.spans[0].value, "529.982.247-25");
        assert!(store.audit_verify().valid);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn unix_store_files_and_directory_enforce_0600_and_0700_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_store_dir("unix-perms");
        let ext_key_dir = temp_store_dir("unix-perms-key");
        let key_path = ext_key_dir.join("master.key");
        let key = generate_and_write_master_key_file(&key_path).unwrap();
        let now = 1_770_001_300u64;
        let conv = "conv_2468ace02468ace02468ace02468ace0";

        let mut store = PiiStore::init_with_master_key(&dir, key, Some("tenant-a")).unwrap();
        let guard: HashSet<String> = ["cpf"].into_iter().map(String::from).collect();
        store
            .scrub_text_at(
                now,
                "tenant-a",
                conv,
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                3600,
                None,
                false,
            )
            .unwrap();

        let dir_mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "store dir must be 0700, got {dir_mode:o}");
        let key_mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(key_mode, 0o600, "master key file must be 0600, got {key_mode:o}");

        for fname in [
            META_FILE,
            MAPPINGS_FILE,
            REVIEWERS_FILE,
            NONCES_FILE,
            RECEIPTS_FILE,
            HEAD_FILE,
            LOCK_FILE,
        ] {
            let mode = fs::metadata(dir.join(fname))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{fname} must be 0600, got {mode:o}");
        }

        let _ = fs::remove_dir_all(&ext_key_dir);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn zero_plaintext_pii_anywhere_on_disk_after_scrub() {
        let dir = temp_store_dir("zero-disk-pii");
        let key = random_bytes_32();
        let now = 1_770_001_200u64;
        let conv = "conv_0123456789abcdef0123456789abcdef";

        let mut store = PiiStore::init_with_master_key(&dir, key, Some("tenant-a")).unwrap();
        let guard: HashSet<String> = ["person_name", "cpf", "email"]
            .into_iter()
            .map(String::from)
            .collect();
        let summary = store
            .scrub_text_at(
                now,
                "tenant-a",
                conv,
                "João Silva CPF 529.982.247-25 email joao@example.com",
                &guard,
                &[],
                true,
                3600,
                Some("v1"),
                false,
            )
            .unwrap();
        assert_eq!(summary.tag_count, 3);

        for fname in [MAPPINGS_FILE, META_FILE, RECEIPTS_FILE, REVIEWERS_FILE, NONCES_FILE] {
            let bytes = fs::read(dir.join(fname)).unwrap();
            let content = String::from_utf8_lossy(&bytes);
            for forbidden in [
                "João Silva",
                "529.982.247-25",
                "52998224725",
                "joao@example.com",
            ] {
                assert!(
                    !content.contains(forbidden),
                    "FORBIDDEN plaintext PII `{forbidden}` found in {fname}!"
                );
            }
        }

        let audit = store.audit_verify();
        assert!(audit.valid, "audit error: {:?}", audit.error);
        assert_eq!(audit.pii_leak_findings, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn p2_1_unauthenticated_and_stale_callers_never_write_ledger_or_probe_blind() {
        let dir = temp_store_dir("p2-1-auth-before-denial");
        let key = random_bytes_32();
        let now = 1_770_005_000u64;
        let conv_blind = "conv_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        let mut store = PiiStore::init_with_master_key(&dir, key, Some("tenant-a")).unwrap();
        let (kp, pk_b64) = gen_ed25519_viewer();
        let (wrong_kp, _) = gen_ed25519_viewer();
        let viewer = store
            .register_viewer_at(
                now,
                "automagik|real-viewer-p21",
                ViewerKeyAlg::Ed25519,
                &pk_b64,
                vec!["tenant-a".into()],
                vec![],
                60,
            )
            .unwrap();

        let guard: HashSet<String> = ["cpf"].into_iter().map(String::from).collect();
        let scrub = store
            .scrub_text_at(
                now,
                "tenant-a",
                conv_blind,
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                3600,
                None,
                true,
            )
            .unwrap();

        let baseline = store.audit_verify();
        assert!(baseline.valid);
        let baseline_entries = baseline.entries;
        assert_eq!(baseline.denied_events, 0);

        // 1. Unknown viewer targeting blind conversation -> ViewerNotFound (NOT BlindCalibrationForbidden),
        //    ZERO ledger entries written!
        let unknown_req = make_signed_ed25519_request(
            &wrong_kp,
            "aid1:00000000000000000000000000000000",
            "tenant-a",
            conv_blind,
            scrub.tags.clone(),
            "INCIDENT:INC-1001 probing blind status",
            60,
            "blind_calibration",
            "nonce_p21_unknown_0001",
            now,
        );
        assert!(matches!(
            store.reveal_at(now, &unknown_req).unwrap_err(),
            PiiStoreError::ViewerNotFound(_)
        ));
        assert_eq!(store.audit_verify().entries, baseline_entries);

        // 2. Real viewer fingerprint + wrong key targeting blind conversation & wrong tenant ->
        //    InvalidSignature (NOT BlindCalibrationForbidden or TenantForbidden), ZERO ledger writes!
        let forged_req = make_signed_ed25519_request(
            &wrong_kp,
            &viewer.viewer_fingerprint,
            "tenant-other",
            conv_blind,
            vec!["*".into()],
            "short",
            999,
            "blind_calibration",
            "nonce_p21_forged_0002",
            now,
        );
        assert!(matches!(
            store.reveal_at(now, &forged_req).unwrap_err(),
            PiiStoreError::InvalidSignature(_)
        ));
        assert_eq!(store.audit_verify().entries, baseline_entries);

        // 3. Stale (>60s) legitimately signed request -> ExpiredOrFutureRequest, ZERO ledger writes!
        let stale_req = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv_blind,
            scrub.tags.clone(),
            "INCIDENT:INC-1002 stale replay attempt",
            60,
            "operator_inspection",
            "nonce_p21_stale_0003",
            now - 120,
        );
        assert!(matches!(
            store.reveal_at(now, &stale_req).unwrap_err(),
            PiiStoreError::ExpiredOrFutureRequest { .. }
        ));
        assert_eq!(store.audit_verify().entries, baseline_entries);

        // 4. Authenticated, in-window request from real viewer violating tenant ACL ->
        //    TenantForbidden AND exactly 1 properly attributed denial receipt written.
        let auth_bad_tenant = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-other",
            conv_blind,
            scrub.tags,
            "INCIDENT:INC-1003 checking policy",
            60,
            "operator_inspection",
            "nonce_p21_auth_tenant_0004",
            now,
        );
        assert!(matches!(
            store.reveal_at(now, &auth_bad_tenant).unwrap_err(),
            PiiStoreError::BlindCalibrationForbidden | PiiStoreError::TenantForbidden { .. }
        ));
        let after = store.audit_verify();
        assert!(after.valid);
        assert_eq!(after.entries, baseline_entries + 1);
        assert_eq!(after.denied_events, 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn p2_2_reason_never_persisted_verbatim_and_heuristic_names_blocked() {
        let dir = temp_store_dir("p2-2-reason-hashed");
        let key = random_bytes_32();
        let now = 1_770_005_100u64;
        let conv = "conv_cccccccccccccccccccccccccccccccc";

        let mut store = PiiStore::init_with_master_key(&dir, key, Some("tenant-a")).unwrap();
        let (kp, pk_b64) = gen_ed25519_viewer();
        let viewer = store
            .register_viewer_at(
                now,
                "automagik|reviewer-p22",
                ViewerKeyAlg::Ed25519,
                &pk_b64,
                vec!["tenant-a".into()],
                vec![],
                60,
            )
            .unwrap();
        let put = store
            .put_at(now, "tenant-a", conv, "cpf", "529.982.247-25", 3600)
            .unwrap();

        // 1. Free-text reason containing a person name is rejected up-front by heuristic name scan.
        let name_reason_req = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv,
            vec![put.tag.clone()],
            "Cliente Maria Souza pediu verificacao de contrato",
            60,
            "operator_inspection",
            "nonce_p22_name_0001",
            now,
        );
        assert!(matches!(
            store.reveal_at(now, &name_reason_req).unwrap_err(),
            PiiStoreError::PiiInReason { .. }
        ));

        // 2. Clean structured reason succeeds; ledger records ONLY reason_code, reason_ticket,
        //    and reason_sha3_256 — NEVER the raw free-text string!
        let clean_reason = "INCIDENT:INC-4021 verifying escalated production alert";
        let ok_req = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv,
            vec![put.tag],
            clean_reason,
            60,
            "operator_inspection",
            "nonce_p22_clean_0002",
            now,
        );
        store.reveal_at(now, &ok_req).unwrap();

        let raw_ledger = fs::read_to_string(store.receipts_path()).unwrap();
        assert!(!raw_ledger.contains("Maria Souza"));
        assert!(!raw_ledger.contains("verifying escalated production alert"));
        assert!(!raw_ledger.contains("\"reason\":"));
        assert!(raw_ledger.contains("\"reason_code\":\"INCIDENT\""));
        assert!(raw_ledger.contains("\"reason_ticket\":\"INC-4021\""));
        assert!(raw_ledger.contains("\"reason_sha3_256\":\""));

        let audit = store.audit_verify();
        assert!(audit.valid, "audit error: {:?}", audit.error);
        assert_eq!(audit.pii_leak_findings, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn p2_4_verify_signing_pks_hash_enforces_constant_time_pin() {
        let dir = temp_store_dir("p2-4-pks-hash-pin");
        let key = random_bytes_32();
        let store = PiiStore::init_with_master_key(&dir, key, Some("tenant-a")).unwrap();
        let hash = store.signing_pks().canonical_hash_hex();
        assert!(verify_signing_pks_hash(store.meta(), &hash).is_ok());
        assert!(verify_signing_pks_hash(store.meta(), &hash.to_uppercase()).is_ok());
        assert!(verify_signing_pks_hash(store.meta(), "").is_err());
        assert!(verify_signing_pks_hash(store.meta(), &"0".repeat(64)).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r1_state_mac_freshness_blocks_rollback_of_validly_maced_reviewers_and_blind_set() {
        let dir = temp_store_dir("r1-mac-freshness");
        let key = random_bytes_32();
        let now = 1_770_006_000u64;
        let conv_blind = "conv_dddddddddddddddddddddddddddddddd";

        let mut store = PiiStore::init_with_master_key(&dir, key.clone(), Some("tenant-a")).unwrap();
        let (kp, pk_b64) = gen_ed25519_viewer();
        let viewer = store
            .register_viewer_at(
                now,
                "automagik|reviewer-r1",
                ViewerKeyAlg::Ed25519,
                &pk_b64,
                vec!["tenant-a".into()],
                vec![],
                60,
            )
            .unwrap();

        // Snapshot validly-MACed `reviewers.json` BEFORE revoking viewer (gen=1).
        let reviewers_path = dir.join(REVIEWERS_FILE);
        let pre_revoke_reviewers = fs::read(&reviewers_path).unwrap();

        // Revoke viewer -> advances signed `ledger.head.json` reviewers_gen to 2.
        store
            .revoke_viewer_at(now + 1, &viewer.viewer_fingerprint)
            .unwrap();
        let post_revoke_reviewers = fs::read(&reviewers_path).unwrap();

        // Advance ledger with a subsequent non-governance scrub so tail receipt is `pii.scrub`
        // (not `pii.viewer_revoke`), proving rollback of validly-MACed `reviewers.json` is NEVER
        // laundered and fails closed with `Crypto`!
        let guard: HashSet<String> = ["cpf"].into_iter().map(String::from).collect();
        store
            .scrub_text_at(
                now + 1,
                "tenant-a",
                "conv_11111111111111111111111111111111",
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                3600,
                None,
                false,
            )
            .unwrap();

        // Attacker (T-write) restores the older validly-MACed `reviewers.json` to undo revoke!
        fs::write(&reviewers_path, &pre_revoke_reviewers).unwrap();
        let reopen_err = PiiStore::open_with_master_key(&dir, key.clone())
            .err()
            .expect("rollback of validly-MACed reviewers.json MUST fail closed");
        assert!(matches!(reopen_err, PiiStoreError::Crypto(_)));

        let reveal_req = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv_blind,
            vec!["[PII_CPF_0123456789AB]".into()],
            "Rollback attempt after revoke #6001",
            60,
            "operator_inspection",
            "nonce_r1_rollback_0001",
            now + 2,
        );
        assert!(matches!(
            store.reveal_at(now + 2, &reveal_req).unwrap_err(),
            PiiStoreError::Crypto(_)
        ));

        // Restore valid gen=2 `reviewers.json`; store opens cleanly again.
        fs::write(&reviewers_path, &post_revoke_reviewers).unwrap();
        let mut store2 = PiiStore::open_with_master_key(&dir, key.clone()).unwrap();

        // Snapshot validly-MACed `mappings.json` BEFORE a blind scrub (blind_gen=0).
        let mappings_path = dir.join(MAPPINGS_FILE);
        let pre_blind_mappings = fs::read(&mappings_path).unwrap();

        store2
            .scrub_text_at(
                now + 3,
                "tenant-a",
                conv_blind,
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                3600,
                None,
                true,
            )
            .unwrap();
        // Follow up with a non-blind scrub so tail receipt is non-blind `pii.scrub`.
        store2
            .scrub_text_at(
                now + 3,
                "tenant-a",
                "conv_11111111111111111111111111111111",
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                3600,
                None,
                false,
            )
            .unwrap();
        let post_blind_mappings = fs::read(&mappings_path).unwrap();

        // Attacker restores older validly-MACed `mappings.json` (blind_gen=0) -> MUST fail closed!
        fs::write(&mappings_path, &pre_blind_mappings).unwrap();
        let blind_rollback_err = PiiStore::open_with_master_key(&dir, key.clone())
            .err()
            .expect("rollback of validly-MACed blind set MUST fail closed");
        assert!(matches!(blind_rollback_err, PiiStoreError::Crypto(_)));

        // Restore valid blind_gen=1 `mappings.json`; audit & reopen succeed.
        fs::write(&mappings_path, &post_blind_mappings).unwrap();
        let store3 = PiiStore::open_with_master_key(&dir, key).unwrap();
        assert!(store3.audit_verify().valid);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r1_bis_pending_anchor_swap_cannot_revive_revoked_viewer_or_unblind() {
        let dir = temp_store_dir("r1-bis-pending-swap");
        let key = random_bytes_32();
        let now = 1_770_006_200u64;
        let conv = "conv_ffffffffffffffffffffffffffffffff";
        let conv_blind = "conv_12121212121212121212121212121212";

        let mut store = PiiStore::init_with_master_key(&dir, key.clone(), Some("tenant-a")).unwrap();
        let (kp, pk_b64) = gen_ed25519_viewer();
        let viewer = store
            .register_viewer_at(
                now,
                "automagik|reviewer-r1bis",
                ViewerKeyAlg::Ed25519,
                &pk_b64,
                vec!["tenant-a".into()],
                vec![],
                60,
            )
            .unwrap();

        let guard: HashSet<String> = ["cpf"].into_iter().map(String::from).collect();
        let scrub = store
            .scrub_text_at(
                now + 1,
                "tenant-a",
                conv,
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                3600,
                None,
                false,
            )
            .unwrap();
        let tag = scrub.tags[0].clone();

        // Snapshot committed head (seq=N, rev_gen=1) and validly-MACed `reviewers.json` (gen=1)
        // immediately BEFORE revoking the viewer.
        let head_path = dir.join(HEAD_FILE);
        let pending_path = dir.join(HEAD_PENDING_FILE);
        let reviewers_path = dir.join(REVIEWERS_FILE);
        let pre_revoke_head = fs::read(&head_path).unwrap();
        let pre_revoke_reviewers = fs::read(&reviewers_path).unwrap();

        // Revoke viewer -> tail receipt is now seq=N+1, `ledger.head.json` is (seq=N+1, rev_gen=2).
        store
            .revoke_viewer_at(now + 2, &viewer.viewer_fingerprint)
            .unwrap();
        let post_revoke_head = fs::read(&head_path).unwrap();
        let post_revoke_reviewers = fs::read(&reviewers_path).unwrap();

        // Exact R1-bis 3-file-write attack (T-write without keys, also matches crash between
        // revoke receipt fsync and head promotion):
        //   1. Copy post-revoke head (N+1, gen 2) into `ledger.head.pending.json`
        //   2. Restore pre-revoke head (N, gen 1) into `ledger.head.json`
        //   3. Restore pre-revoke `reviewers.json` (gen 1)
        fs::write(&pending_path, &post_revoke_head).unwrap();
        fs::write(&head_path, &pre_revoke_head).unwrap();
        fs::write(&reviewers_path, &pre_revoke_reviewers).unwrap();

        // Reveal MUST fail closed with ZERO plaintext and ZERO reveal receipt appended!
        // With R3a deterministic roll-forward recovery, promoting pending (seq=N+1, gen=2)
        // replays the signed `pii.viewer_revoke` tail receipt, permanently re-removing the
        // revoked viewer and persisting gen=2 `reviewers.json` before Phase-2 re-check returns
        // `ViewerNotFound` (zero plaintext, zero reveal receipt, revoked viewer stays revoked!).
        let reveal_req = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv,
            vec![tag],
            "INCIDENT:INC-6200 pending anchor swap attempt",
            60,
            "operator_inspection",
            "nonce_r1bis_revoke_swap_0001",
            now + 3,
        );
        let err = store
            .reveal_at(now + 3, &reveal_req)
            .expect_err("R1-bis pending-anchor swap MUST NOT reveal plaintext to revoked viewer");
        assert!(matches!(
            err,
            PiiStoreError::ViewerNotFound(_) | PiiStoreError::Crypto(_)
        ));

        // Re-open sees the rolled-forward gen=2 state with the revoked viewer STILL absent!
        let store_reopened = PiiStore::open_with_master_key(&dir, key.clone()).unwrap();
        assert!(
            !store_reopened
                .reviewers
                .viewers
                .contains_key(&viewer.viewer_fingerprint),
            "revoked viewer MUST remain revoked after pending-anchor recovery"
        );
        assert_eq!(store_reopened.reviewers.generation, 2);

        // Verify zero reveal receipt was written and restore valid gen=2 reviewers.json.
        let audit_after = store.audit_verify();
        assert!(audit_after.valid, "audit error: {:?}", audit_after.error);
        assert_eq!(audit_after.reveal_events, 0);
        fs::write(&reviewers_path, &post_revoke_reviewers).unwrap();
        let mut store2 = PiiStore::open_with_master_key(&dir, key.clone()).unwrap();

        // Mirror R1-bis attack on `blind_conversations` in `mappings.json`:
        let mappings_path = dir.join(MAPPINGS_FILE);
        let pre_blind_head = fs::read(&head_path).unwrap();
        let pre_blind_mappings = fs::read(&mappings_path).unwrap();

        store2
            .scrub_text_at(
                now + 4,
                "tenant-a",
                conv_blind,
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                3600,
                None,
                true,
            )
            .unwrap();
        let post_blind_head = fs::read(&head_path).unwrap();
        let post_blind_mappings = fs::read(&mappings_path).unwrap();

        fs::write(&pending_path, &post_blind_head).unwrap();
        fs::write(&head_path, &pre_blind_head).unwrap();
        fs::write(&mappings_path, &pre_blind_mappings).unwrap();

        // Re-open promotes pending (blind_gen=1) and deterministically rolls forward the signed
        // blind `pii.scrub` tail receipt so `conv_blind` REMAINS permanently blind!
        let store_blind_healed = PiiStore::open_with_master_key(&dir, key.clone()).unwrap();
        assert_eq!(store_blind_healed.mappings.blind_generation, 1);
        assert!(
            store_blind_healed.mappings.is_blind("tenant-a", conv_blind),
            "R1-bis pending-anchor swap MUST NEVER unblind a blind conversation"
        );

        fs::write(&mappings_path, &post_blind_mappings).unwrap();
        let store3 = PiiStore::open_with_master_key(&dir, key).unwrap();
        assert!(store3.audit_verify().valid);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r2_crash_between_save_mappings_and_intent_flip_preserves_purge_count() {
        let dir = temp_store_dir("r2-purge-crash-count");
        let key = random_bytes_32();
        let t0 = 1_770_006_100u64;
        let conv = "conv_eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";

        let mut store = PiiStore::init_with_master_key(&dir, key, Some("tenant-a")).unwrap();
        let guard: HashSet<String> = ["cpf"].into_iter().map(String::from).collect();
        let sum = store
            .scrub_text_at(
                t0,
                "tenant-a",
                conv,
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                10,
                None,
                false,
            )
            .unwrap();
        let tag = sum.tags[0].clone();

        // Simulate a crash AFTER `save_mappings()` deleted the expired entry and BEFORE
        // `purge.intent.json` was flipped to `mappings_deleted = true`.
        let intent_path = dir.join(PURGE_INTENT_FILE);
        let mut staged = PurgeIntent {
            tenant_id: "tenant-a".to_string(),
            ts: t0 + 20,
            targets: vec![(conv.to_string(), tag.clone())],
            target_details: vec![PurgeTargetDetail {
                conv_hmac: conv.to_string(),
                key: tag.clone(),
                category: "cpf".to_string(),
                tag: tag.clone(),
            }],
            category_counts: BTreeMap::from([("cpf".to_string(), 1)]),
            purged_tags: vec![tag],
            mappings_deleted: false,
            mac_hex: String::new(),
        };
        store.save_purge_intent(&intent_path, &mut staged).unwrap();
        store.mappings.tenants.clear();
        store.save_mappings().unwrap();

        let rep = store.purge_expired_at(t0 + 25, "tenant-a").unwrap();
        assert_eq!(rep.purged_count, 1);
        assert_eq!(rep.category_counts.get("cpf"), Some(&1));
        assert!(!intent_path.exists());
        assert!(store.audit_verify().valid);

        let _ = fs::remove_dir_all(&dir);
    }

    /// The file system settles case only for paths that exist; for others this comparison has to.
    #[test]
    fn path_containment_ignores_case_only_where_the_system_does() {
        let ignores_case = cfg!(any(target_os = "macos", target_os = "windows"));
        let dir = Path::new("/not-there/pii-store");
        assert!(path_is_within(Path::new("/not-there/pii-store/k.key"), dir));
        assert_eq!(path_is_within(Path::new("/not-there/PII-STORE/k.key"), dir), ignores_case);
        assert!(!path_is_within(Path::new("/not-there/PII-STORE-2/k.key"), dir));
    }

    #[test]
    fn r4_r5_r6_key_placement_refuses_hardlinks_store_symlinks_and_out_and_back_in() {
        let base = temp_store_dir("r4-r5-r6-placement");
        let store_dir = base.join("pii-store");
        let outside = base.join("outside");
        fs::create_dir_all(&store_dir).unwrap();
        fs::create_dir_all(&outside).unwrap();

        // R5: out-and-back-in traversal via non-existent intermediate directory MUST be refused.
        let out_and_back = outside.join("missing").join("..").join("..").join("pii-store").join("k.key");
        assert!(
            matches!(
                ensure_key_file_outside_store_dir(&store_dir, &out_and_back),
                Err(PiiStoreError::InvalidMasterKey(_))
            ),
            "expected out-and-back-in traversal to be refused"
        );
        let store_bounce = store_dir.join("..").join("pii-store").join("k.key");
        assert!(matches!(
            ensure_key_file_outside_store_dir(&store_dir, &store_bounce),
            Err(PiiStoreError::InvalidMasterKey(_))
        ));

        // R5: verify case-only containment check directly on case-insensitive platforms.
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        {
            let upper_key = base.join("PII-STORE").join("master.key");
            assert!(matches!(
                ensure_key_file_outside_store_dir(&store_dir, &upper_key),
                Err(PiiStoreError::InvalidMasterKey(_))
            ));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            // R4: hard-linked key file (nlink > 1) MUST be refused.
            let ext_key = outside.join("master.key");
            generate_and_write_master_key_file(&ext_key).unwrap();
            assert!(ensure_key_file_outside_store_dir(&store_dir, &ext_key).is_ok());
            let store_hardlink = store_dir.join("alias.key");
            fs::hard_link(&ext_key, &store_hardlink).unwrap();
            assert!(
                matches!(
                    ensure_key_file_outside_store_dir(&store_dir, &ext_key),
                    Err(PiiStoreError::InvalidMasterKey(_))
                ),
                "hard-linked key file (nlink > 1) MUST be refused"
            );
            let _ = fs::remove_file(&store_hardlink);
            assert!(ensure_key_file_outside_store_dir(&store_dir, &ext_key).is_ok());

            // R6: live symlinked store_dir AND dangling-symlink store_dir MUST be refused.
            let store_symlink = base.join("store-link");
            symlink(&outside, &store_symlink).unwrap();
            assert!(matches!(
                ensure_key_file_outside_store_dir(&store_symlink, &ext_key),
                Err(PiiStoreError::InvalidMasterKey(_))
            ));

            let dangling_store = base.join("dangling-store-link");
            symlink(base.join("nonexistent-target"), &dangling_store).unwrap();
            assert!(matches!(
                ensure_key_file_outside_store_dir(&dangling_store, &ext_key),
                Err(PiiStoreError::InvalidMasterKey(_))
            ));
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn option_a_high_water_mark_blocks_coherent_snapshot_rollback_and_supports_rebaseline() {
        let base = temp_store_dir("option-a-hwm-coherent-rollback");
        let store_dir = base.join("store");
        let hwm_dir = base.join("hwm-outside");
        let hwm_path = hwm_dir.join("reveal.hwm.json");
        let key = random_bytes_32();
        let now = 1_770_007_000u64;
        let conv = "conv_34343434343434343434343434343434";

        let mut store = PiiStore::init_with_master_key(&store_dir, key.clone(), Some("tenant-a")).unwrap();
        // HWM placed inside store_dir MUST be refused!
        assert!(matches!(
            store.init_high_water_mark(&store_dir.join("reveal.hwm.json")),
            Err(PiiStoreError::InvalidMasterKey(_))
        ));
        store.init_high_water_mark(&hwm_path).unwrap();

        let (kp, pk_b64) = gen_ed25519_viewer();
        let viewer = store
            .register_viewer_at(
                now,
                "automagik|reviewer-opt-a",
                ViewerKeyAlg::Ed25519,
                &pk_b64,
                vec!["tenant-a".into()],
                vec![],
                60,
            )
            .unwrap();
        let guard: HashSet<String> = ["cpf"].into_iter().map(String::from).collect();
        let scrub = store
            .scrub_text_at(
                now + 1,
                "tenant-a",
                conv,
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                3600,
                None,
                false,
            )
            .unwrap();
        let tag = scrub.tags[0].clone();

        // Snapshot ENTIRE coherent store state (head + receipts + reviewers + mappings + stale HWM)
        // BEFORE revoke.
        let snap_head = fs::read(store_dir.join(HEAD_FILE)).unwrap();
        let snap_receipts = fs::read(store_dir.join(RECEIPTS_FILE)).unwrap();
        let snap_reviewers = fs::read(store_dir.join(REVIEWERS_FILE)).unwrap();
        let snap_mappings = fs::read(store_dir.join(MAPPINGS_FILE)).unwrap();
        let snap_nonces = fs::read(store_dir.join(NONCES_FILE)).unwrap();
        let snap_hwm = fs::read(&hwm_path).unwrap();

        // Revoke viewer — out-of-store HWM MUST advance automatically under LOCK_EX with ZERO manual sync!
        store
            .revoke_viewer_at(now + 2, &viewer.viewer_fingerprint)
            .unwrap();
        let hwm_after_revoke = store.read_verified_hwm(&hwm_path).unwrap();
        assert_eq!(hwm_after_revoke.reviewers_gen, 2);

        // Coherent snapshot rollback attack (T-write without key, NO pending file):
        // Restore old head + truncate receipts back to old seq + restore old reviewers/mappings/nonces!
        fs::write(store_dir.join(HEAD_FILE), &snap_head).unwrap();
        fs::write(store_dir.join(RECEIPTS_FILE), &snap_receipts).unwrap();
        fs::write(store_dir.join(REVIEWERS_FILE), &snap_reviewers).unwrap();
        fs::write(store_dir.join(MAPPINGS_FILE), &snap_mappings).unwrap();
        fs::write(store_dir.join(NONCES_FILE), &snap_nonces).unwrap();

        // Store local check alone would see coherent pre-revoke state, BUT out-of-store HWM
        // MUST refuse service with RollbackDetected and release ZERO plaintext!
        let req = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv,
            vec![tag.clone()],
            "INCIDENT:INC-7001 coherent rollback test",
            60,
            "operator_inspection",
            "nonce_opta_rollback_0001",
            now + 3,
        );
        let rb_err = store
            .reveal_with_clock_and_hwm(|| now + 3, &req, &hwm_path)
            .expect_err("coherent snapshot rollback MUST be refused by out-of-store HWM");
        assert!(matches!(rb_err, PiiStoreError::RollbackDetected(_)));

        // B1b: Plain handle without HWM MUST be refused on an HWM-bound store!
        let mut unbound_handle = PiiStore::open_with_master_key(&store_dir, key.clone()).unwrap();
        let (_, other_pk) = gen_ed25519_viewer();
        assert!(matches!(
            unbound_handle.register_viewer_at(
                now + 3,
                "automagik|fork-viewer",
                ViewerKeyAlg::Ed25519,
                &other_pk,
                vec!["tenant-a".into()],
                vec![],
                60,
            ),
            Err(PiiStoreError::RollbackDetected(_))
        ));

        // History-fork bypass test: roll back to seq=2 (before reveal/revoke at seq=3) AND let
        // a secondary stale HWM advance the forked ledger to seq=4 (cur_seq > real hwm.seq)!
        // Out-of-store HWM ancestor verification against the real `hwm_path` MUST detect the fork
        // at seq=3, refuse service, release ZERO plaintext, and leave `hwm_path` intact!
        let fork_hwm_path = hwm_dir.join("stale-fork.hwm.json");
        fs::write(&fork_hwm_path, &snap_hwm).unwrap();
        let mut store_fork =
            PiiStore::open_with_master_key_and_hwm(&store_dir, key.clone(), &fork_hwm_path)
                .unwrap();
        let hwm_before_fork = fs::read(&hwm_path).unwrap();
        // Register a 2nd viewer on the fork to match rev_gen=2 while scrubbing past seq=3!
        store_fork
            .register_viewer_at(
                now + 3,
                "automagik|fork-viewer",
                ViewerKeyAlg::Ed25519,
                &other_pk,
                vec!["tenant-a".into()],
                vec![],
                60,
            )
            .unwrap();
        store_fork
            .scrub_text_at(
                now + 3,
                "tenant-a",
                conv,
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                3600,
                None,
                false,
            )
            .unwrap();
        // Now forked ledger has seq=4 > hwm.seq=3 AND rev_gen=2 == hwm.reviewers_gen=2,
        // but seq=3's event_hash does NOT match hwm.head_hash!
        let fork_err = store_fork
            .reveal_with_clock_and_hwm(|| now + 3, &req, &hwm_path)
            .expect_err("history fork advancing past hwm.seq MUST be refused by ancestor check");
        assert!(matches!(fork_err, PiiStoreError::RollbackDetected(_)));
        assert_eq!(
            fs::read(&hwm_path).unwrap(),
            hwm_before_fork,
            "HWM file MUST NOT be overwritten on a forked ledger"
        );

        // Legitimate operator backup-restore re-baseline writes a signed `pii.hwm_rebaseline`
        // receipt and allows service to resume cleanly.
        let rebased = store_fork
            .rebaseline_high_water_mark_at(
                now + 4,
                &hwm_path,
                "OPS_SUPPORT:OPS-9001 verified backup restore",
            )
            .unwrap();
        assert!(rebased.seq >= 5);

        // Verify ALL `deny_reveal` branches advance HWM immediately (e.g., TenantForbidden).
        let bad_tenant_req = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-other",
            conv,
            vec![tag],
            "INCIDENT:INC-7002 tenant denied hwm check",
            60,
            "operator_inspection",
            "nonce_opta_bad_tenant_0002",
            now + 5,
        );
        assert!(matches!(
            store_fork
                .reveal_with_clock_and_hwm(|| now + 5, &bad_tenant_req, &hwm_path)
                .unwrap_err(),
            PiiStoreError::TenantForbidden { .. }
        ));
        let hwm_after_deny = store_fork.read_verified_hwm(&hwm_path).unwrap();
        assert_eq!(hwm_after_deny.seq, rebased.seq + 1);

        let audit = store_fork.audit_verify();
        assert!(audit.valid, "audit error: {:?}", audit.error);
        assert_eq!(audit.hwm_rebaseline_events, 1);
        let raw_ledger = fs::read_to_string(store_fork.receipts_path()).unwrap();
        assert!(!raw_ledger.contains("verified backup restore"));
        assert!(raw_ledger.contains("\"reason_ticket\":\"OPS-9001\""));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn endpoint_e1_e2_e3_disabled_default_opaque_401_rate_limit_and_single_replay_receipt() {
        let base = temp_store_dir("endpoint-e1-e2-e3");
        let store_dir = base.join("store");
        let hwm_path = base.join("hwm-outside").join("reveal.hwm.json");
        let key = random_bytes_32();
        let now = 1_770_007_500u64;
        let conv = "conv_56565656565656565656565656565656";

        let mut store = PiiStore::init_with_master_key(&store_dir, key.clone(), Some("tenant-a")).unwrap();
        let (kp, pk_b64) = gen_ed25519_viewer();
        let (wrong_kp, _) = gen_ed25519_viewer();
        let viewer = store
            .register_viewer_at(
                now,
                "automagik|reviewer-e123",
                ViewerKeyAlg::Ed25519,
                &pk_b64,
                vec!["tenant-a".into()],
                vec![],
                60,
            )
            .unwrap();
        let guard: HashSet<String> = ["cpf"].into_iter().map(String::from).collect();
        let scrub = store
            .scrub_text_at(
                now + 1,
                "tenant-a",
                conv,
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                3600,
                None,
                false,
            )
            .unwrap();
        let tag = scrub.tags[0].clone();
        store.init_high_water_mark(&hwm_path).unwrap();

        // 0. Default RevealEndpointConfig keeps POST /api/pii/reveal strictly OFF!
        let default_cfg = RevealEndpointConfig::default();
        assert!(!default_cfg.enabled);
        let mut disabled_svc =
            PiiRevealService::new(store, hwm_path.clone(), default_cfg).unwrap();
        let off_resp = disabled_svc.handle_http_reveal_at(now + 2, "127.0.0.1", "{}");
        assert_eq!(off_resp.status, 503);
        assert!(off_resp.body_json.contains("reveal_endpoint_disabled"));
        assert!(off_resp.headers.iter().any(|(k, v)| *k == "Cache-Control" && v.contains("no-store")));

        // 1. E1: When enabled, ALL pre-auth failures collapse into ONE identical opaque 401!
        let store2 = PiiStore::open_with_master_key(&store_dir, key).unwrap();
        let mut svc = PiiRevealService::new(
            store2,
            hwm_path,
            RevealEndpointConfig {
                enabled: true,
                rate_limit_max_requests: 8,
                rate_limit_window_secs: 60,
                max_tracked_clients: 64,
            },
        )
        .unwrap();

        let bad_json = svc.handle_http_reveal_at(now + 2, "client-e1", "{not json");
        let unknown_fp = serde_json::to_string(&make_signed_ed25519_request(
            &wrong_kp,
            "aid1:00000000000000000000000000000000",
            "tenant-a",
            conv,
            vec![tag.clone()],
            "INCIDENT:INC-7501 unknown viewer",
            60,
            "operator_inspection",
            "nonce_e1_unknown_0001",
            now + 2,
        ))
        .unwrap();
        let bad_sig = serde_json::to_string(&make_signed_ed25519_request(
            &wrong_kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv,
            vec![tag.clone()],
            "INCIDENT:INC-7502 wrong sig",
            60,
            "operator_inspection",
            "nonce_e1_badsig_0002",
            now + 2,
        ))
        .unwrap();
        let stale_req = serde_json::to_string(&make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv,
            vec![tag.clone()],
            "INCIDENT:INC-7503 stale request",
            60,
            "operator_inspection",
            "nonce_e1_stale_0003",
            now - 120,
        ))
        .unwrap();

        let r_unknown = svc.handle_http_reveal_at(now + 2, "client-e1", &unknown_fp);
        let r_badsig = svc.handle_http_reveal_at(now + 2, "client-e1", &bad_sig);
        let r_stale = svc.handle_http_reveal_at(now + 2, "client-e1", &stale_req);
        assert_eq!(bad_json.status, 401);
        assert_eq!(bad_json, r_unknown);
        assert_eq!(bad_json, r_badsig);
        assert_eq!(bad_json, r_stale);
        assert_eq!(svc.store().audit_verify().denied_events, 0);

        // 2. E3: Valid reveal succeeds (200); replaying the SAME signed request 5x emits
        //    EXACTLY ONE `REPLAY_DETECTED` denial receipt (not 5!).
        let valid_body = serde_json::to_string(&make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv,
            vec![tag],
            "INCIDENT:INC-7504 valid reveal",
            60,
            "operator_inspection",
            "nonce_e3_replay_0001",
            now + 3,
        ))
        .unwrap();
        let ok = svc.handle_http_reveal_at(now + 3, "client-e3", &valid_body);
        assert_eq!(ok.status, 200);
        assert!(ok.body_json.contains("529.982.247-25"));
        for _ in 0..5 {
            let replay = svc.handle_http_reveal_at(now + 4, "client-e3", &valid_body);
            assert_eq!(replay.status, 409);
        }
        let audit = svc.store().audit_verify();
        assert!(audit.valid, "audit error: {:?}", audit.error);
        assert_eq!(audit.reveal_events, 1);
        assert_eq!(
            audit.denied_events, 1,
            "E3: repeated replays of one nonce must emit at most ONE denial receipt"
        );

        // 3. E2: Oversized body (> 64 KiB) rejected with 413 before JSON parsing; per-client
        //    rate limit blocks flood with 429 and fails closed when full (never evicts active
        //    rate-limited clients), then resets next window.
        let huge_body = "x".repeat(MAX_REVEAL_HTTP_BODY_BYTES + 1);
        let too_big = svc.handle_http_reveal_at(now + 5, "big-body-client", &huge_body);
        assert_eq!(too_big.status, 413);

        for _ in 0..8 {
            let r = svc.handle_http_reveal_at(now + 5, "flood-client", "{}");
            assert_eq!(r.status, 401);
        }
        let limited = svc.handle_http_reveal_at(now + 5, "flood-client", "{}");
        assert_eq!(limited.status, 429);

        // Fill remaining tracked client slots up to max_tracked_clients (64): new keys MUST
        // fail closed 429 and MUST NOT evict `flood-client`!
        for idx in 0..70 {
            let _ = svc.handle_http_reveal_at(now + 5, &format!("sybil-{idx}"), "{}");
        }
        let still_limited = svc.handle_http_reveal_at(now + 5, "flood-client", "{}");
        assert_eq!(
            still_limited.status, 429,
            "multi-key flood must not evict an active rate-limited client"
        );
        let overflow_new = svc.handle_http_reveal_at(now + 5, "brand-new-sybil", "{}");
        assert_eq!(overflow_new.status, 429);

        let reset = svc.handle_http_reveal_at(now + 70, "flood-client", "{}");
        assert_eq!(reset.status, 401);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn b1_auto_hwm_advance_without_manual_sync_blocks_revoke_and_blind_rollback_via_reveal_service() {
        let base = temp_store_dir("b1-auto-hwm-no-manual-sync");
        let store_dir = base.join("store");
        let hwm_path = base.join("hwm-outside").join("reveal.hwm.json");
        let key = random_bytes_32();
        let now = 1_770_008_000u64;
        let conv_normal = "conv_78787878787878787878787878787878";
        let conv_blind = "conv_90909090909090909090909090909090";

        let mut store = PiiStore::init_with_master_key(&store_dir, key.clone(), Some("tenant-a")).unwrap();
        let hwm0 = store.init_high_water_mark(&hwm_path).unwrap();
        assert_eq!(hwm0.seq, 1); // A6: `pii.hwm_bind` receipt advances seq 0 -> 1
        assert_eq!(hwm0.reviewers_gen, 0);
        assert_eq!(hwm0.blind_gen, 0);
        assert!(is_valid_hwm_id(&hwm0.hwm_id));

        // Start a live PiiRevealService (with enabled=true for testing HTTP 503 rollback refusal).
        let mut svc = PiiRevealService::new(
            store,
            hwm_path.clone(),
            RevealEndpointConfig {
                enabled: true,
                rate_limit_max_requests: 16,
                rate_limit_window_secs: 60,
                max_tracked_clients: 64,
            },
        )
        .unwrap();

        // 1. Register viewer V through store_mut() with ZERO manual sync_high_water_mark.
        let (kp, pk_b64) = gen_ed25519_viewer();
        let viewer = svc
            .store_mut()
            .register_viewer_at(
                now,
                "automagik|b1-reviewer",
                ViewerKeyAlg::Ed25519,
                &pk_b64,
                vec!["tenant-a".into()],
                vec![],
                60,
            )
            .unwrap();
        let hwm_after_reg = svc.store().read_verified_hwm(&hwm_path).unwrap();
        assert_eq!(hwm_after_reg.seq, 2);
        assert_eq!(hwm_after_reg.reviewers_gen, 1);

        // 2. Scrub normal conversation with ZERO manual sync -> HWM seq advances to 3.
        let guard: HashSet<String> = ["cpf"].into_iter().map(String::from).collect();
        let scrub = svc
            .store_mut()
            .scrub_text_at(
                now + 1,
                "tenant-a",
                conv_normal,
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                3600,
                None,
                false,
            )
            .unwrap();
        let tag = scrub.tags[0].clone();
        assert_eq!(svc.store().read_verified_hwm(&hwm_path).unwrap().seq, 3);

        // Snapshot coherent pre-revoke store state N (seq=2, rev_gen=1, blind_gen=0).
        let snap_n_head = fs::read(store_dir.join(HEAD_FILE)).unwrap();
        let snap_n_receipts = fs::read(store_dir.join(RECEIPTS_FILE)).unwrap();
        let snap_n_reviewers = fs::read(store_dir.join(REVIEWERS_FILE)).unwrap();
        let snap_n_mappings = fs::read(store_dir.join(MAPPINGS_FILE)).unwrap();
        let snap_n_nonces = fs::read(store_dir.join(NONCES_FILE)).unwrap();

        // B1b: Plain unbound handle MUST be refused fail-closed on EVERY write + reveal when bound!
        let mut no_hwm = PiiStore::open_with_master_key(&store_dir, key.clone()).unwrap();
        let (_, extra_pk) = gen_ed25519_viewer();
        assert!(matches!(
            no_hwm.register_viewer_at(now + 2, "automagik|unbound-write", ViewerKeyAlg::Ed25519, &extra_pk, vec!["tenant-a".into()], vec![], 60),
            Err(PiiStoreError::RollbackDetected(_))
        ));
        assert!(matches!(no_hwm.revoke_viewer_at(now + 2, &viewer.viewer_fingerprint), Err(PiiStoreError::RollbackDetected(_))));
        assert!(matches!(
            no_hwm.scrub_text_at(now + 2, "tenant-a", conv_normal, "CPF 529.982.247-25", &guard, &[], false, 3600, None, true),
            Err(PiiStoreError::RollbackDetected(_))
        ));
        assert!(matches!(no_hwm.mark_conversation_blind("tenant-a", conv_normal), Err(PiiStoreError::RollbackDetected(_))));
        assert!(matches!(no_hwm.purge_expired_at(now + 2, "tenant-a"), Err(PiiStoreError::RollbackDetected(_))));
        assert!(matches!(no_hwm.provision_tenant("tenant-unbound"), Err(PiiStoreError::RollbackDetected(_))));
        let unbound_reveal_req = make_signed_ed25519_request(
            &kp, &viewer.viewer_fingerprint, "tenant-a", conv_normal, vec![tag.clone()],
            "INCIDENT:INC-8100 unbound reveal probe", 60, "operator_inspection", "nonce_b1b_unbound_reveal_0001", now + 2,
        );
        assert!(matches!(no_hwm.reveal_at(now + 2, &unbound_reveal_req), Err(PiiStoreError::RollbackDetected(_))));
        // Tampering `hwm_bound` true -> false in `ledger.head.json` breaks ML-DSA-87 signature!
        let head_str = fs::read_to_string(store_dir.join(HEAD_FILE)).unwrap();
        assert!(head_str.contains("\"hwm_bound\": true"));
        fs::write(store_dir.join(HEAD_FILE), head_str.replacen("\"hwm_bound\": true", "\"hwm_bound\": false", 1)).unwrap();
        assert!(PiiStore::open_with_master_key(&store_dir, key.clone()).is_err());
        fs::write(store_dir.join(HEAD_FILE), &snap_n_head).unwrap();

        // 3. Revoke viewer V via a separate opened-with-HWM handle (matching real CLI/ops workflow)
        //    with ZERO manual sync_high_water_mark call!
        let mut ops_store = PiiStore::open_with_master_key_and_hwm(&store_dir, key.clone(), &hwm_path).unwrap();
        ops_store
            .revoke_viewer_at(now + 2, &viewer.viewer_fingerprint)
            .unwrap();
        let hwm_after_rev = ops_store.read_verified_hwm(&hwm_path).unwrap();
        assert_eq!(hwm_after_rev.seq, 4);
        assert_eq!(hwm_after_rev.reviewers_gen, 2);

        // 4. Attacker restores coherent pre-revoke snapshot N into store_dir while PiiRevealService is live.
        fs::write(store_dir.join(HEAD_FILE), &snap_n_head).unwrap();
        fs::write(store_dir.join(RECEIPTS_FILE), &snap_n_receipts).unwrap();
        fs::write(store_dir.join(REVIEWERS_FILE), &snap_n_reviewers).unwrap();
        fs::write(store_dir.join(MAPPINGS_FILE), &snap_n_mappings).unwrap();
        fs::write(store_dir.join(NONCES_FILE), &snap_n_nonces).unwrap();

        // 5. handle_http_reveal_at MUST fail closed with 503 and ZERO plaintext!
        let req_body = serde_json::to_string(&make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv_normal,
            vec![tag],
            "INCIDENT:INC-8101 b1 rollback probe",
            60,
            "operator_inspection",
            "nonce_b1_revoke_rollback_0001",
            now + 3,
        ))
        .unwrap();
        let resp = svc.handle_http_reveal_at(now + 3, "client-b1", &req_body);
        assert_eq!(
            resp.status, 503,
            "B1: coherent pre-revoke rollback MUST fail closed 503 via PiiRevealService, got: {resp:?}"
        );
        assert!(
            !resp.body_json.contains("529.982.247-25"),
            "zero plaintext may be leaked on rollback: {}",
            resp.body_json
        );
        assert_eq!(resp.body_json, r#"{"error":"service_unavailable"}"#);
        // Also verify reopening directly with HWM attached fails closed with RollbackDetected.
        assert!(matches!(
            PiiStore::open_with_master_key_and_hwm(&store_dir, key.clone(), &hwm_path),
            Err(PiiStoreError::RollbackDetected(_))
        ));

        // 6. Verify blind scrub + mark_conversation_blind advance HWM automatically AND coherent
        //    pre-blind snapshot rollback fails closed 503 with ZERO plaintext via PiiRevealService!
        let base2 = temp_store_dir("b1-auto-hwm-blind");
        let (store2_dir, hwm2_path) = (base2.join("store"), base2.join("hwm-outside").join("reveal.hwm.json"));
        let mut s2 = PiiStore::init_with_master_key(&store2_dir, key.clone(), Some("tenant-a")).unwrap();
        s2.init_high_water_mark(&hwm2_path).unwrap();
        let v2 = s2.register_viewer_at(now + 10, "automagik|b1-blind-reviewer", ViewerKeyAlg::Ed25519, &pk_b64, vec!["tenant-a".into()], vec![], 60).unwrap();
        let tag2 = s2.scrub_text_at(now + 11, "tenant-a", conv_normal, "CPF 529.982.247-25", &guard, &[], false, 3600, None, false).unwrap().tags[0].clone();
        let snap2: Vec<(&str, Vec<u8>)> = [HEAD_FILE, RECEIPTS_FILE, REVIEWERS_FILE, MAPPINGS_FILE, NONCES_FILE]
            .into_iter().map(|f| (f, fs::read(store2_dir.join(f)).unwrap())).collect();
        let mut svc2 = PiiRevealService::new(
            s2, hwm2_path.clone(),
            RevealEndpointConfig { enabled: true, rate_limit_max_requests: 16, rate_limit_window_secs: 60, max_tracked_clients: 64 },
        ).unwrap();
        svc2.store_mut().scrub_text_at(now + 12, "tenant-a", conv_blind, "CPF 529.982.247-25", &guard, &[], false, 3600, None, true).unwrap();
        assert_eq!((svc2.store().read_verified_hwm(&hwm2_path).unwrap().seq, svc2.store().read_verified_hwm(&hwm2_path).unwrap().blind_gen), (4, 1));
        svc2.store_mut().mark_conversation_blind("tenant-a", conv_normal).unwrap();
        assert_eq!((svc2.store().read_verified_hwm(&hwm2_path).unwrap().seq, svc2.store().read_verified_hwm(&hwm2_path).unwrap().blind_gen), (5, 2));
        for (f, bytes) in &snap2 {
            fs::write(store2_dir.join(f), bytes).unwrap();
        }
        let blind_rb_body = serde_json::to_string(&make_signed_ed25519_request(
            &kp, &v2.viewer_fingerprint, "tenant-a", conv_normal, vec![tag2],
            "INCIDENT:INC-8102 blind rollback probe", 60, "operator_inspection", "nonce_b1_blind_rollback_0001", now + 13,
        )).unwrap();
        let blind_rb_resp = svc2.handle_http_reveal_at(now + 13, "client-b1-blind", &blind_rb_body);
        assert_eq!(blind_rb_resp.status, 503);
        assert!(!blind_rb_resp.body_json.contains("529.982.247-25"));
        assert_eq!(blind_rb_resp.body_json, r#"{"error":"service_unavailable"}"#);

        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(&base2);
    }

    #[test]
    fn issue83_roll_forward_recovers_interrupted_register_revoke_and_blind_scrub() {
        let dir = temp_store_dir("issue83-roll-forward");
        let key = random_bytes_32();
        let now = 1_770_009_000u64;
        let conv_normal = "conv_a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0";
        let conv_blind1 = "conv_b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0";
        let conv_blind2 = "conv_c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0";

        let mut store = PiiStore::init_with_master_key(&dir, key.clone(), Some("tenant-a")).unwrap();
        let reviewers_path = dir.join(REVIEWERS_FILE);
        let mappings_path = dir.join(MAPPINGS_FILE);
        let guard: HashSet<String> = ["cpf"].into_iter().map(String::from).collect();

        // A. Simulate crash between `pii.viewer_register` append (rev_gen 0 -> 1) and `save_reviewers()`.
        let gen0_reviewers = fs::read(&reviewers_path).unwrap();
        let (kp, pk_b64) = gen_ed25519_viewer();
        let viewer = store
            .register_viewer_at(
                now,
                "automagik|issue83-viewer",
                ViewerKeyAlg::Ed25519,
                &pk_b64,
                vec!["tenant-a".into()],
                vec!["cpf".into()],
                90,
            )
            .unwrap();
        // Restore stale gen=0 reviewers.json as if `save_reviewers()` failed/crashed.
        fs::write(&reviewers_path, &gen0_reviewers).unwrap();

        // Re-open / ingest scrub MUST deterministically roll forward from signed tail `pii.viewer_register`!
        let mut reopened = PiiStore::open_with_master_key(&dir, key.clone()).unwrap();
        assert_eq!(reopened.reviewers.generation, 1);
        let recovered_viewer = reopened
            .reviewers
            .viewers
            .get(&viewer.viewer_fingerprint)
            .expect("registered viewer must be replayed from signed tail receipt");
        assert_eq!(recovered_viewer.automagik_sub, "automagik|issue83-viewer");
        assert_eq!(recovered_viewer.public_key_b64, pk_b64);
        assert_eq!(recovered_viewer.allowed_tenants, vec!["tenant-a".to_string()]);
        assert_eq!(recovered_viewer.allowed_categories, vec!["cpf".to_string()]);
        assert_eq!(recovered_viewer.max_ttl_secs, 90);

        // Scrub and reveal succeed cleanly with the recovered viewer.
        let scrub = reopened
            .scrub_text_at(
                now + 1,
                "tenant-a",
                conv_normal,
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                3600,
                None,
                false,
            )
            .unwrap();
        let tag = scrub.tags[0].clone();
        let reveal_ok = reopened
            .reveal_at(
                now + 2,
                &make_signed_ed25519_request(
                    &kp,
                    &viewer.viewer_fingerprint,
                    "tenant-a",
                    conv_normal,
                    vec![tag.clone()],
                    "INCIDENT:INC-8301 verify recovered viewer",
                    60,
                    "operator_inspection",
                    "nonce_issue83_reg_ok_0001",
                    now + 2,
                ),
            )
            .unwrap();
        assert_eq!(reveal_ok.spans[0].value, "529.982.247-25");

        // B. Simulate crash between `pii.viewer_revoke` append (rev_gen 1 -> 2) and `save_reviewers()`.
        let gen1_reviewers = fs::read(&reviewers_path).unwrap();
        reopened
            .revoke_viewer_at(now + 3, &viewer.viewer_fingerprint)
            .unwrap();
        fs::write(&reviewers_path, &gen1_reviewers).unwrap();

        // Subsequent ingest scrub MUST NOT stay permanently wedged: it rolls forward the revoke
        // and succeeds, while the revoked viewer stays permanently revoked!
        reopened
            .scrub_text_at(
                now + 4,
                "tenant-a",
                conv_normal,
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                3600,
                None,
                false,
            )
            .unwrap();
        assert_eq!(reopened.reviewers.generation, 2);
        assert!(!reopened.reviewers.viewers.contains_key(&viewer.viewer_fingerprint));
        let post_revoke_req = make_signed_ed25519_request(
            &kp,
            &viewer.viewer_fingerprint,
            "tenant-a",
            conv_normal,
            vec![tag],
            "INCIDENT:INC-8302 revoked viewer probe",
            60,
            "operator_inspection",
            "nonce_issue83_revoked_0002",
            now + 5,
        );
        assert!(matches!(
            reopened.reveal_at(now + 5, &post_revoke_req),
            Err(PiiStoreError::ViewerNotFound(_))
        ));

        // C. Simulate crash between first `blind=true` scrub (blind_gen 0 -> 1) and `save_mappings()`.
        let blind0_mappings = fs::read(&mappings_path).unwrap();
        reopened
            .scrub_text_at(
                now + 6,
                "tenant-a",
                conv_blind1,
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                3600,
                None,
                true,
            )
            .unwrap();
        fs::write(&mappings_path, &blind0_mappings).unwrap();

        let mut reopened_blind = PiiStore::open_with_master_key(&dir, key.clone()).unwrap();
        assert_eq!(reopened_blind.mappings.blind_generation, 1);
        assert!(reopened_blind.mappings.is_blind("tenant-a", conv_blind1));

        // D. Simulate crash between `mark_conversation_blind` (blind_gen 1 -> 2) and `save_mappings()`.
        let blind1_mappings = fs::read(&mappings_path).unwrap();
        reopened_blind
            .mark_conversation_blind("tenant-a", conv_blind2)
            .unwrap();
        fs::write(&mappings_path, &blind1_mappings).unwrap();

        let mut reopened_blind2 = PiiStore::open_with_master_key(&dir, key.clone()).unwrap();
        assert_eq!(reopened_blind2.mappings.blind_generation, 2);
        assert!(reopened_blind2.mappings.is_blind("tenant-a", conv_blind2));

        // E. Negative anti-laundering checks:
        // E1. Multi-generation rollback (blind_gen=0 vs tail blind_gen=2) MUST fail closed!
        let blind2_mappings = fs::read(&mappings_path).unwrap();
        fs::write(&mappings_path, &blind0_mappings).unwrap();
        assert!(matches!(
            PiiStore::open_with_master_key(&dir, key.clone()),
            Err(PiiStoreError::Crypto(_))
        ));
        fs::write(&mappings_path, &blind2_mappings).unwrap();

        // E2. Non-matching tail receipt (normal scrub after blind bump) -> 1-step stale rollback MUST fail closed!
        reopened_blind2
            .scrub_text_at(
                now + 7,
                "tenant-a",
                conv_normal,
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                3600,
                None,
                false,
            )
            .unwrap();
        let after_normal_mappings = fs::read(&mappings_path).unwrap();
        fs::write(&mappings_path, &blind1_mappings).unwrap();
        assert!(matches!(
            PiiStore::open_with_master_key(&dir, key.clone()),
            Err(PiiStoreError::Crypto(_))
        ));
        fs::write(&mappings_path, &after_normal_mappings).unwrap();

        // E3. Tampered MAC on stale `reviewers.json` even when gen+1 == tail_rev_gen MUST fail closed!
        let (_, pk2_b64) = gen_ed25519_viewer();
        let gen2_reviewers = fs::read(&reviewers_path).unwrap();
        reopened_blind2
            .register_viewer_at(
                now + 8,
                "automagik|issue83-viewer-2",
                ViewerKeyAlg::Ed25519,
                &pk2_b64,
                vec!["tenant-a".into()],
                vec![],
                60,
            )
            .unwrap();
        let mut tampered_rev: ReviewerRegistry = serde_json::from_slice(&gen2_reviewers).unwrap();
        tampered_rev.mac_hex = "0".repeat(64);
        write_json_private(&reviewers_path, &tampered_rev).unwrap();
        assert!(matches!(
            PiiStore::open_with_master_key(&dir, key.clone()),
            Err(PiiStoreError::Crypto(_))
        ));

        // E4. Stale `reviewers.json` missing the revoked viewer on a `pii.viewer_revoke` tail MUST fail closed!
        fs::write(&reviewers_path, &gen2_reviewers).unwrap();
        let mut healed_v2 = PiiStore::open_with_master_key(&dir, key.clone()).unwrap();
        let v2_fp = compute_automagik_fingerprint("automagik|issue83-viewer-2", ViewerKeyAlg::Ed25519, &pk2_b64);
        let gen3_without_v2 = {
            let mut r = healed_v2.reviewers.clone();
            r.viewers.remove(&v2_fp);
            r.mac_hex = compute_reviewers_mac_hex(&key, &healed_v2.meta.store_id, r.generation, &r.viewers);
            r
        };
        healed_v2.revoke_viewer_at(now + 9, &v2_fp).unwrap();
        // Tail is now `pii.viewer_revoke` (gen=4), but stale gen=3 file does NOT contain `v2_fp` -> refuse!
        write_json_private(&reviewers_path, &gen3_without_v2).unwrap();
        assert!(matches!(
            PiiStore::open_with_master_key(&dir, key),
            Err(PiiStoreError::Crypto(_))
        ));

        assert!(healed_v2.audit_verify().valid);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue84_purge_intent_mac_auth_and_reject_future_timestamp() {
        let dir = temp_store_dir("issue84-purge-intent-mac");
        let key = random_bytes_32();
        let t0 = 1_770_010_000u64;
        let conv = "conv_d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0";

        let mut store = PiiStore::init_with_master_key(&dir, key.clone(), Some("tenant-a")).unwrap();
        let (kp, pk_b64) = gen_ed25519_viewer();
        let viewer = store
            .register_viewer_at(
                t0,
                "automagik|issue84-viewer",
                ViewerKeyAlg::Ed25519,
                &pk_b64,
                vec!["tenant-a".into()],
                vec![],
                60,
            )
            .unwrap();
        let guard: HashSet<String> = ["cpf"].into_iter().map(String::from).collect();
        let scrub = store
            .scrub_text_at(
                t0,
                "tenant-a",
                conv,
                "CPF 529.982.247-25",
                &guard,
                &[],
                false,
                3600,
                None,
                false,
            )
            .unwrap();
        let tag = scrub.tags[0].clone();
        let intent_path = dir.join(PURGE_INTENT_FILE);
        let baseline_entries = store.audit_verify().entries;

        // 1. Unauthenticated planted `purge.intent.json` (missing MAC) with future ts -> MUST fail closed!
        let unauth_intent = PurgeIntent {
            tenant_id: "tenant-a".to_string(),
            ts: t0 + 999_999,
            targets: vec![(conv.to_string(), tag.clone())],
            target_details: vec![PurgeTargetDetail {
                conv_hmac: conv.to_string(),
                key: tag.clone(),
                category: "cpf".to_string(),
                tag: tag.clone(),
            }],
            category_counts: BTreeMap::from([("cpf".to_string(), 1)]),
            purged_tags: vec![tag.clone()],
            mappings_deleted: false,
            mac_hex: String::new(),
        };
        write_json_private(&intent_path, &unauth_intent).unwrap();
        assert!(matches!(
            store.purge_expired_at(t0 + 10, "tenant-a"),
            Err(PiiStoreError::Crypto(_))
        ));
        assert_eq!(store.audit_verify().entries, baseline_entries);

        // 2. Tampered MAC (wrong key / modified field on previously valid intent) -> MUST fail closed!
        let mut tampered_intent = unauth_intent.clone();
        tampered_intent.ts = t0 + 5;
        tampered_intent.mac_hex =
            compute_purge_intent_mac_hex(&key, &store.meta.store_id, &tampered_intent);
        // Flip mappings_deleted without updating MAC
        tampered_intent.mappings_deleted = true;
        write_json_private(&intent_path, &tampered_intent).unwrap();
        assert!(matches!(
            store.purge_expired_at(t0 + 10, "tenant-a"),
            Err(PiiStoreError::Crypto(_))
        ));
        assert_eq!(store.audit_verify().entries, baseline_entries);

        // 3. Validly-MACed `purge.intent.json` with future timestamp (`intent.ts > now`) -> MUST fail closed!
        let mut future_intent = PurgeIntent {
            tenant_id: "tenant-a".to_string(),
            ts: t0 + 7200,
            targets: vec![(conv.to_string(), tag.clone())],
            target_details: vec![PurgeTargetDetail {
                conv_hmac: conv.to_string(),
                key: tag.clone(),
                category: "cpf".to_string(),
                tag: tag.clone(),
            }],
            category_counts: BTreeMap::from([("cpf".to_string(), 1)]),
            purged_tags: vec![tag.clone()],
            mappings_deleted: false,
            mac_hex: String::new(),
        };
        store.save_purge_intent(&intent_path, &mut future_intent).unwrap();
        assert!(matches!(
            store.purge_expired_at(t0 + 10, "tenant-a"),
            Err(PiiStoreError::InvalidInput(_))
        ));
        assert_eq!(store.audit_verify().entries, baseline_entries);

        // Live entry MUST still be intact and revealable!
        let rev = store
            .reveal_at(
                t0 + 15,
                &make_signed_ed25519_request(
                    &kp,
                    &viewer.viewer_fingerprint,
                    "tenant-a",
                    conv,
                    vec![tag],
                    "INCIDENT:INC-8401 verify live entry survived",
                    60,
                    "operator_inspection",
                    "nonce_issue84_live_0001",
                    t0 + 15,
                ),
            )
            .unwrap();
        assert_eq!(rev.spans.len(), 1);
        assert_eq!(rev.spans[0].value, "529.982.247-25");

        // 4. Boundary check: validly-MACed intent with `intent.ts == now` is accepted cleanly.
        let mut boundary_intent = PurgeIntent {
            tenant_id: "tenant-a".to_string(),
            ts: t0 + 20,
            targets: Vec::new(),
            target_details: Vec::new(),
            category_counts: BTreeMap::new(),
            purged_tags: Vec::new(),
            mappings_deleted: false,
            mac_hex: String::new(),
        };
        store.save_purge_intent(&intent_path, &mut boundary_intent).unwrap();
        let rep = store.purge_expired_at(t0 + 20, "tenant-a").unwrap();
        assert_eq!(rep.purged_count, 0);
        assert!(!intent_path.exists());
        assert!(store.audit_verify().valid);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue91_hwm_bind_emits_signed_receipt_blocking_pre_bind_head_replay() {
        let base = temp_store_dir("issue91-hwm-bind");
        let store_dir = base.join("store");
        let hwm_path = base.join("ext").join("store.hwm.json");
        let key = random_bytes_32();

        // Case 1: `init_high_water_mark` transitions `hwm_bound: false -> true` by appending a
        // signed `pii.hwm_bind` receipt advancing seq 0 -> 1.
        let mut store = PiiStore::init_with_master_key(&store_dir, key.clone(), Some("tenant-a")).unwrap();
        let pre_bind_head = fs::read(store_dir.join(HEAD_FILE)).unwrap();

        let hwm = store.init_high_water_mark(&hwm_path).unwrap();
        assert_eq!(hwm.seq, 1);
        let audit = store.audit_verify();
        assert!(audit.valid, "audit error: {:?}", audit.error);
        assert_eq!(audit.entries, 1);
        assert_eq!(audit.hwm_bind_events, 1);
        assert_eq!(audit.head_hash, hwm.head_hash);

        let raw_receipts = fs::read_to_string(store.receipts_path()).unwrap();
        assert!(raw_receipts.contains(r#""event_type":"pii.hwm_bind""#));
        assert!(raw_receipts.contains(&format!(r#""hwm_id":"{}""#, hwm.hwm_id)));

        // Calling `sync_high_water_mark` again on an already-bound store MUST NOT emit a duplicate
        // `pii.hwm_bind` receipt!
        let synced = store.sync_high_water_mark(&hwm_path).unwrap();
        assert_eq!(synced.seq, 1);
        assert_eq!(store.audit_verify().hwm_bind_events, 1);

        // Replay attack: attacker restores pre-bind `ledger.head.json` (`seq=0, hwm_bound=false`)
        // to strip `hwm_bound`. Because `pii.hwm_bind` advanced seq to 1, BOTH reopen AND
        // `audit_verify` MUST fail closed!
        let post_bind_head = fs::read(store_dir.join(HEAD_FILE)).unwrap();
        fs::write(store_dir.join(HEAD_FILE), &pre_bind_head).unwrap();
        assert!(matches!(
            PiiStore::open_with_master_key(&store_dir, key.clone()),
            Err(PiiStoreError::AuditWriteFailed(_))
        ));
        assert!(!store.audit_verify().valid);
        fs::write(store_dir.join(HEAD_FILE), &post_bind_head).unwrap();

        // Case 2: `rebaseline_high_water_mark_at` on an UNBOUND store emits `pii.hwm_bind` AND
        // `pii.hwm_rebaseline`!
        let store2_dir = base.join("store2");
        let hwm2_path = base.join("ext").join("store2.hwm.json");
        let mut store2 = PiiStore::init_with_master_key(&store2_dir, key.clone(), Some("tenant-a")).unwrap();
        let pre_bind_head2 = fs::read(store2_dir.join(HEAD_FILE)).unwrap();
        let rebased = store2
            .rebaseline_high_water_mark_at(
                1_770_011_000,
                &hwm2_path,
                "OPS_SUPPORT:OPS-9101 initial bind via rebaseline",
            )
            .unwrap();
        assert_eq!(rebased.seq, 2);
        let audit2 = store2.audit_verify();
        assert!(audit2.valid, "audit2 error: {:?}", audit2.error);
        assert_eq!(audit2.hwm_bind_events, 1);
        assert_eq!(audit2.hwm_rebaseline_events, 1);
        fs::write(store2_dir.join(HEAD_FILE), &pre_bind_head2).unwrap();
        assert!(PiiStore::open_with_master_key(&store2_dir, key.clone()).is_err());

        // Case 3: `sync_high_water_mark` on an UNBOUND store with a valid pre-created HWM emits
        // `pii.hwm_bind` advancing seq by 1 and advances the HWM file to the new seq!
        let store3_dir = base.join("store3");
        let hwm3_path = base.join("ext").join("store3.hwm.json");
        let mut store3 = PiiStore::init_with_master_key(&store3_dir, key.clone(), Some("tenant-a")).unwrap();
        let pre_bind_head3 = fs::read(store3_dir.join(HEAD_FILE)).unwrap();
        let manual_id = generate_hwm_id();
        store3
            .write_hwm_file(&hwm3_path, &manual_id, 0, GENESIS_HASH, 0, 0)
            .unwrap();
        let synced3 = store3.sync_high_water_mark(&hwm3_path).unwrap();
        assert_eq!(synced3.seq, 1);
        assert_eq!(synced3.hwm_id, manual_id);
        let audit3 = store3.audit_verify();
        assert!(audit3.valid, "audit3 error: {:?}", audit3.error);
        assert_eq!(audit3.hwm_bind_events, 1);
        fs::write(store3_dir.join(HEAD_FILE), &pre_bind_head3).unwrap();
        assert!(PiiStore::open_with_master_key(&store3_dir, key).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn issue92_signed_hwm_id_binds_store_to_single_hwm_and_rotates_on_rebaseline() {
        let base = temp_store_dir("issue92-signed-hwm-id");
        let store_dir = base.join("store");
        let hwm1_path = base.join("ext").join("primary.hwm.json");
        let hwm2_path = base.join("ext").join("rogue.hwm.json");
        let key = random_bytes_32();
        let now = 1_770_012_000u64;

        let mut store = PiiStore::init_with_master_key(&store_dir, key.clone(), Some("tenant-a")).unwrap();
        let hwm1 = store.init_high_water_mark(&hwm1_path).unwrap();
        assert!(is_valid_hwm_id(&hwm1.hwm_id));

        // 1. Calling `init_high_water_mark` a second time on an already-bound store MUST fail closed!
        assert!(matches!(
            store.init_high_water_mark(&hwm2_path),
            Err(PiiStoreError::RollbackDetected(_))
        ));

        // 2. A second validly-MACed HWM file with matching `store_id`/`seq`/`head_hash` but a
        //    DIFFERENT `hwm_id` MUST fail closed with `RollbackDetected`!
        let mut rogue_id = generate_hwm_id();
        if rogue_id == hwm1.hwm_id {
            rogue_id = "deadbeefdeadbeefdeadbeefdeadbeef".to_string();
        }
        store
            .write_hwm_file(
                &hwm2_path,
                &rogue_id,
                hwm1.seq,
                &hwm1.head_hash,
                hwm1.reviewers_gen,
                hwm1.blind_gen,
            )
            .unwrap();
        assert!(matches!(
            PiiStore::open_with_master_key_and_hwm(&store_dir, key.clone(), &hwm2_path),
            Err(PiiStoreError::RollbackDetected(_))
        ));
        assert!(matches!(
            store.sync_high_water_mark(&hwm2_path),
            Err(PiiStoreError::RollbackDetected(_))
        ));

        // 3. Tampering `hwm_id` inside `primary.hwm.json` breaks the HWM MAC -> `RollbackDetected`.
        let valid_hwm1_bytes = fs::read(&hwm1_path).unwrap();
        let tampered_hwm1 = String::from_utf8(valid_hwm1_bytes.clone())
            .unwrap()
            .replacen(&hwm1.hwm_id, &rogue_id, 1);
        fs::write(&hwm1_path, tampered_hwm1).unwrap();
        assert!(matches!(
            PiiStore::open_with_master_key_and_hwm(&store_dir, key.clone(), &hwm1_path),
            Err(PiiStoreError::RollbackDetected(_))
        ));
        // Empty `hwm_id` also fails closed with `RollbackDetected`.
        let empty_id_hwm = String::from_utf8(valid_hwm1_bytes.clone())
            .unwrap()
            .replacen(&hwm1.hwm_id, "", 1);
        fs::write(&hwm1_path, empty_id_hwm).unwrap();
        assert!(matches!(
            PiiStore::open_with_master_key_and_hwm(&store_dir, key.clone(), &hwm1_path),
            Err(PiiStoreError::RollbackDetected(_))
        ));
        fs::write(&hwm1_path, &valid_hwm1_bytes).unwrap();

        // 4. Tampering `hwm_id` inside `ledger.head.json` breaks ML-DSA-87 signature!
        let valid_head_bytes = fs::read(store_dir.join(HEAD_FILE)).unwrap();
        let head_str = String::from_utf8(valid_head_bytes.clone()).unwrap();
        assert!(head_str.contains(&hwm1.hwm_id));
        fs::write(
            store_dir.join(HEAD_FILE),
            head_str.replacen(&hwm1.hwm_id, &rogue_id, 1),
        )
        .unwrap();
        assert!(PiiStore::open_with_master_key(&store_dir, key.clone()).is_err());
        assert!(!store.audit_verify().valid);
        fs::write(store_dir.join(HEAD_FILE), &valid_head_bytes).unwrap();

        // 5. Rebaseline rotates `hwm_id` to a new immutable 128-bit hex ID and invalidates the old HWM!
        let old_hwm_backup = base.join("ext").join("old.hwm.json");
        fs::copy(&hwm1_path, &old_hwm_backup).unwrap();
        let hwm_rotated = store
            .rebaseline_high_water_mark_at(
                now,
                &hwm1_path,
                "OPS_SUPPORT:OPS-9201 rotate bound hwm_id",
            )
            .unwrap();
        assert!(is_valid_hwm_id(&hwm_rotated.hwm_id));
        assert_ne!(hwm_rotated.hwm_id, hwm1.hwm_id);

        // Old HWM file with old `hwm_id` MUST fail closed with `RollbackDetected`!
        assert!(matches!(
            PiiStore::open_with_master_key_and_hwm(&store_dir, key.clone(), &old_hwm_backup),
            Err(PiiStoreError::RollbackDetected(_))
        ));
        // New rotated HWM file works cleanly!
        let ok_store = PiiStore::open_with_master_key_and_hwm(&store_dir, key, &hwm1_path).unwrap();
        assert!(ok_store.audit_verify().valid);

        let _ = fs::remove_dir_all(&base);
    }
}
