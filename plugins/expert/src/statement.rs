//! Canonical binary `ExpertStatement` encoding/decoding (`CanonEncoder`) and dual-PQC signing.
//!
//! Uses `alex-vault`'s `CanonEncoder` (`u16be tag || u32be len || payload`), domain-separated
//! under `"alex-expert.v1.statement"`, signed exclusively with `SigDomain::ExpertRelease`
//! (`ML-DSA-87` + `SLH-DSA-SHAKE-256f`).
//!
//! Supported v1 statement tags (strictly ascending, all required):
//! - `0x0000`: domain (`"alex-expert.v1.statement"`)
//! - `1`: `format_version` (`u32`, must be `1`)
//! - `2`: `channel` (UTF-8 string, `1..=128` bytes)
//! - `3`: `seq` (`u64`, `>= 1`)
//! - `4`: `prev_release_digest` (`Option<[u8; 32]>`: `0x00` or `0x01 || 32 B`)
//! - `5`: `publisher_pks_hash` (`[u8; 32]`, SHA3-256 of canonical `PqcSigningPublicKeys`)
//! - `7`: `not_before` (`u64` unix seconds)
//! - `8`: `expires` (`u64` unix seconds, strictly `> not_before`)
//! - `9`: `adapter_id` (UTF-8 string, `1..=128` bytes)
//! - `11`: `base_root` (`[u8; 32]`)
//! - `12`: `output_root` (`[u8; 32]`)
//! - `15`: `plan_layer` (`sha256[32] || size:u64be || content_digest[32]`)
//! - `16`: `payload_layers` (sorted unique `(slot_layer, slot_expert)` bindings, cap `<= 4096`)
//! - `17`: `total_patch_bytes` (`u64`, total replaced tensor bytes across all ops)
//! - `23`: `digest_alg` (`u8`: `0 = sha3-256`, `1 = blake3`)
//!
//! Strict v1 decode rejects unknown tags, out-of-order or duplicate tags, missing required tags,
//! cap overflows, invalid lengths, and non-canonical trailing bytes.

use alex_vault::canon::{CanonEncoder, sha3_256};
use alex_vault::crypto::{
    CryptoError, DualPqcSignature, PqcSigningPublicKeys, PqcSigningSecretKeys, SigDomain,
    hex_lower, sign_dual_pqc, verify_dual_pqc,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const STATEMENT_DOMAIN: &str = "alex-expert.v1.statement";
pub const STATEMENT_FORMAT_VERSION: u32 = 1;
pub const PLAN_FORMAT_VERSION: u32 = 1;

pub const MAX_STATEMENT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_PLAN_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_PAYLOAD_LAYERS: usize = 4096;
pub const MAX_PLAN_OPS: usize = 65_536;
pub const MAX_CHANNEL_LEN: usize = 128;
pub const MAX_ADAPTER_ID_LEN: usize = 128;
pub const MAX_MEDIA_TYPE_LEN: usize = 128;

pub const TAG_DOMAIN: u16 = 0;
pub const TAG_FORMAT_VERSION: u16 = 1;
pub const TAG_CHANNEL: u16 = 2;
pub const TAG_SEQ: u16 = 3;
pub const TAG_PREV_RELEASE_DIGEST: u16 = 4;
pub const TAG_PUBLISHER_PKS_HASH: u16 = 5;
pub const TAG_NOT_BEFORE: u16 = 7;
pub const TAG_EXPIRES: u16 = 8;
pub const TAG_ADAPTER_ID: u16 = 9;
pub const TAG_BASE_ROOT: u16 = 11;
pub const TAG_OUTPUT_ROOT: u16 = 12;
pub const TAG_PLAN_LAYER: u16 = 15;
pub const TAG_PAYLOAD_LAYERS: u16 = 16;
pub const TAG_TOTAL_PATCH_BYTES: u16 = 17;
pub const TAG_DIGEST_ALG: u16 = 23;

/// Digest algorithm declared in tag 23 (`0 = sha3-256`, `1 = blake3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DigestAlg {
    Sha3_256 = 0,
    Blake3 = 1,
}

impl DigestAlg {
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> Result<Self, StatementError> {
        match v {
            0 => Ok(Self::Sha3_256),
            1 => Ok(Self::Blake3),
            other => Err(StatementError::InvalidField {
                tag: TAG_DIGEST_ALG,
                reason: format!("unknown digest_alg code {other} (expected 0 or 1)"),
            }),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha3_256 => "sha3-256",
            Self::Blake3 => "blake3",
        }
    }
}

/// Binding to the splice plan OCI layer (tag 15).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanLayerBinding {
    pub sha256: [u8; 32],
    pub size: u64,
    /// Content digest under `digest_alg` (SHA3-256 in Tier 0).
    pub content_digest: [u8; 32],
}

/// Binding to one slot safetensors OCI payload layer (element of tag 16).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayloadLayerBinding {
    pub slot_layer: u32,
    pub slot_expert: u32,
    pub media_type: String,
    pub sha256: [u8; 32],
    pub size: u64,
}

/// Canonical Tier 0 expert release statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpertStatement {
    pub format_version: u32,
    pub channel: String,
    pub seq: u64,
    pub prev_release_digest: Option<[u8; 32]>,
    pub publisher_pks_hash: [u8; 32],
    pub not_before: u64,
    pub expires: u64,
    pub adapter_id: String,
    pub base_root: [u8; 32],
    pub output_root: [u8; 32],
    pub plan_layer: PlanLayerBinding,
    pub payload_layers: Vec<PayloadLayerBinding>,
    pub total_patch_bytes: u64,
    pub digest_alg: DigestAlg,
}

/// Tier 0 whole-slot `ReplaceTensor` splice plan stored in the plan OCI blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SplicePlan {
    pub format_version: u32,
    pub adapter_id: String,
    pub digest_alg: String,
    pub ops: Vec<ReplaceTensorOp>,
}

/// One tensor replacement operation inside [`SplicePlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplaceTensorOp {
    pub op: String,
    pub layer: u32,
    pub expert: u32,
    pub tensor_name: String,
    pub dtype: String,
    pub shape: Vec<u64>,
    pub byte_len: u64,
    /// Lowercase hex digest of the base tensor bytes before splicing.
    pub pre_digest: String,
    /// Lowercase hex digest of the replacement tensor bytes after splicing.
    pub post_digest: String,
    /// Lowercase hex SHA-256 of the OCI payload layer blob carrying this slot.
    pub payload_blob_sha256: String,
}

#[derive(Debug, Error)]
pub enum StatementError {
    #[error("statement exceeds maximum size cap ({len} > {MAX_STATEMENT_BYTES})")]
    SizeCapExceeded { len: usize },
    #[error("truncated canonical binary statement at offset {offset}")]
    Truncated { offset: usize },
    #[error("invalid statement domain header: expected `{STATEMENT_DOMAIN}`, found `{found}`")]
    InvalidDomain { found: String },
    #[error("unknown statement tag {0} (strict v1 decode rejects unknown tags)")]
    UnknownTag(u16),
    #[error("out-of-order or duplicate statement tag {tag} after tag {prev_tag}")]
    OutOfOrderTag { prev_tag: u16, tag: u16 },
    #[error("missing required statement tag {0}")]
    MissingTag(u16),
    #[error("invalid field for tag {tag}: {reason}")]
    InvalidField { tag: u16, reason: String },
    #[error("cap overflow for tag {tag}: {reason}")]
    CapOverflow { tag: u16, reason: String },
    #[error("invalid hex digest: {0}")]
    InvalidHex(String),
    #[error("invalid channel name `{0}`")]
    InvalidChannel(String),
    #[error("non-canonical statement encoding (round-trip byte mismatch)")]
    NonCanonical,
    #[error("publisher public key hash mismatch: expected {expected}, statement has {found}")]
    PublisherKeyMismatch { expected: String, found: String },
    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),
}

/// Validate a channel identifier (e.g., `alex-code/stable`).
pub fn validate_channel_name(channel: &str) -> Result<(), StatementError> {
    if channel.is_empty() || channel.len() > MAX_CHANNEL_LEN {
        return Err(StatementError::InvalidChannel(channel.to_string()));
    }
    if channel.starts_with('/')
        || channel.ends_with('/')
        || channel.contains("..")
        || channel.contains("//")
    {
        return Err(StatementError::InvalidChannel(channel.to_string()));
    }
    if !channel
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'/'))
    {
        return Err(StatementError::InvalidChannel(channel.to_string()));
    }
    Ok(())
}

/// Decode a strict 64-char lowercase hex string into `[u8; 32]`.
pub fn decode_hex_32(s: &str) -> Result<[u8; 32], StatementError> {
    if s.len() != 64 {
        return Err(StatementError::InvalidHex(format!(
            "expected 64 lowercase hex chars, got {}",
            s.len()
        )));
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble_lower(bytes[2 * i])?;
        let lo = hex_nibble_lower(bytes[2 * i + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble_lower(b: u8) -> Result<u8, StatementError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        other => Err(StatementError::InvalidHex(format!(
            "invalid lowercase hex byte 0x{other:02x}"
        ))),
    }
}

impl ExpertStatement {
    /// Validate semantic invariants and size caps before encoding or after decoding.
    pub fn validate(&self) -> Result<(), StatementError> {
        if self.format_version != STATEMENT_FORMAT_VERSION {
            return Err(StatementError::InvalidField {
                tag: TAG_FORMAT_VERSION,
                reason: format!(
                    "unsupported format_version {} (expected {STATEMENT_FORMAT_VERSION})",
                    self.format_version
                ),
            });
        }
        validate_channel_name(&self.channel)?;
        if self.seq == 0 {
            return Err(StatementError::InvalidField {
                tag: TAG_SEQ,
                reason: "seq must be >= 1".into(),
            });
        }
        if self.expires <= self.not_before {
            return Err(StatementError::InvalidField {
                tag: TAG_EXPIRES,
                reason: format!(
                    "expires ({}) must be strictly greater than not_before ({})",
                    self.expires, self.not_before
                ),
            });
        }
        if self.adapter_id.is_empty() || self.adapter_id.len() > MAX_ADAPTER_ID_LEN {
            return Err(StatementError::InvalidField {
                tag: TAG_ADAPTER_ID,
                reason: "adapter_id length out of bounds (1..=128)".into(),
            });
        }
        if self.plan_layer.size == 0 || self.plan_layer.size as usize > MAX_PLAN_BYTES {
            return Err(StatementError::CapOverflow {
                tag: TAG_PLAN_LAYER,
                reason: format!(
                    "plan_layer size {} out of bounds (1..={MAX_PLAN_BYTES})",
                    self.plan_layer.size
                ),
            });
        }
        if self.payload_layers.is_empty() {
            return Err(StatementError::InvalidField {
                tag: TAG_PAYLOAD_LAYERS,
                reason: "payload_layers must not be empty".into(),
            });
        }
        if self.payload_layers.len() > MAX_PAYLOAD_LAYERS {
            return Err(StatementError::CapOverflow {
                tag: TAG_PAYLOAD_LAYERS,
                reason: format!(
                    "payload_layers count {} exceeds cap {MAX_PAYLOAD_LAYERS}",
                    self.payload_layers.len()
                ),
            });
        }
        let mut prev_slot: Option<(u32, u32)> = None;
        for layer in &self.payload_layers {
            if layer.media_type.is_empty() || layer.media_type.len() > MAX_MEDIA_TYPE_LEN {
                return Err(StatementError::InvalidField {
                    tag: TAG_PAYLOAD_LAYERS,
                    reason: "payload media_type length out of bounds".into(),
                });
            }
            if layer.size == 0 {
                return Err(StatementError::InvalidField {
                    tag: TAG_PAYLOAD_LAYERS,
                    reason: "payload layer size must be > 0".into(),
                });
            }
            let coord = (layer.slot_layer, layer.slot_expert);
            if let Some(prev) = prev_slot
                && coord <= prev
            {
                return Err(StatementError::InvalidField {
                    tag: TAG_PAYLOAD_LAYERS,
                    reason: format!(
                        "payload_layers must be strictly sorted and unique by (layer, expert); {coord:?} after {prev:?}"
                    ),
                });
            }
            prev_slot = Some(coord);
        }
        if self.total_patch_bytes == 0 {
            return Err(StatementError::InvalidField {
                tag: TAG_TOTAL_PATCH_BYTES,
                reason: "total_patch_bytes must be > 0".into(),
            });
        }
        Ok(())
    }

    /// Encode into deterministic canonical binary framing using vault `CanonEncoder`.
    pub fn encode(&self) -> Result<Vec<u8>, StatementError> {
        self.validate()?;
        let mut enc = CanonEncoder::new(STATEMENT_DOMAIN);
        enc.field_u32(TAG_FORMAT_VERSION, self.format_version);
        enc.field_str(TAG_CHANNEL, &self.channel);
        enc.field_u64(TAG_SEQ, self.seq);

        match &self.prev_release_digest {
            None => enc.field_bytes(TAG_PREV_RELEASE_DIGEST, &[0]),
            Some(digest) => {
                let mut buf = [0u8; 33];
                buf[0] = 1;
                buf[1..].copy_from_slice(digest);
                enc.field_bytes(TAG_PREV_RELEASE_DIGEST, &buf);
            }
        }

        enc.field_bytes(TAG_PUBLISHER_PKS_HASH, &self.publisher_pks_hash);
        enc.field_u64(TAG_NOT_BEFORE, self.not_before);
        enc.field_u64(TAG_EXPIRES, self.expires);
        enc.field_str(TAG_ADAPTER_ID, &self.adapter_id);
        enc.field_bytes(TAG_BASE_ROOT, &self.base_root);
        enc.field_bytes(TAG_OUTPUT_ROOT, &self.output_root);

        let mut plan_buf = Vec::with_capacity(32 + 8 + 32);
        plan_buf.extend_from_slice(&self.plan_layer.sha256);
        plan_buf.extend_from_slice(&self.plan_layer.size.to_be_bytes());
        plan_buf.extend_from_slice(&self.plan_layer.content_digest);
        enc.field_bytes(TAG_PLAN_LAYER, &plan_buf);

        let mut layers_buf = Vec::new();
        let count: u32 =
            self.payload_layers
                .len()
                .try_into()
                .map_err(|_| StatementError::CapOverflow {
                    tag: TAG_PAYLOAD_LAYERS,
                    reason: "payload_layers count exceeds u32::MAX".into(),
                })?;
        layers_buf.extend_from_slice(&count.to_be_bytes());
        for layer in &self.payload_layers {
            layers_buf.extend_from_slice(&layer.slot_layer.to_be_bytes());
            layers_buf.extend_from_slice(&layer.slot_expert.to_be_bytes());
            let mt = layer.media_type.as_bytes();
            let mt_len: u32 = mt
                .len()
                .try_into()
                .map_err(|_| StatementError::CapOverflow {
                    tag: TAG_PAYLOAD_LAYERS,
                    reason: "media_type exceeds u32::MAX".into(),
                })?;
            layers_buf.extend_from_slice(&mt_len.to_be_bytes());
            layers_buf.extend_from_slice(mt);
            layers_buf.extend_from_slice(&layer.sha256);
            layers_buf.extend_from_slice(&layer.size.to_be_bytes());
        }
        enc.field_bytes(TAG_PAYLOAD_LAYERS, &layers_buf);

        enc.field_u64(TAG_TOTAL_PATCH_BYTES, self.total_patch_bytes);
        enc.field_bytes(TAG_DIGEST_ALG, &[self.digest_alg.as_u8()]);

        let bytes = enc.into_bytes();
        if bytes.len() > MAX_STATEMENT_BYTES {
            return Err(StatementError::SizeCapExceeded { len: bytes.len() });
        }
        Ok(bytes)
    }

    /// Strict v1 decoder: rejects unknown tags, out-of-order/duplicate tags, missing required
    /// tags, cap overflows, invalid UTF-8, and trailing garbage.
    pub fn decode_strict(bytes: &[u8]) -> Result<Self, StatementError> {
        if bytes.len() > MAX_STATEMENT_BYTES {
            return Err(StatementError::SizeCapExceeded { len: bytes.len() });
        }

        let mut cursor = 0usize;
        let (first_tag, first_payload) = read_tlv(bytes, &mut cursor)?;
        if first_tag != TAG_DOMAIN {
            return Err(StatementError::InvalidDomain {
                found: format!("unexpected first tag {first_tag}"),
            });
        }
        let domain =
            std::str::from_utf8(first_payload).map_err(|_| StatementError::InvalidDomain {
                found: "<non-utf8>".into(),
            })?;
        if domain != STATEMENT_DOMAIN {
            return Err(StatementError::InvalidDomain {
                found: domain.to_string(),
            });
        }

        let mut prev_tag: u16 = TAG_DOMAIN;
        let mut format_version: Option<u32> = None;
        let mut channel: Option<String> = None;
        let mut seq: Option<u64> = None;
        let mut prev_release_digest: Option<Option<[u8; 32]>> = None;
        let mut publisher_pks_hash: Option<[u8; 32]> = None;
        let mut not_before: Option<u64> = None;
        let mut expires: Option<u64> = None;
        let mut adapter_id: Option<String> = None;
        let mut base_root: Option<[u8; 32]> = None;
        let mut output_root: Option<[u8; 32]> = None;
        let mut plan_layer: Option<PlanLayerBinding> = None;
        let mut payload_layers: Option<Vec<PayloadLayerBinding>> = None;
        let mut total_patch_bytes: Option<u64> = None;
        let mut digest_alg: Option<DigestAlg> = None;

        while cursor < bytes.len() {
            let (tag, payload) = read_tlv(bytes, &mut cursor)?;
            if !is_known_v1_tag(tag) {
                return Err(StatementError::UnknownTag(tag));
            }
            if tag <= prev_tag {
                return Err(StatementError::OutOfOrderTag { prev_tag, tag });
            }
            prev_tag = tag;

            match tag {
                TAG_FORMAT_VERSION => format_version = Some(parse_u32(tag, payload)?),
                TAG_CHANNEL => channel = Some(parse_string(tag, payload, MAX_CHANNEL_LEN)?),
                TAG_SEQ => seq = Some(parse_u64(tag, payload)?),
                TAG_PREV_RELEASE_DIGEST => {
                    prev_release_digest = Some(parse_opt_bytes32(tag, payload)?);
                }
                TAG_PUBLISHER_PKS_HASH => publisher_pks_hash = Some(parse_bytes32(tag, payload)?),
                TAG_NOT_BEFORE => not_before = Some(parse_u64(tag, payload)?),
                TAG_EXPIRES => expires = Some(parse_u64(tag, payload)?),
                TAG_ADAPTER_ID => {
                    adapter_id = Some(parse_string(tag, payload, MAX_ADAPTER_ID_LEN)?)
                }
                TAG_BASE_ROOT => base_root = Some(parse_bytes32(tag, payload)?),
                TAG_OUTPUT_ROOT => output_root = Some(parse_bytes32(tag, payload)?),
                TAG_PLAN_LAYER => plan_layer = Some(parse_plan_layer(payload)?),
                TAG_PAYLOAD_LAYERS => payload_layers = Some(parse_payload_layers(payload)?),
                TAG_TOTAL_PATCH_BYTES => total_patch_bytes = Some(parse_u64(tag, payload)?),
                TAG_DIGEST_ALG => {
                    if payload.len() != 1 {
                        return Err(StatementError::InvalidField {
                            tag,
                            reason: format!("expected 1 byte, got {}", payload.len()),
                        });
                    }
                    digest_alg = Some(DigestAlg::from_u8(payload[0])?);
                }
                other => return Err(StatementError::UnknownTag(other)),
            }
        }

        let stmt = Self {
            format_version: format_version.ok_or(StatementError::MissingTag(TAG_FORMAT_VERSION))?,
            channel: channel.ok_or(StatementError::MissingTag(TAG_CHANNEL))?,
            seq: seq.ok_or(StatementError::MissingTag(TAG_SEQ))?,
            prev_release_digest: prev_release_digest
                .ok_or(StatementError::MissingTag(TAG_PREV_RELEASE_DIGEST))?,
            publisher_pks_hash: publisher_pks_hash
                .ok_or(StatementError::MissingTag(TAG_PUBLISHER_PKS_HASH))?,
            not_before: not_before.ok_or(StatementError::MissingTag(TAG_NOT_BEFORE))?,
            expires: expires.ok_or(StatementError::MissingTag(TAG_EXPIRES))?,
            adapter_id: adapter_id.ok_or(StatementError::MissingTag(TAG_ADAPTER_ID))?,
            base_root: base_root.ok_or(StatementError::MissingTag(TAG_BASE_ROOT))?,
            output_root: output_root.ok_or(StatementError::MissingTag(TAG_OUTPUT_ROOT))?,
            plan_layer: plan_layer.ok_or(StatementError::MissingTag(TAG_PLAN_LAYER))?,
            payload_layers: payload_layers.ok_or(StatementError::MissingTag(TAG_PAYLOAD_LAYERS))?,
            total_patch_bytes: total_patch_bytes
                .ok_or(StatementError::MissingTag(TAG_TOTAL_PATCH_BYTES))?,
            digest_alg: digest_alg.ok_or(StatementError::MissingTag(TAG_DIGEST_ALG))?,
        };
        stmt.validate()?;
        Ok(stmt)
    }

    /// SHA3-256 digest of the canonical statement binary bytes.
    pub fn release_digest(&self) -> Result<[u8; 32], StatementError> {
        let encoded = self.encode()?;
        Ok(sha3_256(&encoded))
    }

    /// Lowercase hex SHA3-256 release digest.
    pub fn release_digest_hex(&self) -> Result<String, StatementError> {
        Ok(hex_lower(&self.release_digest()?))
    }

    /// Encode canonically and sign under `SigDomain::ExpertRelease` (`ML-DSA-87` + `SLH-DSA-SHAKE-256f`).
    pub fn sign(
        &self,
        secret_keys: &PqcSigningSecretKeys,
    ) -> Result<(Vec<u8>, DualPqcSignature), StatementError> {
        let raw = self.encode()?;
        let sig = sign_dual_pqc(secret_keys, SigDomain::ExpertRelease, &raw)?;
        Ok((raw, sig))
    }
}

/// Strictly decode raw statement bytes, verify canonical round-trip identity, check
/// `publisher_pks_hash`, and verify the dual PQC signature under `SigDomain::ExpertRelease`.
pub fn verify_statement_signature(
    raw_bytes: &[u8],
    pks: &PqcSigningPublicKeys,
    sig: &DualPqcSignature,
) -> Result<ExpertStatement, StatementError> {
    let stmt = ExpertStatement::decode_strict(raw_bytes)?;
    let canonical = stmt.encode()?;
    if canonical.as_slice() != raw_bytes {
        return Err(StatementError::NonCanonical);
    }

    let expected_hash_hex = pks.canonical_hash_hex();
    let stmt_hash_hex = hex_lower(&stmt.publisher_pks_hash);
    if stmt_hash_hex != expected_hash_hex {
        return Err(StatementError::PublisherKeyMismatch {
            expected: expected_hash_hex,
            found: stmt_hash_hex,
        });
    }

    verify_dual_pqc(pks, SigDomain::ExpertRelease, raw_bytes, sig)?;
    Ok(stmt)
}

fn is_known_v1_tag(tag: u16) -> bool {
    matches!(
        tag,
        TAG_FORMAT_VERSION
            | TAG_CHANNEL
            | TAG_SEQ
            | TAG_PREV_RELEASE_DIGEST
            | TAG_PUBLISHER_PKS_HASH
            | TAG_NOT_BEFORE
            | TAG_EXPIRES
            | TAG_ADAPTER_ID
            | TAG_BASE_ROOT
            | TAG_OUTPUT_ROOT
            | TAG_PLAN_LAYER
            | TAG_PAYLOAD_LAYERS
            | TAG_TOTAL_PATCH_BYTES
            | TAG_DIGEST_ALG
    )
}

fn read_tlv<'a>(bytes: &'a [u8], cursor: &mut usize) -> Result<(u16, &'a [u8]), StatementError> {
    if bytes.len().saturating_sub(*cursor) < 6 {
        return Err(StatementError::Truncated { offset: *cursor });
    }
    let tag = u16::from_be_bytes([bytes[*cursor], bytes[*cursor + 1]]);
    let len = u32::from_be_bytes([
        bytes[*cursor + 2],
        bytes[*cursor + 3],
        bytes[*cursor + 4],
        bytes[*cursor + 5],
    ]) as usize;
    *cursor += 6;
    let end = cursor
        .checked_add(len)
        .ok_or(StatementError::Truncated { offset: *cursor })?;
    if end > bytes.len() {
        return Err(StatementError::Truncated { offset: *cursor });
    }
    let payload = &bytes[*cursor..end];
    *cursor = end;
    Ok((tag, payload))
}

fn parse_u32(tag: u16, payload: &[u8]) -> Result<u32, StatementError> {
    let arr: [u8; 4] = payload
        .try_into()
        .map_err(|_| StatementError::InvalidField {
            tag,
            reason: format!("expected 4 bytes for u32, got {}", payload.len()),
        })?;
    Ok(u32::from_be_bytes(arr))
}

fn parse_u64(tag: u16, payload: &[u8]) -> Result<u64, StatementError> {
    let arr: [u8; 8] = payload
        .try_into()
        .map_err(|_| StatementError::InvalidField {
            tag,
            reason: format!("expected 8 bytes for u64, got {}", payload.len()),
        })?;
    Ok(u64::from_be_bytes(arr))
}

fn parse_bytes32(tag: u16, payload: &[u8]) -> Result<[u8; 32], StatementError> {
    payload
        .try_into()
        .map_err(|_| StatementError::InvalidField {
            tag,
            reason: format!("expected 32 bytes, got {}", payload.len()),
        })
}

fn parse_opt_bytes32(tag: u16, payload: &[u8]) -> Result<Option<[u8; 32]>, StatementError> {
    match payload {
        [0] => Ok(None),
        [1, rest @ ..] if rest.len() == 32 => {
            let mut out = [0u8; 32];
            out.copy_from_slice(rest);
            Ok(Some(out))
        }
        _ => Err(StatementError::InvalidField {
            tag,
            reason: format!(
                "expected 0x00 or 0x01||32B for optional digest, got {} bytes",
                payload.len()
            ),
        }),
    }
}

fn parse_string(tag: u16, payload: &[u8], max_len: usize) -> Result<String, StatementError> {
    if payload.len() > max_len {
        return Err(StatementError::CapOverflow {
            tag,
            reason: format!("string length {} exceeds cap {max_len}", payload.len()),
        });
    }
    let s = std::str::from_utf8(payload).map_err(|e| StatementError::InvalidField {
        tag,
        reason: format!("invalid UTF-8: {e}"),
    })?;
    Ok(s.to_string())
}

fn parse_plan_layer(payload: &[u8]) -> Result<PlanLayerBinding, StatementError> {
    if payload.len() != 72 {
        return Err(StatementError::InvalidField {
            tag: TAG_PLAN_LAYER,
            reason: format!("expected 72 bytes, got {}", payload.len()),
        });
    }
    let mut sha256 = [0u8; 32];
    sha256.copy_from_slice(&payload[0..32]);
    let size = u64::from_be_bytes(payload[32..40].try_into().unwrap());
    let mut content_digest = [0u8; 32];
    content_digest.copy_from_slice(&payload[40..72]);
    Ok(PlanLayerBinding {
        sha256,
        size,
        content_digest,
    })
}

fn parse_payload_layers(payload: &[u8]) -> Result<Vec<PayloadLayerBinding>, StatementError> {
    if payload.len() < 4 {
        return Err(StatementError::InvalidField {
            tag: TAG_PAYLOAD_LAYERS,
            reason: "truncated payload_layers count".into(),
        });
    }
    let count = u32::from_be_bytes(payload[0..4].try_into().unwrap()) as usize;
    if count > MAX_PAYLOAD_LAYERS {
        return Err(StatementError::CapOverflow {
            tag: TAG_PAYLOAD_LAYERS,
            reason: format!("payload_layers count {count} exceeds cap {MAX_PAYLOAD_LAYERS}"),
        });
    }
    let mut cursor = 4usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if payload.len().saturating_sub(cursor) < 12 {
            return Err(StatementError::InvalidField {
                tag: TAG_PAYLOAD_LAYERS,
                reason: "truncated payload layer header".into(),
            });
        }
        let slot_layer = u32::from_be_bytes(payload[cursor..cursor + 4].try_into().unwrap());
        let slot_expert = u32::from_be_bytes(payload[cursor + 4..cursor + 8].try_into().unwrap());
        let mt_len =
            u32::from_be_bytes(payload[cursor + 8..cursor + 12].try_into().unwrap()) as usize;
        cursor += 12;
        if mt_len == 0 || mt_len > MAX_MEDIA_TYPE_LEN {
            return Err(StatementError::CapOverflow {
                tag: TAG_PAYLOAD_LAYERS,
                reason: format!("payload media_type len {mt_len} out of bounds"),
            });
        }
        let need = mt_len + 32 + 8;
        if payload.len().saturating_sub(cursor) < need {
            return Err(StatementError::InvalidField {
                tag: TAG_PAYLOAD_LAYERS,
                reason: "truncated payload layer body".into(),
            });
        }
        let media_type = std::str::from_utf8(&payload[cursor..cursor + mt_len])
            .map_err(|e| StatementError::InvalidField {
                tag: TAG_PAYLOAD_LAYERS,
                reason: format!("invalid UTF-8 media_type: {e}"),
            })?
            .to_string();
        cursor += mt_len;
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&payload[cursor..cursor + 32]);
        cursor += 32;
        let size = u64::from_be_bytes(payload[cursor..cursor + 8].try_into().unwrap());
        cursor += 8;
        out.push(PayloadLayerBinding {
            slot_layer,
            slot_expert,
            media_type,
            sha256,
            size,
        });
    }
    if cursor != payload.len() {
        return Err(StatementError::InvalidField {
            tag: TAG_PAYLOAD_LAYERS,
            reason: format!(
                "trailing {} bytes in payload_layers field",
                payload.len() - cursor
            ),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alex_vault::crypto::generate_pqc_signing_keypairs;

    fn sample_statement(pks: &PqcSigningPublicKeys) -> ExpertStatement {
        ExpertStatement {
            format_version: 1,
            channel: "alex-code/stable".into(),
            seq: 7,
            prev_release_digest: Some([0x11; 32]),
            publisher_pks_hash: decode_hex_32(&pks.canonical_hash_hex()).unwrap(),
            not_before: 1_700_000_000,
            expires: 1_700_604_800,
            adapter_id: "qwen4_moe.nvfp4.v1".into(),
            base_root: [0x22; 32],
            output_root: [0x33; 32],
            plan_layer: PlanLayerBinding {
                sha256: [0x44; 32],
                size: 512,
                content_digest: [0x55; 32],
            },
            payload_layers: vec![PayloadLayerBinding {
                slot_layer: 5,
                slot_expert: 0,
                media_type: "application/vnd.alex.expert.slot.safetensors.v1".into(),
                sha256: [0x66; 32],
                size: 1_769_600,
            }],
            total_patch_bytes: 1_769_496,
            digest_alg: DigestAlg::Sha3_256,
        }
    }

    #[test]
    fn statement_roundtrips_and_verifies_with_expert_release_domain() {
        let (pks, sks) = generate_pqc_signing_keypairs().unwrap();
        let stmt = sample_statement(&pks);
        let (raw, sig) = stmt.sign(&sks).unwrap();
        let decoded = verify_statement_signature(&raw, &pks, &sig).unwrap();
        assert_eq!(decoded, stmt);

        // Wrong domain signature MUST fail verification
        let bad_sig = sign_dual_pqc(&sks, SigDomain::Manifest, &raw).unwrap();
        assert!(verify_statement_signature(&raw, &pks, &bad_sig).is_err());
    }

    #[test]
    fn strict_decode_rejects_unknown_tag_out_of_order_and_cap_overflow() {
        let (pks, _sks) = generate_pqc_signing_keypairs().unwrap();
        let stmt = sample_statement(&pks);
        let mut raw = stmt.encode().unwrap();

        // Append unknown tag 99 -> rejected
        let mut with_unknown = raw.clone();
        with_unknown.extend_from_slice(&99u16.to_be_bytes());
        with_unknown.extend_from_slice(&1u32.to_be_bytes());
        with_unknown.push(0xAA);
        assert!(matches!(
            ExpertStatement::decode_strict(&with_unknown),
            Err(StatementError::UnknownTag(99))
        ));

        // Append duplicate/out-of-order tag 23 after tag 23 -> rejected
        raw.extend_from_slice(&TAG_DIGEST_ALG.to_be_bytes());
        raw.extend_from_slice(&1u32.to_be_bytes());
        raw.push(0);
        assert!(matches!(
            ExpertStatement::decode_strict(&raw),
            Err(StatementError::OutOfOrderTag { .. })
        ));

        // Cap overflow on payload_layers count -> rejected
        let mut enc = CanonEncoder::new(STATEMENT_DOMAIN);
        enc.field_u32(TAG_FORMAT_VERSION, 1);
        enc.field_str(TAG_CHANNEL, "alex-code/stable");
        enc.field_u64(TAG_SEQ, 1);
        enc.field_bytes(TAG_PREV_RELEASE_DIGEST, &[0]);
        enc.field_bytes(TAG_PUBLISHER_PKS_HASH, &[0x11; 32]);
        enc.field_u64(TAG_NOT_BEFORE, 100);
        enc.field_u64(TAG_EXPIRES, 200);
        enc.field_str(TAG_ADAPTER_ID, "qwen4_moe.nvfp4.v1");
        enc.field_bytes(TAG_BASE_ROOT, &[0x22; 32]);
        enc.field_bytes(TAG_OUTPUT_ROOT, &[0x33; 32]);
        let mut pb = [0u8; 72];
        pb[39] = 10;
        enc.field_bytes(TAG_PLAN_LAYER, &pb);
        enc.field_bytes(
            TAG_PAYLOAD_LAYERS,
            &((MAX_PAYLOAD_LAYERS as u32) + 1).to_be_bytes(),
        );
        enc.field_u64(TAG_TOTAL_PATCH_BYTES, 4);
        enc.field_bytes(TAG_DIGEST_ALG, &[0]);
        assert!(matches!(
            ExpertStatement::decode_strict(&enc.into_bytes()),
            Err(StatementError::CapOverflow { .. })
        ));
    }
}
